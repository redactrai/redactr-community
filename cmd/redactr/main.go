package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/redactrai/redactr-community/internal/catrust"
	"github.com/redactrai/redactr-community/internal/certgen"
	"github.com/redactrai/redactr-community/internal/cli"
	"github.com/redactrai/redactr-community/internal/config"
	"github.com/redactrai/redactr-community/internal/daemon"
	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/proxy"
	"github.com/redactrai/redactr-community/internal/scanner"
	"github.com/redactrai/redactr-community/internal/systemproxy"
	"github.com/redactrai/redactr-community/internal/telemetry"
)

var version = "dev" // set via -ldflags at release

const telemetryEndpoint = "https://t.redactrai.com/beat"
const proxyHostPort = "127.0.0.1:8080"

func caPaths() (string, string) {
	return config.CAPath(), config.CAKeyPath()
}

func main() {
	config.Migrate()
	if _, err := os.Stat(config.Dir()); err == nil {
		config.Tighten() // repair modes from older versions, for every command
	}
	cmd := "start"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "telemetry":
		handleTelemetry()
	case "ca":
		cert, _ := caPaths()
		fmt.Println(cli.TrustInstructions(cert))
	case "run":
		runRun(os.Args[2:])
	case "shell":
		runShell()
	case "start":
		runStart()
	case "__daemon":
		runDaemon()
	case "enable":
		runEnable()
	case "disable":
		runDisable()
	case "status":
		runStatus()
	case "doctor":
		runDoctor()
	case "allow":
		runAllow(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "serve":
		runServe(os.Args[2:])
	default:
		fmt.Println("usage: redactr [start | run <command> | shell | ca | allow <host> | enable | disable | status | doctor | telemetry on|off|status | scan [--redact --yes] [--include-vendor] <path> | serve [--listen host:port]]")
	}
}

func handleTelemetry() {
	arg := ""
	if len(os.Args) > 2 {
		arg = os.Args[2]
	}
	switch arg {
	case "on":
		_ = cli.SetTelemetry(true)
		fmt.Println("telemetry: ON (anonymous)")
	case "off":
		_ = cli.SetTelemetry(false)
		fmt.Println("telemetry: OFF")
	default:
		fmt.Printf("telemetry: %v\n", config.Load().TelemetryEnabled)
	}
}

func newProxy() (*proxy.Proxy, string, string) {
	cert, key := caPaths()
	ca, err := certgen.LoadOrCreateCA(cert, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "CA error:", err)
		os.Exit(1)
	}
	p, err := proxy.New(ca, scanner.New(), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "proxy error:", err)
		os.Exit(1)
	}
	return p, cert, key
}

// quietLogs suppresses verbose slog output — used by the daemon subprocess.
func quietLogs() {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// proxyRunning reports whether something is already listening on the proxy port.
func proxyRunning(hostport string) bool {
	c, err := net.DialTimeout("tcp", hostport, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// checkReuse says why a proxy that is already running must not be used, or nil.
func checkReuse(found, proxyStrict, wantStrict bool) error {
	switch {
	case !found:
		return errors.New("another program (or an older redactr) uses " + proxyHostPort + ".\n" +
			"         Stop it first. Nothing was started, so no data goes through it.")
	case wantStrict && !proxyStrict:
		return errors.New("REDACTR_STRICT=1 is set, but the proxy on " + proxyHostPort + " is not in strict mode.\n" +
			"         Stop that proxy (for a daemon: redactr disable), then run this command again.")
	}
	return nil
}

// requireReusable exits if the running proxy does not satisfy this command.
func requireReusable() {
	found, strict := proxy.Probe(proxyHostPort)
	if err := checkReuse(found, strict, proxy.StrictEnv()); err != nil {
		fmt.Fprintln(os.Stderr, "redactr:", err)
		os.Exit(1)
	}
}

// ensureProxy returns the proxy URL, starting an in-process proxy if one isn't
// already running. The returned stop channel (nil when reusing an existing proxy)
// must be closed by the caller when done.
func ensureProxy() (addr string, stop chan struct{}) {
	addr = "http://" + proxyHostPort
	if proxyRunning(proxyHostPort) {
		requireReusable()
		fmt.Fprintln(os.Stderr, "redactr: using the proxy already running on "+addr)
		return addr, nil
	}
	p, _, _ := newProxy()
	if _, err := p.Start(8080); err != nil {
		fmt.Fprintln(os.Stderr, "proxy error:", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "redactr: started proxy on "+addr)
	stop = make(chan struct{})
	if config.Load().TelemetryEnabled {
		go (&telemetry.Client{Enabled: true, Endpoint: telemetryEndpoint, Version: version, Interval: 10 * time.Minute}).Run(stop)
	}
	return addr, stop
}

func runStart() {
	cli.MaybeShowFirstRun()
	p, cert, _ := newProxy()
	addr, err := p.Start(8080)
	if err != nil {
		fmt.Fprintln(os.Stderr, "proxy error:", err)
		os.Exit(1)
	}
	fmt.Printf("redactr proxy listening on %s\n", addr)
	fmt.Println(cli.TrustInstructions(cert))
	fmt.Printf("Then: export HTTPS_PROXY=%s   (or use `redactr run <tool>`)\n", addr)

	stop := make(chan struct{})
	if config.Load().TelemetryEnabled {
		tc := &telemetry.Client{Enabled: true, Endpoint: telemetryEndpoint, Version: version, Interval: 10 * time.Minute}
		go tc.Run(stop)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	close(stop)
}

// defaultShell picks the shell that runs a command, and its command flag.
func defaultShell(goos, env string) (string, string) {
	switch {
	case env != "":
		return env, "-c"
	case goos == "windows":
		return "cmd", "/C"
	}
	return "/bin/sh", "-c"
}

// runShellCommand runs args on this terminal. One argument is a line for the
// user's shell; more are a program and its arguments, which a shell would split
// and expand again. No argument opens the shell itself. It returns the exit code
// of the child.
func runShellCommand(env []string, args ...string) int {
	sh, flag := defaultShell(runtime.GOOS, os.Getenv("SHELL"))
	var c *exec.Cmd
	switch len(args) {
	case 0:
		c = exec.Command(sh)
	case 1:
		c = exec.Command(sh, flag, args[0])
	default:
		// exec.Command looks the program up in our PATH, so give it the child's.
		old := os.Getenv("PATH")
		_ = os.Setenv("PATH", pathOf(env))
		c = exec.Command(args[0], args[1:]...)
		_ = os.Setenv("PATH", old)
	}
	c.Env = env
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		if code := exit.ExitCode(); code >= 0 {
			return code
		}
		return 1 // ended by a signal
	}
	fmt.Fprintln(os.Stderr, "redactr:", err)
	return 127
}

// pathOf returns the PATH that a child with env gets: the last one counts.
func pathOf(env []string) string {
	path := ""
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if k == "PATH" || runtime.GOOS == "windows" && strings.EqualFold(k, "PATH") {
			path = v
		}
	}
	return path
}

var envAssignRe = regexp.MustCompile(`^[A-Za-z_]\w*=`)

// splitEnv takes leading VAR=value arguments off a command, as a shell does. A
// single argument is a shell line and stays whole.
func splitEnv(args []string) (env, rest []string) {
	n := 0
	for n < len(args)-1 && envAssignRe.MatchString(args[n]) {
		n++
	}
	return args[:n:n], args[n:]
}

// parseRunArgs splits the arguments of `redactr run` into leading VAR=value
// pairs and the command. One "--" before or after the pairs is dropped:
// `redactr run -- cmd` names cmd as the program.
func parseRunArgs(args []string) (env, rest []string) {
	trim := func(a []string) []string {
		if len(a) > 0 && a[0] == "--" {
			return a[1:]
		}
		return a
	}
	env, rest = splitEnv(trim(args))
	return env, trim(rest)
}

// runRun ensures the proxy is up, then launches the given command in a shell that
// already carries the proxy environment (e.g. `redactr run claude`).
// For GUI tools, it prints an informational note instead of injecting proxy env
// (GUI apps cannot inherit terminal env vars; the system proxy daemon protects them).
func runRun(args []string) {
	env, args := parseRunArgs(args)
	if len(args) == 0 {
		fmt.Println("usage: redactr run <command> [args...]    e.g. redactr run claude")
		return
	}
	cli.MaybeShowFirstRun()
	if cli.IsGUI(args[0]) {
		fmt.Fprintf(os.Stderr, "note: %s is a GUI tool — env vars don't reach GUI apps.\n", args[0])
		fmt.Fprintln(os.Stderr, "      GUI tools are protected by the system proxy when the daemon is enabled.")
		fmt.Fprintln(os.Stderr, "      Ensure it's on with: redactr enable")
		os.Exit(runShellCommand(append(os.Environ(), env...), args...))
	}
	// The proxy variables come last, so that no argument turns redaction off.
	runProxied(env, args...)
}

// runProxied runs a command behind the proxy and exits with its exit code.
func runProxied(env []string, args ...string) {
	cert, _ := caPaths()
	addr, stop := ensureProxy()
	child := append(os.Environ(), env...)
	allow := proxy.LoadAllowlist(config.AllowPath())
	code := runShellCommand(append(child, cli.ProxyEnv(addr, cert, child, allow)...), args...)
	if stop != nil {
		close(stop)
	}
	os.Exit(code)
}

// runShell ensures the proxy is up, then opens an interactive shell with the
// proxy environment attached.
func runShell() {
	cli.MaybeShowFirstRun()
	runProxied(nil)
}

// runDaemon is the hidden handler invoked by daemon.Start — runs the proxy in the
// background and reverts the system proxy on termination.
func runDaemon() {
	port := 8080
	for i, a := range os.Args {
		if a == "--port" && i+1 < len(os.Args) {
			if p, err := strconv.Atoi(os.Args[i+1]); err == nil {
				port = p
			}
		}
	}
	quietLogs()
	p, _, _ := newProxy()
	if _, err := p.Start(port); err != nil {
		fmt.Fprintln(os.Stderr, "daemon proxy error:", err)
		os.Exit(1)
	}
	// On termination, revert the system proxy so the machine keeps working.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = systemproxy.Revert(config.ProxyStatePath())
	os.Exit(0)
}

// runEnable trusts the CA, starts the daemon, and sets the system proxy.
func runEnable() {
	cert, _ := caPaths()
	// ensure CA exists (newProxy creates it if missing)
	if _, err := os.Stat(cert); err != nil {
		_, _, _ = newProxy()
	}
	if ok, _ := catrust.IsTrusted(cert); !ok {
		fmt.Println("Trusting the local CA (you may be prompted for your password)…")
		if err := catrust.Install(cert); err != nil {
			fmt.Fprintln(os.Stderr, "CA trust failed:", err)
			os.Exit(1)
		}
	}
	if err := daemon.Start(8080); err != nil {
		fmt.Fprintln(os.Stderr, "daemon start failed:", err)
		os.Exit(1)
	}
	requireReusable() // an older daemon keeps the mode it started with
	if err := systemproxy.Set("127.0.0.1", 8080, config.ProxyStatePath()); err != nil {
		fmt.Fprintln(os.Stderr, "system proxy set failed:", err)
		os.Exit(1)
	}
	fmt.Println("✓ Redactr is on. Every AI tool (terminal and GUI) is now protected.")
	fmt.Println("  Turn it off any time with: redactr disable")
}

// runDisable reverts the system proxy, stops the daemon, and optionally untrusts the CA.
func runDisable() {
	untrust := false
	for _, a := range os.Args[2:] {
		if a == "--untrust" {
			untrust = true
		}
	}
	_ = systemproxy.Revert(config.ProxyStatePath())
	_ = daemon.Stop()
	if untrust {
		cert, _ := caPaths()
		_ = catrust.Remove(cert)
	}
	fmt.Println("✓ Redactr is off. System proxy reverted.")
}

// runStatus prints daemon, CA trust, and system proxy state.
func runStatus() {
	cert, _ := caPaths()

	running, info := daemon.IsRunning()
	older := !running && info.Unidentified()
	if running {
		fmt.Printf("daemon:       running (pid %d, port %d)\n", info.PID, info.Port)
	} else if older {
		fmt.Printf("daemon:       unknown (pid %d, port %d): %s\n", info.PID, info.Port, daemon.OlderAdvice)
	} else {
		fmt.Println("daemon:       not running")
	}

	trusted, err := catrust.IsTrusted(cert)
	if err != nil {
		fmt.Printf("CA trusted:   unknown (%v)\n", err)
	} else if trusted {
		fmt.Println("CA trusted:   yes")
	} else {
		fmt.Println("CA trusted:   no")
	}

	set, err := systemproxy.IsSet("127.0.0.1", 8080)
	if err != nil {
		fmt.Printf("system proxy: unknown (%v)\n", err)
	} else if set {
		fmt.Println("system proxy: set → 127.0.0.1:8080")
	} else {
		fmt.Println("system proxy: not set")
	}

	// Stale-state guard: proxy points at a dead port.
	if set && !running && !older {
		fmt.Println()
		fmt.Println("WARNING: The system proxy is set but the Redactr daemon is NOT running.")
		fmt.Println("         All proxied traffic will fail until you restore internet access.")
		fmt.Println("         Run:  redactr disable")
	}
}

// runDoctor runs status checks plus a live interception probe through the proxy.
func runDoctor() {
	runStatus()

	running, _ := daemon.IsRunning()
	if !running {
		return
	}

	cert, _ := caPaths()

	// Build an x509 pool that trusts our local CA.
	pool := x509.NewCertPool()
	if b, err := os.ReadFile(cert); err == nil {
		blk, _ := pem.Decode(b)
		if blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				pool.AddCert(c)
			}
		}
	}

	proxyURL, _ := url.Parse("http://127.0.0.1:8080")
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: pool,
			},
		},
	}

	fmt.Println()
	fmt.Println("live interception probe:")
	for _, host := range []string{"api.anthropic.com", "api.openai.com"} {
		target := "https://" + host + "/"
		// GET, not HEAD: the cause of a proxy-made 502 is in the body.
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("  %-30s could not verify (offline?): %v\n", host, err)
			continue
		}
		fmt.Printf("  %-30s %s\n", host, probeResult(resp))
		_ = resp.Body.Close()
	}
	fmt.Printf("\n%s\n", keyExchangeLine(upstreamKeyExchange))
	fmt.Println()
	fmt.Println("note: a request body that redactr cannot read (binary data, an unknown Content-Encoding or charset, a body over 100 MB when decoded) passes unchanged.")
	fmt.Println("      Its response carries X-Redactr-Status: passthrough. Set REDACTR_STRICT=1 to block such requests.")
}

// keyExchangeLine is the doctor line for the upstream key exchange. The probe
// dials directly and ignores proxy settings, so it is skipped when HTTPS_PROXY
// is set.
func keyExchangeLine(probe func(addr string) string) string {
	if os.Getenv("HTTPS_PROXY") != "" || os.Getenv("https_proxy") != "" {
		return "upstream key exchange: skipped (HTTPS_PROXY is set)"
	}
	return "upstream key exchange (client-side check: direct probe from this machine, not through a proxy): " + probe("api.anthropic.com:443")
}

// upstreamKeyExchange dials addr directly with the proxy's curve list and
// names the negotiated key exchange group. This is a separate connection, not
// the proxy's own, but it uses the same offer.
func upstreamKeyExchange(addr string) string {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{CurvePreferences: proxy.UpstreamCurves()})
	if err != nil {
		return "could not verify (offline?): " + err.Error()
	}
	defer conn.Close()
	return conn.ConnectionState().CurveID.String()
}

// skipReport counts the paths that a scan did not read, by class.
type skipReport struct {
	order    []string
	count    map[string]int
	examples map[string][]string
}

func newSkipReport() *skipReport {
	return &skipReport{count: map[string]int{}, examples: map[string][]string{}}
}

func (r *skipReport) add(class, path string) {
	if r.count[class] == 0 {
		r.order = append(r.order, class)
	}
	r.count[class]++
	if len(r.examples[class]) < 3 {
		r.examples[class] = append(r.examples[class], path)
	}
}

// warn prints one line for each class of skipped paths: nothing is skipped in silence.
func (r *skipReport) warn(w io.Writer) {
	for _, class := range r.order {
		hint := ""
		if class == filescan.ClassVendor {
			hint = " Use --include-vendor to scan it."
		}
		fmt.Fprintf(w, "warning: %d skipped, not scanned: %s (for example: %s).%s\n",
			r.count[class], class, strings.Join(r.examples[class], ", "), hint)
	}
}

func warnLink(path string) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		fmt.Fprintf(os.Stderr, "warning: %s: larger than 5 MB: not inspected\n", path)
		return
	}
	fmt.Fprintf(os.Stderr, "warning: %s: symlink not followed: not inspected\n", path)
}

// probeResult describes the reply to a doctor probe. The proxy stamps every
// forwarded response, so a 502 without the header is the proxy's own failure
// reply, with the cause on its first line.
func probeResult(resp *http.Response) string {
	if hdr := resp.Header.Get("X-Redactr-Status"); hdr != "" {
		return fmt.Sprintf("intercepted ✓ (X-Redactr-Status: %s)", hdr)
	}
	if resp.StatusCode == http.StatusBadGateway {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		cause, _, _ := strings.Cut(string(b), "\n")
		return "FAILED ✗ (502): " + cause
	}
	return "reached but header absent"
}

// runScan walks the given paths (default: ".") looking for secrets. With --redact
// --yes it rewrites matching files in place. Without --redact it reports findings
// and exits non-zero (CI/pre-commit friendly).
func runScan(args []string) {
	redactMode, yes, includeVendor := false, false, false
	var paths []string
	for _, a := range args {
		switch a {
		case "--redact":
			redactMode = true
		case "--yes", "-y":
			yes = true
		case "--include-vendor":
			includeVendor = true
		default:
			paths = append(paths, a)
		}
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	sc := scanner.New()
	skips := newSkipReport()
	opts := filescan.Options{IncludeVendor: includeVendor, Skipped: skips.add}
	if redactMode {
		if !yes {
			fmt.Fprintln(os.Stderr, "refusing to modify files without --yes (this rewrites files in place). Re-run: redactr scan --redact --yes <path>")
			os.Exit(2)
		}
		total, failed, links := 0, false, 0
		for _, p := range paths {
			n, err := filescan.RedactTreeWith(p, sc, func(path string, n int) {
				fmt.Printf("redacted %d in %s\n", n, path)
			}, func(path string, n int) {
				fmt.Fprintf(os.Stderr, "NOT redacted: lock file %s holds %d finding(s). Check it with: redactr scan %s\n", path, n, path)
			}, func(path string) {
				warnLink(path)
				links++
			}, opts)
			total += n
			if err != nil {
				fmt.Fprintln(os.Stderr, "redact error:", err)
				failed = true
			}
		}
		done := fmt.Sprintf("done: %d redactions written", total)
		if links > 0 {
			done += fmt.Sprintf(", %d item(s) not inspected", links)
		}
		fmt.Println(done)
		skips.warn(os.Stderr)
		if failed {
			fmt.Fprintln(os.Stderr, "Some files were NOT redacted. See the errors above.")
			os.Exit(1)
		}
		return
	}
	// report-only (default)
	var all []filescan.Finding
	failed, links := false, 0
	for _, p := range paths {
		found, err := filescan.ScanWith(p, sc, func(path string) {
			warnLink(path)
			links++
		}, opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan error:", err)
			failed = true
		}
		all = append(all, found...)
	}
	for _, f := range all {
		fmt.Printf("%s:%d  %s\n", f.Path, f.Line, f.Label)
	}
	if len(all) > 0 {
		fmt.Fprintf(os.Stderr, "\n%d secret(s) found.\n", len(all))
	}
	skips.warn(os.Stderr)
	if failed {
		fmt.Fprintln(os.Stderr, "Some files were NOT scanned. See the errors above.")
	}
	if failed || len(all) > 0 {
		os.Exit(1)
	}
	if links > 0 {
		fmt.Printf("no secrets found; %d item(s) not read.\n", links)
		return
	}
	fmt.Println("no secrets found.")
}

// runAllow appends each host argument to the user allowlist file so the daemon
// MITM-decrypts those hosts on next restart.
func runAllow(hosts []string) {
	if len(hosts) == 0 {
		fmt.Println("usage: redactr allow <host> [host ...]")
		fmt.Println("       e.g. redactr allow api.example.com")
		return
	}
	path := config.AllowPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		fmt.Fprintln(os.Stderr, "allow: cannot create config dir:", err)
		os.Exit(1)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "allow: cannot open allowlist:", err)
		os.Exit(1)
	}
	defer f.Close()
	for _, h := range hosts {
		if _, err := fmt.Fprintln(f, h); err != nil {
			fmt.Fprintln(os.Stderr, "allow: write error:", err)
			os.Exit(1)
		}
		fmt.Printf("added %s to the allowlist — restart the daemon (redactr disable && enable) to apply.\n", h)
	}
}
