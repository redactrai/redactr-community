//go:build darwin

package systemproxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// runNS runs networksetup and returns its output. Tests replace it.
var runNS = func(args ...string) ([]byte, error) {
	return exec.Command("networksetup", args...).Output()
}

// noBypassMarker is what networksetup prints when a service has no bypass list.
const noBypassMarker = "aren't any"

// parseBypassOutput parses the output of networksetup -getproxybypassdomains.
func parseBypassOutput(output string) []string {
	var out []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, noBypassMarker) {
			continue
		}
		out = append(out, line)
	}
	return out
}

// listServices returns the active (non-disabled) network service names.
func listServices() ([]string, error) {
	out, err := runNS("-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("networksetup -listallnetworkservices: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	var services []string
	for i, line := range lines {
		if i == 0 {
			// First line is the header: "An asterisk (*) denotes that a network service is disabled."
			continue
		}
		if strings.HasPrefix(line, "*") {
			// Disabled service
			continue
		}
		name := strings.TrimSpace(line)
		if name != "" {
			services = append(services, name)
		}
	}
	return services, nil
}

// parseProxyOutput parses the output of networksetup -getsecurewebproxy / -getwebproxy.
// Returns enabled, host, port.
func parseProxyOutput(output string) (enabled bool, host string, port int) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "Enabled:"); ok {
			enabled = strings.TrimSpace(after) == "Yes"
		} else if after, ok := strings.CutPrefix(line, "Server:"); ok {
			host = strings.TrimSpace(after)
		} else if after, ok := strings.CutPrefix(line, "Port:"); ok {
			p, err := strconv.Atoi(strings.TrimSpace(after))
			if err == nil {
				port = p
			}
		}
	}
	return
}

// readServiceState reads the current HTTP and HTTPS proxy settings for a single service.
func readServiceState(svc string) (serviceState, error) {
	ss := serviceState{Name: svc}

	httpsOut, err := runNS("-getsecurewebproxy", svc)
	if err != nil {
		return ss, fmt.Errorf("getsecurewebproxy %q: %w", svc, err)
	}
	ss.HTTPSEnabled, ss.HTTPSHost, ss.HTTPSPort = parseProxyOutput(string(httpsOut))

	httpOut, err := runNS("-getwebproxy", svc)
	if err != nil {
		return ss, fmt.Errorf("getwebproxy %q: %w", svc, err)
	}
	ss.HTTPEnabled, ss.HTTPHost, ss.HTTPPort = parseProxyOutput(string(httpOut))

	// The bypass list is user data: setOS overwrites it, so save it.
	// A failed read leaves BypassSaved false: the proxy still sets and reverts.
	if bypassOut, err := runNS("-getproxybypassdomains", svc); err == nil {
		ss.BypassDomains = parseBypassOutput(string(bypassOut))
		ss.BypassSaved = true
	}

	return ss, nil
}

// run runs networksetup and drops its output.
func run(args ...string) error {
	_, err := runNS(args...)
	return err
}

func setOS(host string, port int, statePath string) error {
	// Only snapshot if no existing snapshot (so a second Set doesn't overwrite real prior state).
	if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) {
		svcs, err := listServices()
		if err != nil {
			return err
		}
		var snap state
		for _, svc := range svcs {
			ss, err := readServiceState(svc)
			if err != nil {
				return err
			}
			snap.Services = append(snap.Services, ss)
		}
		if err := saveState(statePath, &snap); err != nil {
			return err
		}
	}

	svcs, err := listServices()
	if err != nil {
		return err
	}
	portStr := strconv.Itoa(port)
	for _, svc := range svcs {
		if err := run("-setsecurewebproxy", svc, host, portStr); err != nil {
			return fmt.Errorf("setsecurewebproxy %q: %w", svc, err)
		}
		if err := run("-setwebproxy", svc, host, portStr); err != nil {
			return fmt.Errorf("setwebproxy %q: %w", svc, err)
		}
		if err := run("-setproxybypassdomains", svc,
			"localhost", "127.0.0.1", "::1", "*.local", "169.254/16"); err != nil {
			return fmt.Errorf("setproxybypassdomains %q: %w", svc, err)
		}
	}
	return nil
}

func revertOS(statePath string) error {
	if _, err := os.Stat(statePath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	snap, err := loadState(statePath)
	if err != nil {
		return err
	}

	var firstErr error
	for _, ss := range snap.Services {
		svc := ss.Name
		// Revert HTTPS
		if ss.HTTPSEnabled && ss.HTTPSHost != "" {
			portStr := strconv.Itoa(ss.HTTPSPort)
			if err := run("-setsecurewebproxy", svc, ss.HTTPSHost, portStr); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("setsecurewebproxy %q: %w", svc, err)
				}
			}
		} else {
			if err := run("-setsecurewebproxystate", svc, "off"); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("setsecurewebproxystate %q off: %w", svc, err)
				}
			}
		}
		// Restore the bypass list. A snapshot from an older version has none: leave the list as it is.
		if ss.BypassSaved {
			list := ss.BypassDomains
			if len(list) == 0 {
				list = []string{"Empty"} // networksetup's word for "clear the list"
			}
			if err := run(append([]string{"-setproxybypassdomains", svc}, list...)...); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("setproxybypassdomains %q: %w", svc, err)
			}
		}
		// Revert HTTP
		if ss.HTTPEnabled && ss.HTTPHost != "" {
			portStr := strconv.Itoa(ss.HTTPPort)
			if err := run("-setwebproxy", svc, ss.HTTPHost, portStr); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("setwebproxy %q: %w", svc, err)
				}
			}
		} else {
			if err := run("-setwebproxystate", svc, "off"); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("setwebproxystate %q off: %w", svc, err)
				}
			}
		}
	}

	// Always remove the state file, even if some services failed to revert.
	os.Remove(statePath) //nolint:errcheck
	return firstErr
}

func isSetOS(host string, port int) (bool, error) {
	svcs, err := listServices()
	if err != nil {
		return false, err
	}
	for _, svc := range svcs {
		out, err := runNS("-getsecurewebproxy", svc)
		if err != nil {
			continue
		}
		en, h, p := parseProxyOutput(string(out))
		if en && h == host && p == port {
			return true, nil
		}
	}
	return false, nil
}
