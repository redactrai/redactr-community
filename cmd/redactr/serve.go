package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redactrai/redactr-community/internal/api"
	"github.com/redactrai/redactr-community/internal/detect"
	"github.com/redactrai/redactr-community/internal/scanner"
)

// defaultListen is where `redactr serve` binds without --listen.
const defaultListen = "127.0.0.1:5002"

// listenAddr parses the arguments of `redactr serve`.
func listenAddr(args []string) (string, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the caller prints the error
	addr := fs.String("listen", defaultListen, "address to listen on")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *addr == "" {
		return "", errors.New("--listen needs an address")
	}
	return *addr, nil
}

// isLoopback reports whether only this machine can reach addr.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// runServe runs the Presidio-compatible detection service until it gets a
// termination signal.
func runServe(args []string) {
	addr, err := listenAddr(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		fmt.Fprintln(os.Stderr, "usage: redactr serve [--listen host:port]")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
	if !isLoopback(addr) {
		fmt.Fprintf(os.Stderr, "WARNING: the service has no authentication. Anyone who can reach %s can use it.\n", addr)
	}
	// Read and write limits are generous: a request body can be 20 MB.
	srv := &http.Server{
		Handler:           api.New(detect.Regex(scanner.New())),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	// The handler is needed also as PID 1 in a container, which else ignores SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(grace)
	}()
	fmt.Printf("redactr service listening on %s\n", ln.Addr())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
	<-done
}
