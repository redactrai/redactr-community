// Package testutil holds helpers that tests of several packages share.
package testutil

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/redactrai/redactr-community/internal/certgen"
	"github.com/redactrai/redactr-community/internal/config"
)

// CaptureStderr runs fn and returns what it wrote to stderr and stdout.
func CaptureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	os.Stdout, os.Stderr = w, w
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	fn()
	os.Stdout, os.Stderr = stdout, stderr
	w.Close()
	return <-done
}

// GenCA makes a CA in dir, at the file names that redactr uses, and returns it
// with the path of its certificate file.
func GenCA(t *testing.T, dir string) (*certgen.CA, string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, filepath.Base(config.CAPath())), filepath.Join(dir, filepath.Base(config.CAKeyPath()))
	ca, err := certgen.GenerateCA(cert, key)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	return ca, cert
}
