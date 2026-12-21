package filescan_test

import (
	"path/filepath"
	"testing"

	"github.com/redactrai/redactr-community/internal/filescan"
	"github.com/redactrai/redactr-community/internal/scanner"
)

// A remote URL with credentials in .git config is a finding, not an email.
func TestScan_gitConfigURLCredentials(t *testing.T) {
	cases := map[string]string{
		"password":  "https://deploy:Sup3rS3cretPw99@github.com/acme/private.git",
		"token":     "https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/acme/private.git",
		"xaccess":   "https://x-access-token:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/acme/private.git",
		"port":      "https://deploy:Sup3rS3cretPw99@github.com:8443/acme/private.git",
		"tokenport": "https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@git.example.com:8443/acme/private.git",
	}
	for name, url := range cases {
		for _, rel := range []string{"config", filepath.Join("modules", "sub", "config")} {
			dir := t.TempDir()
			put(t, filepath.Join(dir, ".git", rel), []byte("[remote \"origin\"]\n\turl = "+url+"\n"))
			got, err := filescan.Scan(dir, scanner.New(), func(string) {})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Line != 2 || got[0].Label == "EMAIL" {
				t.Errorf("%s %s: findings=%v", name, rel, got)
			}
		}
	}
}

// An email in a hook comment is not a finding.
func TestScan_gitHookEmailIsNotAFinding(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\n# owner: dev@example.com\nexit 0\n"))
	got, _ := filescan.Scan(dir, scanner.New(), func(string) {})
	if len(got) != 0 {
		t.Errorf("findings=%v", got)
	}
}
