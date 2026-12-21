package certgen

import (
	"path/filepath"
	"testing"
)

// A fresh install has no config folder yet.
func TestLoadOrCreateCA_createsMissingDir(t *testing.T) {
	d := filepath.Join(t.TempDir(), "new", "dir")
	if _, err := LoadOrCreateCA(filepath.Join(d, "ca.pem"), filepath.Join(d, "ca.key")); err != nil {
		t.Fatal(err)
	}
}
