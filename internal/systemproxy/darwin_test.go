//go:build darwin

package systemproxy

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// fakeNS replaces networksetup. It records every call and never touches the system.
type fakeNS struct {
	calls  []string
	bypass string // output of -getproxybypassdomains
}

func (f *fakeNS) run(args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "-listallnetworkservices":
		return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n"), nil
	case "-getsecurewebproxy", "-getwebproxy":
		return []byte("Enabled: No\nServer: \nPort: 0\n"), nil
	case "-getproxybypassdomains":
		return []byte(f.bypass), nil
	}
	return nil, nil
}

func useFake(t *testing.T, f *fakeNS) {
	t.Helper()
	old := runNS
	runNS = f.run
	t.Cleanup(func() { runNS = old })
}

func (f *fakeNS) has(call string) bool {
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func TestBypassListRestored(t *testing.T) {
	f := &fakeNS{bypass: "*.corp.example\n10.0.0.0/8\nlocalhost\n"}
	useFake(t, f)
	st := filepath.Join(t.TempDir(), "state.json")
	if err := setOS("127.0.0.1", 8080, st); err != nil {
		t.Fatal(err)
	}
	snap, err := loadState(st)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"*.corp.example", "10.0.0.0/8", "localhost"}
	if !reflect.DeepEqual(snap.Services[0].BypassDomains, want) {
		t.Fatalf("saved bypass %v, want %v", snap.Services[0].BypassDomains, want)
	}
	f.calls = nil
	if err := revertOS(st); err != nil {
		t.Fatal(err)
	}
	if !f.has("-setproxybypassdomains Wi-Fi *.corp.example 10.0.0.0/8 localhost") {
		t.Errorf("bypass list not restored; calls: %q", f.calls)
	}
}

func TestEmptyBypassListRestoredAsEmpty(t *testing.T) {
	f := &fakeNS{bypass: "There aren't any bypass domains set on this service.\n"}
	useFake(t, f)
	st := filepath.Join(t.TempDir(), "state.json")
	if err := setOS("127.0.0.1", 8080, st); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := revertOS(st); err != nil {
		t.Fatal(err)
	}
	if !f.has("-setproxybypassdomains Wi-Fi Empty") {
		t.Errorf("empty list not restored; calls: %q", f.calls)
	}
}

func TestOldSnapshotLeavesBypassAlone(t *testing.T) {
	f := &fakeNS{}
	useFake(t, f)
	st := filepath.Join(t.TempDir(), "state.json")
	if err := saveState(st, &state{Services: []serviceState{{Name: "Wi-Fi"}}}); err != nil {
		t.Fatal(err)
	}
	if err := revertOS(st); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "-setproxybypassdomains") {
			t.Errorf("unexpected call %q", c)
		}
	}
}

type failBypassNS struct{ fakeNS }

func (f *failBypassNS) run(args ...string) ([]byte, error) {
	if args[0] == "-getproxybypassdomains" {
		f.calls = append(f.calls, strings.Join(args, " "))
		return nil, errors.New("exit status 1")
	}
	return f.fakeNS.run(args...)
}

func TestBypassReadFailureDoesNotAbort(t *testing.T) {
	f := &failBypassNS{}
	old := runNS
	runNS = f.run
	t.Cleanup(func() { runNS = old })
	st := filepath.Join(t.TempDir(), "state.json")
	if err := setOS("127.0.0.1", 8080, st); err != nil {
		t.Fatal(err)
	}
	if !f.has("-setwebproxy Wi-Fi 127.0.0.1 8080") {
		t.Errorf("proxy not set; calls: %q", f.calls)
	}
	snap, err := loadState(st)
	if err != nil || snap.Services[0].BypassSaved {
		t.Fatalf("snapshot %+v err %v", snap, err)
	}
	if err := revertOS(st); err != nil {
		t.Fatal(err)
	}
}
