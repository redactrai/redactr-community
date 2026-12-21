package proxy

import (
	"net/http"
	"os"
	"time"
)

// A direct (non-proxy) request to identityPath tells a Redactr proxy apart from
// any other program that listens on the same port, and reports its mode.
const (
	identityPath   = "/__redactr"
	identityHeader = "X-Redactr-Proxy"
	modeHeader     = "X-Redactr-Mode"
	modeStrict     = "strict"
	modeStandard   = "standard"
)

// StrictEnv reports whether the environment asks for strict mode.
func StrictEnv() bool { return os.Getenv("REDACTR_STRICT") == "1" }

func identityHandler(strict bool) http.HandlerFunc {
	mode := modeStandard
	if strict {
		mode = modeStrict
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != identityPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set(identityHeader, "1")
		w.Header().Set(modeHeader, mode)
	}
}

// Probe reports whether a Redactr proxy listens on hostport, and whether it is
// in strict mode. A proxy that does not say counts as not strict.
func Probe(hostport string) (found, strict bool) {
	// Transport without Proxy: HTTP_PROXY in the environment must not apply.
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	resp, err := client.Get("http://" + hostport + identityPath)
	if err != nil {
		return false, false
	}
	resp.Body.Close()
	found = resp.Header.Get(identityHeader) == "1"
	return found, found && resp.Header.Get(modeHeader) == modeStrict
}

// IsRedactr reports whether a Redactr proxy listens on hostport.
func IsRedactr(hostport string) bool {
	found, _ := Probe(hostport)
	return found
}
