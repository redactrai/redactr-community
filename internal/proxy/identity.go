package proxy

import (
	"net/http"
	"time"
)

// A direct (non-proxy) request to identityPath tells a Redactr proxy apart from
// any other program that listens on the same port.
const (
	identityPath   = "/__redactr"
	identityHeader = "X-Redactr-Proxy"
)

func identityHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != identityPath {
		http.NotFound(w, r)
		return
	}
	w.Header().Set(identityHeader, "1")
}

// IsRedactr reports whether a Redactr proxy listens on hostport.
func IsRedactr(hostport string) bool {
	// Transport without Proxy: HTTP_PROXY in the environment must not apply.
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	resp, err := client.Get("http://" + hostport + identityPath)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.Header.Get(identityHeader) == "1"
}
