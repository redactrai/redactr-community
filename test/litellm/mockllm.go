// Command mockllm is a stand-in for a model provider. It records every request
// body it receives and answers with the last message's content.
//
//	GET /health    200
//	GET /requests  JSON list of the recorded bodies, as strings
//	POST *         records the body, returns a chat completion
//
// With MOCK_STATUS set, each POST is recorded and answered with that status and
// a JSON error. The test uses this as a detection service that fails.
package main

import (
	"cmp"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

var (
	mu     sync.Mutex
	bodies = []string{}
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Print(err)
	}
}

func handle(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		return
	case r.Method == http.MethodGet && r.URL.Path == "/requests":
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, bodies)
		return
	case r.Method != http.MethodPost:
		http.NotFound(w, r)
		return
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mu.Lock()
	bodies = append(bodies, string(raw))
	mu.Unlock()

	if code, err := strconv.Atoi(os.Getenv("MOCK_STATUS")); err == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"error":"injected failure"}`)
		return
	}

	var req struct {
		Messages []struct {
			Content any `json:"content"`
		} `json:"messages"`
	}
	var echo any = ""
	if json.Unmarshal(raw, &req) == nil && len(req.Messages) > 0 {
		echo = req.Messages[len(req.Messages)-1].Content
	}
	writeJSON(w, map[string]any{
		"id":      "chatcmpl-mock",
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   "mock-model",
		"choices": []any{map[string]any{
			"index":         0,
			"finish_reason": "stop",
			"message":       map[string]any{"role": "assistant", "content": echo},
		}},
		"usage": map[string]int{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
	})
}

func main() {
	port := cmp.Or(os.Getenv("PORT"), "8080")
	log.Print("mockllm listening on :" + port)
	log.Fatal(http.ListenAndServe(":"+port, http.HandlerFunc(handle)))
}
