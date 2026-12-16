package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/redactrai/redactr-community/internal/scanner"
)

// The request body is never re-serialized: key order and every unchanged byte
// survive (providers reject rewritten tool schemas and billing blocks). We parse
// it with byte positions and splice in only the string literals that changed.

const maxDepth = 1000

var errNotJSON = errors.New("body is not JSON: not inspected")

type node struct {
	start, end int // byte range of the value in the body
	str        *string
	keys       []string // object member names, parallel to kids
	kids       []*node
	object     bool
}

func (n *node) field(key string) *node {
	for i, k := range n.keys {
		if k == key {
			return n.kids[i]
		}
	}
	return nil
}

func (n *node) text(key string) string {
	if f := n.field(key); f != nil && f.str != nil {
		return *f.str
	}
	return ""
}

// parse reads the next value from dec, recording where it sits in body.
func parse(dec *json.Decoder, body []byte, depth int) (*node, error) {
	if depth > maxDepth {
		return nil, errNotJSON
	}
	from := int(dec.InputOffset())
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	for from < len(body) && strings.IndexByte(" \t\r\n,:", body[from]) >= 0 {
		from++
	}
	n := &node{start: from}
	switch v := tok.(type) {
	case string:
		n.str = &v
	case json.Delim:
		n.object = v == '{'
		for dec.More() {
			if n.object {
				k, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := k.(string)
				n.keys = append(n.keys, key)
			}
			kid, err := parse(dec, body, depth+1)
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, kid)
		}
		if _, err := dec.Token(); err != nil { // closing delimiter
			return nil, err
		}
	}
	n.end = int(dec.InputOffset())
	return n, nil
}

type edit struct {
	start, end int
	repl       []byte
}

// Finder locates the parts of a string to redact.
type Finder interface {
	// Spans scans free text.
	Spans(text string) []scanner.Span
	// SpansKeyed scans a value that has a name.
	SpansKeyed(key, value string) []scanner.Span
	// CredentialSpans scans a value that the provider reads, such as a URL.
	CredentialSpans(text string) []scanner.Span
}

type redactor struct {
	find  Finder
	edits []edit // in body order
	count int
}

// replace records a new value for the string node.
func (r *redactor) replace(n *node, s string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // encoding a string cannot fail
	r.edits = append(r.edits, edit{n.start, n.end, bytes.TrimRight(buf.Bytes(), "\n")})
}

// isBase64DataURL reports whether s is a data URL whose whole payload is base64.
// The prefix alone proves nothing: plain text can follow it.
func isBase64DataURL(s string) bool {
	if !strings.HasPrefix(s, "data:") {
		return false
	}
	head, _, found := strings.Cut(s[:min(len(s), 200)], ",")
	if !found || !strings.HasSuffix(head, ";base64") {
		return false
	}
	payload := s[len(head)+1:]
	if _, err := base64.StdEncoding.DecodeString(payload); err == nil {
		return true
	}
	_, err := base64.RawStdEncoding.DecodeString(payload) // no padding
	return err == nil
}

// str redacts one string value. key, when set, is its member name in tool data:
// it gives keyword rules their context ({"password": "..."}).
func (r *redactor) str(n *node, key string) {
	s := *n.str
	// Inline binary (images, audio, PDFs) cannot be scanned as text.
	if isBase64DataURL(s) {
		return
	}
	if key == "" {
		r.apply(n, r.find.Spans(s))
		return
	}
	r.apply(n, r.find.SpansKeyed(key, s))
}

// credentials redacts only certain credentials, in a value that the provider
// reads and that other rules would break.
func (r *redactor) credentials(n *node) {
	if !isBase64DataURL(*n.str) {
		r.apply(n, r.find.CredentialSpans(*n.str))
	}
}

func (r *redactor) apply(n *node, spans []scanner.Span) {
	if len(spans) == 0 {
		return
	}
	r.count += len(spans)
	r.replace(n, scanner.Apply(*n.str, spans))
}

// data redacts every string in free-form tool input and output.
func (r *redactor) data(n *node, key string) {
	if n.str != nil {
		r.str(n, key)
		return
	}
	for i, kid := range n.kids {
		if n.object {
			key = n.keys[i]
		}
		r.data(kid, key)
	}
}

// arguments handles tool arguments that are JSON encoded inside a string.
func (r *redactor) arguments(n *node) {
	if n.str == nil {
		r.data(n, "")
		return
	}
	inner := &redactor{find: r.find}
	out, err := inner.rewrite([]byte(*n.str), inner.data)
	if err != nil {
		r.str(n, "")
		return
	}
	if inner.count > 0 {
		r.count += inner.count
		r.replace(n, string(out))
	}
}

// Members of message content that carry structure, not user text.
var structural = map[string]bool{
	"type": true, "role": true, "id": true, "name": true, "status": true,
	"tool_use_id": true, "tool_call_id": true, "call_id": true, "file_id": true, "tool_id": true,
	"caller": true, "server_name": true, "namespace": true, "encrypted_index": true,
	"cache_control": true, "signature": true, "thoughtSignature": true, "thought_signature": true,
	"encrypted_content": true, "reasoning_opaque": true,
	"container_id": true, "approval_request_id": true, "tool_name": true,
}

// Exempt members that are checked for the shape their name promises, so that the
// name alone hides nothing.
var (
	urlMembers    = map[string]bool{"image_url": true, "url": true, "uri": true, "file_uri": true, "fileUri": true, "file_url": true}
	schemaMembers = map[string]bool{"tools": true, "input_schema": true, "output_schema": true, "parameters": true, "schema": true}
	tokenMembers  = map[string]bool{"format": true, "detail": true, "media_type": true, "mime_type": true, "mimeType": true, "content_type": true}
)

// isToken reports whether s can be a keyword such as "csv" or "image/png".
func isToken(s string) bool { return len(s) <= 64 && !strings.ContainsAny(s, " \t\r\n") }

// Values of "format" that mark an object's "data" as base64 audio.
var audioFormats = map[string]bool{
	"wav": true, "mp3": true, "flac": true, "opus": true, "aac": true, "ogg": true,
	"m4a": true, "webm": true, "pcm16": true, "g711_ulaw": true, "g711_alaw": true,
}

// content redacts message content: any string that is not structural.
func (r *redactor) content(n *node) {
	if n.str != nil {
		r.str(n, "")
		return
	}
	if !n.object {
		for _, kid := range n.kids {
			r.content(kid)
		}
		return
	}
	// Signed or encrypted reasoning: any change makes the provider reject it.
	switch t := n.text("type"); {
	case t == "thinking", t == "redacted_thinking", t == "reasoning",
		strings.HasPrefix(t, "reasoning."): // reasoning_details entries
		return
	}
	binary := n.text("type") == "base64" || n.field("mimeType") != nil || n.field("mime_type") != nil || audioFormats[n.text("format")]
	for i, kid := range n.kids {
		switch key := n.keys[i]; {
		case urlMembers[key]:
			if kid.str != nil {
				r.credentials(kid)
			} else {
				r.content(kid)
			}
		case schemaMembers[key]:
			if kid.str != nil { // a schema is an object or a list
				r.str(kid, "")
			}
		case tokenMembers[key]:
			// An object here is a response format, which is a schema.
			if kid.str != nil && isToken(*kid.str) {
				r.credentials(kid)
			} else if kid.str != nil {
				r.str(kid, "")
			}
		case structural[key]:
		case key == "data" && binary:
		case key == "result" && n.text("type") == "image_generation_call": // base64
		case (key == "variables" || key == "attributes" || key == "output") && kid.object:
			r.free(kid, "")
		case key == "arguments":
			r.arguments(kid)
		case key == "input" && kid.str != nil:
			r.str(kid, "")
		case key == "input" || key == "args" || key == "response" || key == "action":
			r.data(kid, "")
		default:
			r.content(kid)
		}
	}
}

// free redacts a free-form container, where member names belong to the user.
// Typed API parts inside it keep their structure.
func (r *redactor) free(n *node, key string) {
	if n.str != nil {
		r.str(n, key)
		return
	}
	if t := n.text("type"); strings.HasPrefix(t, "input_") || t == "computer_screenshot" {
		r.content(n)
		return
	}
	for i, kid := range n.kids {
		if n.object {
			key = n.keys[i]
		}
		r.free(kid, key)
	}
}

// billingMarker matches a whole Claude Code billing marker: one line of
// key=value pairs. Anything else after the prefix is scanned.
var billingMarker = regexp.MustCompile(`^x-anthropic-billing-header:(?: ?[A-Za-z0-9_]+=[A-Za-z0-9._-]*;)+$`)

// system redacts a top-level "system" value. The billing marker there is a
// reserved control block that the provider rejects if it changes.
func (r *redactor) system(n *node) {
	isMarker := func(n *node) bool { return n != nil && n.str != nil && billingMarker.MatchString(*n.str) }
	switch {
	case isMarker(n):
	case n.str != nil || n.object:
		r.content(n)
	default:
		for _, block := range n.kids {
			if block.text("type") != "text" || !isMarker(block.field("text")) {
				r.content(block)
			}
		}
	}
}

// request redacts the user-content fields of one API request object. Everything
// else (model, tools, metadata, ...) is left untouched. top marks the body's own
// object, as opposed to a request wrapped inside it.
func (r *redactor) request(n *node, top bool) {
	if !n.object {
		return
	}
	for i, kid := range n.kids {
		switch n.keys[i] {
		case "system":
			if top {
				r.system(kid)
			} else {
				r.content(kid)
			}
		case "instructions", "prompt", "suffix", "input", "messages", "contents", "content",
			"prediction", "systemInstruction", "system_instruction":
			r.content(kid)
		case "request", "batch", "input_config", "inputConfig": // Gemini wrappers
			r.request(kid, false)
		case "requests": // batches
			if kid.object { // Gemini nests requests.requests
				r.request(kid, false)
				continue
			}
			for _, item := range kid.kids {
				if p := item.field("params"); p != nil {
					r.request(p, false)
				} else {
					r.request(item, false)
				}
			}
		}
	}
}

// rewrite parses body (one JSON value, or several as in JSON Lines), lets walk
// record edits, and returns the body with those edits applied.
func (r *redactor) rewrite(body []byte, walk func(*node, string)) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var roots []*node
	for {
		n, err := parse(dec, body, 0)
		if err == io.EOF && len(bytes.TrimSpace(body[dec.InputOffset():])) == 0 {
			break
		}
		if err != nil {
			return body, errNotJSON
		}
		roots = append(roots, n)
	}
	if len(roots) == 0 {
		return body, errNotJSON
	}
	for _, n := range roots {
		walk(n, "")
	}
	if len(r.edits) == 0 {
		return body, nil
	}
	var out bytes.Buffer
	last := 0
	for _, e := range r.edits {
		out.Write(body[last:e.start])
		out.Write(e.repl)
		last = e.end
	}
	out.Write(body[last:])
	return out.Bytes(), nil
}
