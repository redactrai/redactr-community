package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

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
	name       string   // the member name of this value, if it has one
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

// inside reports an end of input within a value as the error it is. Only the
// first token of a new top-level value may return io.EOF.
func inside(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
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
			name := ""
			if n.object {
				k, err := dec.Token()
				if err != nil {
					return nil, inside(err)
				}
				name, _ = k.(string)
				n.keys = append(n.keys, name)
			}
			kid, err := parse(dec, body, depth+1)
			if err != nil {
				return nil, inside(err)
			}
			kid.name = name
			n.kids = append(n.kids, kid)
		}
		if _, err := dec.Token(); err != nil { // closing delimiter
			return nil, inside(err)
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

// isMediaType reports a media type: text and JSON payloads are scanned.
func isMediaType(t string) bool {
	t = strings.ToLower(t)
	for _, p := range []string{"image/", "audio/", "video/", "application/pdf"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// isBase64DataURL reports whether s is a media data URL whose whole payload is base64.
// The prefix alone proves nothing: plain text can follow it.
func isBase64DataURL(s string) bool {
	if !strings.HasPrefix(s, "data:") {
		return false
	}
	head, _, found := strings.Cut(s[:min(len(s), 200)], ",")
	if !found || !strings.HasSuffix(head, ";base64") || !isMediaType(head[len("data:"):]) {
		return false
	}
	return isBase64(s[len(head)+1:])
}

// isBase64 reports whether s decodes as standard base64, padded or not, without
// decoding it. Like the decoder, it ignores line breaks.
func isBase64(s string) bool {
	chars, pad := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' || c == '\n':
		case c == '=':
			pad++
		case pad == 0 && (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'):
			chars++
		default:
			return false
		}
	}
	if pad == 0 {
		return chars%4 != 1
	}
	return pad <= 2 && (chars+pad)%4 == 0
}

// Media is never this short; a key or a password is.
const (
	minPayload    = 64
	minURLPayload = 256 // "-" and "_" also join ordinary words
)

var urlAlphabet = strings.NewReplacer("-", "+", "_", "/")

// payload redacts a value that its neighbours mark as inline binary. The mark
// is only trusted when the value is encoded like one.
func (r *redactor) payload(n *node) {
	if n.str == nil {
		r.content(n)
		return
	}
	if isPayload(*n.str) {
		return // no rule: a chance match would break the media
	}
	r.str(n, "")
}

// isPayload reports whether s is long enough and encoded like media.
func isPayload(s string) bool {
	return len(s) >= minPayload && isBase64(s) || len(s) >= minURLPayload && isBase64(urlAlphabet.Replace(s))
}

// isMedia reports whether the neighbours of member key mark it as inline binary:
// "data" beside a base64 or media type, or "bytes" in a "source" (Bedrock).
func isMedia(obj *node, key string) bool {
	switch key {
	case "data":
		return obj.text("type") == "base64" || obj.field("mimeType") != nil || obj.field("mime_type") != nil || audioFormats[obj.text("format")]
	case "bytes":
		return obj.name == "source"
	}
	return false
}

// str redacts one string value. key, when set, is its member name in tool data:
// it gives keyword rules their context ({"password": "..."}).
func (r *redactor) str(n *node, key string) {
	s := *n.str
	// Inline binary (images, audio, PDFs) cannot be scanned as text.
	if isBase64DataURL(s) || r.opaqueBase64(s, key) {
		return
	}
	if key == "" {
		r.apply(n, r.find.Spans(s))
		return
	}
	r.apply(n, r.find.SpansKeyed(key, s))
}

// mediaKeys name members that hold inline binary (Ollama images, llama.cpp
// multimodal_data).
var mediaKeys = map[string]bool{"data": true, "bytes": true, "images": true, "image": true,
	"file_data": true, "multimodal_data": true, "audio": true}

// hasMediaMagic reports a base64 value that starts with the magic bytes of media.
func hasMediaMagic(s string) bool {
	head := strings.NewReplacer("\r", "", "\n", "", "-", "+", "_", "/").Replace(s[:min(len(s), 64)])
	head = head[:len(head)/4*4]
	raw, err := base64.StdEncoding.DecodeString(head)
	if err != nil || len(raw) < 12 {
		return false
	}
	for _, m := range []string{"\x89PNG", "\xff\xd8\xff", "GIF8", "%PDF", "ID3", "OggS", "fLaC", "\xff\xfb", "\xff\xf3", "\x1aE\xdf\xa3"} {
		if strings.HasPrefix(string(raw), m) {
			return true
		}
	}
	b := string(raw)
	return b[:4] == "RIFF" && (b[8:12] == "WEBP" || b[8:12] == "WAVE" || b[8:12] == "AVI ") || b[4:8] == "ftyp"
}

// opaqueBase64 reports a whole-string base64 value that is media: it starts
// with media magic bytes or sits under a media member name. A rule would break
// it. A value that decodes to text with a credential in it is not opaque.
func (r *redactor) opaqueBase64(s, key string) bool {
	if !isPayload(s) || !mediaKeys[key] && !hasMediaMagic(s) {
		return false
	}
	s = strings.NewReplacer("\r", "", "\n", "", "-", "+", "_", "/").Replace(s)
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || !utf8.Valid(raw) {
		return true
	}
	return len(r.find.Spans(string(raw))) == 0 && (key == "" || len(r.find.SpansKeyed(key, s)) == 0)
}

// credentials redacts only certain credentials, in a value that the provider
// reads and that other rules would break.
func (r *redactor) credentials(n *node) {
	if !isBase64DataURL(*n.str) {
		r.apply(n, r.find.CredentialSpans(*n.str))
	}
}

// userinfo redacts only the password of user:pass@host in a URL. The path and
// query stay: a signed URL (sig=, token=, X-Amz-Signature=) breaks if they change.
func (r *redactor) userinfo(n *node) {
	u := *n.str
	if isBase64DataURL(u) {
		return
	}
	i := strings.Index(u, "://")
	if i < 0 {
		return
	}
	authority := i + 3 + strings.IndexAny(u[i+3:]+"/", "/?#")
	// Scan the authority alone: a later "@" in the path or query would otherwise
	// stretch the match past it.
	r.apply(n, r.find.CredentialSpans(u[:authority]))
}

func (r *redactor) apply(n *node, spans []scanner.Span) {
	if len(spans) == 0 {
		return
	}
	r.count += len(spans)
	r.replace(n, scanner.Apply(*n.str, spans))
}

// data redacts every string in free-form input and output, where member names
// belong to the user. With typedParts, typed API parts inside keep their
// structure.
func (r *redactor) data(n *node, key string, typedParts bool) {
	if n.str != nil {
		r.str(n, key)
		return
	}
	if typedParts {
		if t := n.text("type"); strings.HasPrefix(t, "input_") || t == "computer_screenshot" {
			r.content(n)
			return
		}
	}
	for i, kid := range n.kids {
		if n.object {
			key = n.keys[i]
			if kid.str != nil && isMedia(n, key) && isPayload(*kid.str) {
				continue
			}
		}
		r.data(kid, key, typedParts)
	}
}

// arguments handles tool arguments that are JSON encoded inside a string.
func (r *redactor) arguments(n *node) {
	if n.str == nil {
		r.data(n, "", false)
		return
	}
	inner := &redactor{find: r.find}
	out, err := inner.rewrite([]byte(*n.str), func(n *node) { inner.data(n, "", false) })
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
	"caller": true, "server_name": true, "namespace": true, "cache_control": true,
	"container_id": true, "approval_request_id": true, "tool_name": true,
}

// isOpaque reports a member that holds ciphertext or a signature of the
// provider. No rule runs on it: any change makes the provider reject the request.
func isOpaque(key string) bool {
	return strings.HasPrefix(key, "encrypted_") || key == "signature" || key == "reasoning_opaque" ||
		strings.HasSuffix(key, "Signature") || strings.HasSuffix(key, "_signature")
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
	for i, kid := range n.kids {
		switch key := n.keys[i]; {
		case urlMembers[key]:
			if kid.str != nil {
				r.userinfo(kid)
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
		case isOpaque(key) && kid.str != nil:
		case isMedia(n, key), key == "result" && n.text("type") == "image_generation_call":
			r.payload(kid)
		case mediaKeys[key] && !kid.object:
			items := kid.kids
			if kid.str != nil {
				items = []*node{kid}
			}
			for _, item := range items {
				if item.str != nil && r.opaqueBase64(*item.str, key) {
					continue
				}
				r.content(item)
			}
		case (key == "variables" || key == "attributes" || key == "output") && kid.object:
			r.data(kid, "", true)
		case key == "arguments":
			r.arguments(kid)
		case key == "input" || key == "args" || key == "response" || key == "action":
			r.data(kid, "", false)
		default:
			r.content(kid)
		}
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
		case "request", "batch", "input_config", "inputConfig", // Gemini wrappers
			"generateContentRequest", "generate_content_request": // countTokens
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
func (r *redactor) rewrite(body []byte, walk func(*node)) ([]byte, error) {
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
		walk(n)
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
