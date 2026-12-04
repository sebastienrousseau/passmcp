// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package telemetry

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Mask replaces secret material in output.
const Mask = "***"

// Redactor scrubs known secrets and secret-bearing fields from strings,
// headers and URLs before they reach a report or a log.
type Redactor struct {
	mu sync.RWMutex
	// secrets are the registered secrets, longest first; secretMask masks
	// each in that order, raw then URL-escaped.
	secrets    []string
	secretSet  map[string]bool
	secretMask maskSet
	// personal holds personal-data values registered from result-bearing
	// responses (see personal.go), masked like secrets.
	personal     []string
	personalSet  map[string]bool
	personalMask maskSet
	keepPersonal map[string]bool

	// cmu guards counts, which String updates while holding mu for
	// reading.
	cmu    sync.Mutex
	counts map[string]int
}

// sensitiveHeaders are always masked regardless of value.
var sensitiveHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "x-auth-token": true, "x-access-token": true,
}

// sensitiveParams are query or form parameters whose values are masked.
var sensitiveParams = map[string]bool{
	"code": true, "state": true, "access_token": true, "refresh_token": true, "client_secret": true,
	"code_verifier": true, "token": true, "api_key": true, "apikey": true, "password": true,
}

// Add registers a secret value. Empty and very short values are ignored so
// the redactor cannot be tricked into masking every "a".
func (r *Redactor) Add(secret string) {
	if len(secret) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.secretSet[secret] {
		return
	}
	if r.secretSet == nil {
		r.secretSet = map[string]bool{}
	}
	r.secretSet[secret] = true
	// Longest first so a secret that contains another is masked whole;
	// among equal lengths, first registered first.
	at := longestFirstIndex(r.secrets, secret)
	r.secrets = slices.Insert(r.secrets, at, secret)
	forms := []string{secret}
	if esc := url.QueryEscape(secret); esc != secret {
		forms = append(forms, esc)
	}
	r.secretMask.insert(at, forms)
}

// longestFirstIndex is where v goes in list, which is ordered longest
// first: after every value at least as long.
func longestFirstIndex(list []string, v string) int {
	return sort.Search(len(list), func(i int) bool { return len(list[i]) < len(v) })
}

// String masks registered secrets inside s.
func (r *Redactor) String(s string) string {
	if r == nil {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, _ = r.secretMask.apply(s)
	return r.maskPersonalValues(s)
}

// SensitiveHeader reports whether a header's value is a credential by its
// name alone. The recorder masks such values wherever they are printed,
// and internal/creds registers the operator's --header values by the same
// rule, so a server echoing one in a body is masked too.
func SensitiveHeader(name string) bool {
	lname := strings.ToLower(name)
	if sensitiveHeaders[lname] {
		return true
	}
	for _, part := range []string{"secret", "token", "key", "password", "passwd", "auth"} {
		if strings.Contains(lname, part) {
			return true
		}
	}
	return false
}

// Header masks a header value by name policy, then by registered secrets.
func (r *Redactor) Header(name, value string) string {
	if SensitiveHeader(name) {
		return maskKeepScheme(value)
	}
	return r.String(value)
}

// maskKeepScheme keeps "Bearer"/"Basic" so the report shows the scheme.
func maskKeepScheme(v string) string {
	if i := strings.IndexByte(v, ' '); i > 0 && i < 12 {
		return v[:i] + " " + Mask
	}
	return Mask
}

// URL masks sensitive query parameters and registered secrets in a URL.
func (r *Redactor) URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return r.String(raw)
	}
	if u.User != nil {
		u.User = url.UserPassword(u.User.Username(), Mask)
	}
	q := u.Query()
	changed := false
	for k := range q {
		if sensitiveParams[strings.ToLower(k)] {
			q.Set(k, Mask)
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return r.String(u.String())
}

// sensitiveJSONKeys are masked inside JSON bodies and their values
// registered as secrets, so a token issued mid-run is masked everywhere it
// appears afterwards.
var sensitiveJSONKeys = map[string]bool{
	"access_token": true, "refresh_token": true, "id_token": true, "client_secret": true,
	"registration_access_token": true, "code": true, "code_verifier": true, "password": true, "api_key": true, "secret": true,
}

// JSON masks sensitive keys in a JSON document (recursively) and registers
// their values. Non-JSON input is returned through String.
func (r *Redactor) JSON(body []byte) string {
	v, ok := decodeJSON(body)
	if !ok {
		return r.String(string(body))
	}
	return r.maskedJSON(v, body)
}

// maskedJSON masks the decoded document v of body by key, registering
// what it masks, and renders it through String.
func (r *Redactor) maskedJSON(v any, body []byte) string {
	v = r.maskValue(v)
	out, err := encodeJSON(v)
	if err != nil {
		return r.String(string(body))
	}
	return r.String(string(out))
}

// decodeJSON parses body as exactly one JSON value, as json.Unmarshal
// would, but keeps each number as the text the server wrote. Decoding into
// float64 rewrote an id above 2^53 as a different id, which is evidence a
// report must not alter.
//
// json.Valid runs first, as it does inside json.Unmarshal: it rejects
// trailing data, and it rejects a truncated body without the decoder's
// buffering.
func decodeJSON(body []byte) (any, bool) {
	if !json.Valid(body) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil, false
	}
	return v, true
}

// encodeJSON marshals v without HTML escaping, so "<a>&" in a server's
// body reads as "<a>&" in the report rather than "\u003ca\u003e\u0026".
// Every renderer escapes for its own medium.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (r *Redactor) maskValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if sensitiveJSONKeys[strings.ToLower(k)] {
				if s, ok := val.(string); ok {
					r.Add(s)
				}
				t[k] = Mask
				continue
			}
			t[k] = r.maskValue(val)
		}
		return t
	case []any:
		for i := range t {
			t[i] = r.maskValue(t[i])
		}
		return t
	}
	return v
}

// JSONOrKeys masks a JSON body by key, falling back to a textual sweep for
// sensitive key names when the body does not parse — which is what happens
// to a body truncated at the capture cap. Without the fallback a token in a
// body larger than the cap would reach the report in the clear.
func (r *Redactor) JSONOrKeys(body []byte) string {
	if v, ok := decodeJSON(body); ok {
		return r.maskedJSON(v, body)
	}
	return r.String(r.maskJSONKeysTextually(string(body)))
}

// maskJSONKeysTextually replaces the value following any sensitive key in a
// JSON-ish document, registering each value it finds as a secret. It works
// on invalid JSON precisely because it never parses: it scans for
// "key" : "value" and rewrites the value.
func (r *Redactor) maskJSONKeysTextually(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		q := strings.IndexByte(s[i:], '"')
		if q < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		q += i
		end := closingQuote(s, q+1)
		if end >= len(s) {
			b.WriteString(s[i:])
			return b.String()
		}
		key := s[q+1 : end]
		b.WriteString(s[i : end+1])
		i = end + 1
		if !sensitiveJSONKeys[strings.ToLower(key)] {
			continue
		}
		// Skip whitespace and the colon, then mask the value that follows.
		j, ok := stringValueAfterKey(s, i)
		if !ok {
			continue
		}
		vEnd := closingQuote(s, j+1)
		r.Add(s[j+1 : min(vEnd, len(s))])
		b.WriteString(s[i:j])
		b.WriteString(`"` + Mask + `"`)
		if vEnd < len(s) {
			i = vEnd + 1
		} else {
			i = len(s)
		}
	}
	return b.String()
}

// closingQuote returns the index of the quote that closes a JSON string
// whose contents start at from, stepping over backslash escapes. It is
// len(s) or beyond when the string is unterminated.
func closingQuote(s string, from int) int {
	end := from
	for end < len(s) && s[end] != '"' {
		if s[end] == '\\' {
			end++
		}
		end++
	}
	return end
}

// stringValueAfterKey finds the opening quote of a string value that
// follows a key ending at i: optional whitespace, a colon, optional
// whitespace, then '"'. ok is false for anything else, including a value
// that is not a string.
func stringValueAfterKey(s string, i int) (int, bool) {
	j := skipJSONSpace(s, i)
	if j >= len(s) || s[j] != ':' {
		return 0, false
	}
	j = skipJSONSpace(s, j+1)
	if j >= len(s) || s[j] != '"' {
		return 0, false
	}
	return j, true
}

// skipJSONSpace returns the first index at or after j that is not JSON
// whitespace.
func skipJSONSpace(s string, j int) int {
	for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
		j++
	}
	return j
}

// Form masks sensitive keys in an x-www-form-urlencoded body.
func (r *Redactor) Form(body string) string {
	vals, err := url.ParseQuery(body)
	if err != nil {
		return r.String(body)
	}
	for k := range vals {
		if sensitiveParams[strings.ToLower(k)] {
			vals.Set(k, Mask)
		}
	}
	return r.String(vals.Encode())
}
