package core

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

const maxTargetLength = 16 << 10

// Param is one decoded query parameter.
type Param struct{ Name, Value string }

// Target is a request target in a canonical spelling. Only punctuation inside a parameter may be escaped or not, as
// clients differ there; rules see it decoded. Raw is what the vendor receives, byte for byte, so
// the rule and the vendor cannot read two different paths.
type Target struct {
	Raw      string
	Path     string
	RawQuery string
	Segments []string
	raw      []string
	Query    []Param
}

// ParseTarget refuses every spelling that some server might resolve to another path: dot segments, empty segments,
// needless or lowercase percent-encoding, encoded separators, backslashes, matrix parameters and non-UTF-8 bytes.
func ParseTarget(raw string) (*Target, *Failure) {
	bad := RefuseStatus("target-not-canonical", 400)
	if len(raw) == 0 || len(raw) > maxTargetLength || raw[0] != '/' {
		return nil, bad
	}
	path, query, hasQuery := strings.Cut(raw, "?")
	t := &Target{Raw: raw, Path: path, RawQuery: query}
	parts := strings.Split(path[1:], "/")
	t.raw = parts
	for i, part := range parts {
		if part == "" && (i != len(parts)-1) {
			return nil, bad
		}
		segment, ok := decodeSegment(part)
		if !ok || segment == "." || segment == ".." {
			return nil, bad
		}
		t.Segments = append(t.Segments, segment)
	}
	if hasQuery {
		params, ok := parsePairs(query, "")
		if !ok {
			return nil, RefuseStatus("query-not-canonical", 400)
		}
		t.Query = params
	}
	return t, nil
}

func unreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0
}

func upperHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func decodeSegment(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '%' {
			// ';' is legal in a path but starts a parameter some servers drop.
			if !unreserved(c) && strings.IndexByte("!$&'()*+,=:@", c) < 0 {
				return "", false
			}
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		hi, ok1 := upperHex(s[i+1])
		lo, ok2 := upperHex(s[i+2])
		c = hi<<4 | lo
		if !ok1 || !ok2 || unreserved(c) || c < 0x20 || c == 0x7f || strings.IndexByte(`/\%;?#`, c) >= 0 {
			return "", false
		}
		b.WriteByte(c)
		i += 2
	}
	return b.String(), utf8.ValidString(b.String())
}

// lineCharacters may stand in a text of more lines.
const lineCharacters = "\t\r\n"

func hasControl(s, except string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return (r == 0x7f || r < 0x20) && !strings.ContainsRune(except, r) })
}

// parsePairs reads a query or a form. Names must be plain; a value may use any valid percent-encoding, because clients
// differ there and the value is compared after decoding. Of the control characters it may have those in allowed.
func parsePairs(s, allowed string) ([]Param, bool) {
	var out []Param
	for _, pair := range strings.Split(s, "&") {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" || strings.ContainsAny(pair, ";#") {
			return nil, false
		}
		name, err1 := url.QueryUnescape(name)
		value, err2 := url.QueryUnescape(value)
		if err1 != nil || err2 != nil || !utf8.ValidString(value) || !plainName(name) || hasControl(value, allowed) {
			return nil, false
		}
		out = append(out, Param{name, value})
	}
	return out, true
}

func plainName(name string) bool {
	for i := 0; i < len(name); i++ {
		if !unreserved(name[i]) && strings.IndexByte("[]$:", name[i]) < 0 {
			return false
		}
	}
	return name != ""
}
