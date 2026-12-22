package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// secretsToMask puts the longer ones first, or a shorter part would leave the rest behind.
func secretsToMask(secrets []string) []string {
	out := slices.Clone(secrets)
	slices.SortFunc(out, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return slices.DeleteFunc(slices.Compact(out), func(s string) bool { return s == "" })
}

// escapeStarts are the characters by which a server may begin another spelling of one: in JSON, in a URL, a space in a
// query, and in HTML.
const escapeStarts = `\%+&`

// longestEscape is the most that one byte of a secret can take: `\u002b` in JSON, `&#x0002b;` in HTML.
const longestEscape = 10

// spelled finds the secret at the start of data, whatever mix of escapes spells it, and says how much of data it takes;
// 0 when it is not there. More says that it may be there once more of the data has come.
func spelled(data []byte, secret string) (length int, more bool) {
	type place struct{ data, secret int }
	places := []place{{}}
	for i := 0; i < len(places); i++ {
		at := places[i]
		if at.secret == len(secret) {
			length = max(length, at.data)
			continue
		}
		rest, want := data[at.data:], secret[at.secret:]
		if len(rest) == 0 {
			more = true
			continue
		}
		step := func(taken, matched int) {
			// A secret with the escapes' own characters can be read in more than one way.
			if next := (place{at.data + taken, at.secret + matched}); !slices.Contains(places[i:], next) {
				places = append(places, next)
			}
		}
		if rest[0] == want[0] {
			step(1, 1)
		}
		if strings.IndexByte(escapeStarts, rest[0]) < 0 {
			continue
		}
		text, taken, cut := unescape(rest)
		more = more || cut
		if text != "" && strings.HasPrefix(want, text) {
			step(taken, len(text))
		}
	}
	return length, more
}

// unescape reads one escape and says what it stands for and how long it is. Cut means that the data ends inside it.
func unescape(data []byte) (text string, taken int, cut bool) {
	hex := func(from, digits int) (n uint64, ok, cut bool) {
		have := data[min(from, len(data)):min(from+digits, len(data))]
		if len(have) == 0 {
			return 0, false, true
		}
		n, err := strconv.ParseUint(string(have), 16, 32)
		return n, err == nil && len(have) == digits, err == nil && len(have) < digits
	}
	switch data[0] {
	case '+':
		return " ", 1, false
	case '%':
		n, ok, cut := hex(1, 2)
		if ok {
			return string([]byte{byte(n)}), 3, false
		}
		return "", 0, cut
	case '\\':
		if len(data) == 1 {
			return "", 0, true
		}
		if data[1] != 'u' {
			if i := strings.IndexByte(`"\/bfnrt`, data[1]); i >= 0 {
				return "\"\\/\b\f\n\r\t"[i : i+1], 2, false
			}
			return "", 0, false
		}
		n, ok, cut := hex(2, 4)
		if !ok {
			return "", 0, cut
		}
		if !utf16.IsSurrogate(rune(n)) {
			return string(rune(n)), 6, false
		}
		if rest := data[6:]; len(rest) < 2 {
			return "", 0, bytes.HasPrefix([]byte(`\u`), rest)
		} else if string(rest[:2]) != `\u` {
			return "", 0, false
		}
		low, ok, cut := hex(8, 4)
		if r := utf16.DecodeRune(rune(n), rune(low)); ok && r != utf8.RuneError {
			return string(r), 12, false
		}
		return "", 0, cut
	case '&':
		name, _, ended := bytes.Cut(data[1:min(len(data), longestEscape)], []byte(";"))
		if !ended {
			return "", 0, len(data) < longestEscape && entityStart.Match(name)
		}
		if s := map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'"}[string(name)]; s != "" {
			return s, len(name) + 2, false
		}
		number, ok := strings.CutPrefix(string(name), "#")
		base := 10
		if strings.HasPrefix(strings.ToLower(number), "x") {
			number, base = number[1:], 16
		}
		if n, err := strconv.ParseUint(number, base, 21); ok && err == nil {
			return string(rune(n)), len(name) + 2, false
		}
	}
	return "", 0, false
}

var entityStart = regexp.MustCompile(`^#?[0-9A-Za-z]*$`)

func mayStart(c byte, secret string) bool {
	return c == secret[0] || strings.IndexByte(escapeStarts, c) >= 0
}

// maskBytes overwrites every secret with asterisks of the same length, so Content-Length stays true.
func maskBytes(data []byte, secrets []string) (found bool) { return maskFrom(data, len(data), secrets) }

// maskFrom overwrites those that start before end.
func maskFrom(data []byte, end int, secrets []string) (found bool) {
	for _, s := range secrets {
		for i := 0; i < end; i++ {
			if !mayStart(data[i], s) {
				continue
			}
			if n, _ := spelled(data[i:], s); n > 0 {
				found = true
				for j := range n {
					data[i+j] = '*'
				}
				i += n - 1
			}
		}
	}
	return found
}

var errAnswerBroken = errors.New("the vendor's answer broke off")

// maskReader masks a stream. It holds back only bytes that may be the start of a secret, so events of a stream pass
// at once.
type maskReader struct {
	src     io.ReadCloser
	secrets []string
	onFound func()
	ready   []byte
	held    []byte
	err     error
	buf     []byte
}

func newMaskReader(src io.ReadCloser, secrets []string, onFound func()) io.ReadCloser {
	return &maskReader{src: src, secrets: secrets, onFound: onFound, buf: make([]byte, 32<<10)}
}

func (m *maskReader) Read(p []byte) (int, error) {
	for len(m.ready) == 0 {
		if m.err != nil {
			return 0, m.err
		}
		n, err := m.src.Read(m.buf)
		m.err = err
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
			// Go's text may quote what the vendor sent.
			m.err = errAnswerBroken
		}
		data := append(m.held, m.buf[:n]...)
		keep := 0
		if err == nil {
			// Before anything is masked: a whole secret in the held part may be the start of a longer one.
			keep = m.partial(data)
		} else if !errors.Is(err, io.EOF) {
			// A stream cut inside a credential must not deliver the first part of it.
			data = data[:len(data)-m.partial(data)]
		}
		if maskFrom(data, len(data)-keep, m.secrets) {
			m.onFound()
		}
		m.ready = data[:len(data)-keep]
		m.held = bytes.Clone(data[len(data)-keep:])
	}
	n := copy(p, m.ready)
	m.ready = m.ready[n:]
	return n, nil
}

// partial is the length of the longest end of data that may begin a secret.
func (m *maskReader) partial(data []byte) int {
	longest := 0
	for _, s := range m.secrets {
		for i := max(0, len(data)-longestEscape*len(s)); i < len(data)-longest; i++ {
			if !mayStart(data[i], s) {
				continue
			}
			if _, more := spelled(data[i:], s); more {
				longest = len(data) - i
				break
			}
		}
	}
	return longest
}

func (m *maskReader) Close() error { return m.src.Close() }
