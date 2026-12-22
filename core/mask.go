package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// maskPatterns lists the spellings in which a server may echo a value it received.
func maskPatterns(secrets []string) [][]byte {
	var out [][]byte
	for _, s := range secrets {
		if s == "" {
			continue
		}
		quoted, err := json.Marshal(s)
		if err != nil {
			continue
		}
		inJSON := strings.Trim(string(quoted), `"`)
		query := url.QueryEscape(s)
		for _, v := range []string{
			s, inJSON, strings.ReplaceAll(inJSON, "/", `\/`), html.EscapeString(s),
			query, url.PathEscape(s), percentEscape.ReplaceAllStringFunc(query, strings.ToLower),
		} {
			if !slices.ContainsFunc(out, func(b []byte) bool { return string(b) == v }) {
				out = append(out, []byte(v))
			}
		}
	}
	// A longer spelling first, or its shorter part would leave the rest behind.
	slices.SortFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// maskBytes overwrites every pattern with asterisks of the same length, so Content-Length stays true.
func maskBytes(data []byte, patterns [][]byte) (found bool) {
	for _, p := range patterns {
		for from := 0; ; {
			i := bytes.Index(data[from:], p)
			if i < 0 {
				break
			}
			found = true
			for j := range p {
				data[from+i+j] = '*'
			}
			from += i + len(p)
		}
	}
	return found
}

var errAnswerBroken = errors.New("the vendor's answer broke off")

// maskReader masks a stream. It holds back only bytes that may be the start of a pattern, so events of a stream pass
// at once.
type maskReader struct {
	src      io.ReadCloser
	patterns [][]byte
	onFound  func()
	ready    []byte
	held     []byte
	err      error
	buf      []byte
}

func newMaskReader(src io.ReadCloser, patterns [][]byte, onFound func()) io.ReadCloser {
	return &maskReader{src: src, patterns: patterns, onFound: onFound, buf: make([]byte, 32<<10)}
}

func (m *maskReader) Read(p []byte) (int, error) {
	for len(m.ready) == 0 {
		if m.err != nil {
			return 0, m.err
		}
		n, err := m.src.Read(m.buf)
		m.err = err
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
			// Go's text may quote what the vendor sent, and reverse_proxy logs it.
			m.err = errAnswerBroken
		}
		data := append(m.held, m.buf[:n]...)
		if maskBytes(data, m.patterns) {
			m.onFound()
		}
		keep := 0
		if err == nil {
			keep = m.partial(data)
		} else if !errors.Is(err, io.EOF) {
			// A stream cut inside a credential must not deliver the first part of it.
			data = data[:len(data)-m.partial(data)]
		}
		m.ready = data[:len(data)-keep]
		m.held = bytes.Clone(data[len(data)-keep:])
	}
	n := copy(p, m.ready)
	m.ready = m.ready[n:]
	return n, nil
}

// partial is the length of the longest end of data that begins a pattern.
func (m *maskReader) partial(data []byte) int {
	longest := 0
	for _, p := range m.patterns {
		for n := min(len(p)-1, len(data)); n > longest; n-- {
			if bytes.HasSuffix(data, p[:n]) {
				longest = n
				break
			}
		}
	}
	return longest
}

func (m *maskReader) Close() error { return m.src.Close() }
