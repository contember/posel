package core

import (
	"bytes"
	"context"
	"errors"
	"html"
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

const (
	// longestEntity leaves room for the longest name in HTML, which has 33 characters, and for zeros before a number.
	longestEntity = 40
	// longestEscape is the most that one byte of a secret can take: an entity whose `&` is written as `\u0026`.
	longestEscape = longestEntity + 6
)

// spelled finds the secret at the start of data, whatever mix of escapes spells it, and says how much of data it takes;
// 0 when it is not there. More says that it may be there once more of the data has come, over that a number in HTML is
// longer than the mask looks, so nobody knows. In a file an entity stands only for what it means, and
// such a number counts only at the start of data, whatever the secret: where a file ends says nothing about a secret.
func spelled(data []byte, secret string, file bool) (length int, more, over bool) {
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
		if text == "&" {
			length, cut, long := anyEntity(rest[taken:])
			more, over = more || cut, over || long && (!file || at.data == 0)
			if length > 0 && file {
				name := "&" + string(rest[taken:taken+length])
				if means := html.UnescapeString(name); means != name && strings.HasPrefix(want, means) {
					step(taken+length, len(means))
				}
			} else if length > 0 {
				_, size := utf8.DecodeRuneInString(want)
				step(taken+length, size)
			}
		}
		if text != "" && strings.HasPrefix(want, text) {
			step(taken, len(text))
		}
	}
	return length, more, over
}

// unescape reads one character of JSON or a URL, escaped or an `&`, and says what it stands for and how long it is. Cut
// means that the data ends inside it.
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
	case '&':
		return "&", 1, false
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
	}
	return "", 0, false
}

var (
	// A number needs no semicolon at its end.
	entity      = regexp.MustCompile(`^(#[0-9]+;?|#[xX][0-9A-Fa-f]+;?|[0-9A-Za-z]+;)`)
	entityStart = regexp.MustCompile(`^(#[0-9]*|#[xX][0-9A-Fa-f]*|[0-9A-Za-z]*)$`)
)

// anyEntity says how long the HTML reference is whose `&` is just before data. What it stands for is not asked: HTML has
// thousands of names and any number of zeros before a number. Over says that a number goes on after the bound.
func anyEntity(data []byte) (taken int, cut, over bool) {
	data = data[:min(len(data), longestEntity)]
	taken = len(entity.Find(data))
	return taken, len(data) < longestEntity && entityStart.Match(data), taken == longestEntity && data[taken-1] != ';'
}

func mayStart(c byte, secret string) bool {
	return c == secret[0] || strings.IndexByte(escapeStarts, c) >= 0
}

// maskBytes overwrites every secret with asterisks of the same length, so Content-Length stays true.
func maskBytes(data []byte, secrets []string) (found, suspect bool) {
	return maskFrom(data, len(data), secrets, false)
}

// maskFrom overwrites those that start before end. What is suspect must not be passed on.
func maskFrom(data []byte, end int, secrets []string, file bool) (found, suspect bool) {
	for _, s := range secrets {
		for i := 0; i < end; i++ {
			if !mayStart(data[i], s) {
				continue
			}
			n, _, over := spelled(data[i:], s, file)
			if suspect = suspect || over; n > 0 {
				found = true
				for j := range n {
					data[i+j] = '*'
				}
				i += n - 1
			}
		}
	}
	return found, suspect
}

var (
	errAnswerBroken = errors.New("the vendor's answer broke off")
	// errSuspect is an answer in which the mask could overlook a credential.
	errSuspect = errors.New("the vendor's answer cannot be checked for credentials")
	// errTooLarge is a file that went on after its limit.
	errTooLarge = errors.New("the vendor's answer is too large")
)

// textReader passes UTF-8 without a zero byte. In UTF-16 or a national encoding, which an answer may use without saying
// so, the mask would find nothing. A character that is not whole yet stays back.
type textReader struct {
	io.ReadCloser
	tail []byte
}

func (t *textReader) Read(p []byte) (int, error) {
	n := copy(p, t.tail)
	read, err := t.ReadCloser.Read(p[n:])
	data := p[:n+read]
	whole := len(data)
	for i := len(data) - 1; i >= max(0, len(data)-utf8.UTFMax); i-- {
		if utf8.RuneStart(data[i]) {
			if !utf8.FullRune(data[i:]) {
				whole = i
			}
			break
		}
	}
	if !isText(data[:whole]) || whole < len(data) && errors.Is(err, io.EOF) {
		return 0, errSuspect
	}
	t.tail = append(t.tail[:0], data[whole:]...)
	return whole, err
}

func isText(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

// boundedReader ends with an error, never with a shorter file, when there is more than left.
type boundedReader struct {
	io.ReadCloser
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}

// maskReader masks a stream. It holds back only bytes that may be the start of a secret, so events of a stream pass
// at once.
type maskReader struct {
	src     io.ReadCloser
	secrets []string
	onFound func()
	// file ends at a credential: with asterisks in it, it would be damaged and nobody would know.
	file bool
	// tail is what stays back of a file until more has come, always the same whatever the bytes are.
	tail  int
	ready []byte
	held  []byte
	err   error
	buf   []byte
}

func newMaskReader(src io.ReadCloser, secrets []string, onFound func()) io.ReadCloser {
	return &maskReader{src: src, secrets: secrets, onFound: onFound, buf: make([]byte, 32<<10)}
}

// newFileReader looks for the credentials in bytes that are not text.
func newFileReader(src io.ReadCloser, secrets []string, onFound func()) io.ReadCloser {
	longest := 0
	for _, s := range secrets {
		longest = max(longest, len(s))
	}
	return &maskReader{src: src, secrets: secrets, onFound: onFound, file: true, tail: longestEscape * longest, buf: make([]byte, 32<<10)}
}

func (m *maskReader) Read(p []byte) (int, error) {
	for len(m.ready) == 0 {
		if m.err != nil {
			return 0, m.err
		}
		n, err := m.src.Read(m.buf)
		m.err = err
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && !errors.Is(err, errSuspect) && !errors.Is(err, errTooLarge) {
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
		found, suspect := maskFrom(data, len(data)-keep, m.secrets, m.file)
		if found {
			m.onFound()
		}
		if suspect || found && m.file {
			m.err, m.held = errSuspect, nil
			continue
		}
		m.ready = data[:len(data)-keep]
		m.held = bytes.Clone(data[len(data)-keep:])
	}
	n := copy(p, m.ready)
	m.ready = m.ready[n:]
	return n, nil
}

// partial is the length of the longest end of data that may begin a secret, in a file of any end that could.
func (m *maskReader) partial(data []byte) int {
	if m.file {
		return min(m.tail, len(data))
	}
	longest := 0
	for _, s := range m.secrets {
		for i := max(0, len(data)-longestEscape*len(s)); i < len(data)-longest; i++ {
			if !mayStart(data[i], s) {
				continue
			}
			if _, more, _ := spelled(data[i:], s, false); more {
				longest = len(data) - i
				break
			}
		}
	}
	return longest
}

func (m *maskReader) Close() error { return m.src.Close() }
