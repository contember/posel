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

// unescape reads one character of JSON or a URL, escaped or an `&`, and says what it stands for and how long it is.
func unescape(data []byte) (text string, taken int) {
	hex := func(from, digits int) (n uint64, ok bool) {
		if len(data) < from+digits {
			return 0, false
		}
		n, err := strconv.ParseUint(string(data[from:from+digits]), 16, 32)
		return n, err == nil
	}
	switch data[0] {
	case '+':
		return " ", 1
	case '&':
		return "&", 1
	case '%':
		if n, ok := hex(1, 2); ok {
			return string([]byte{byte(n)}), 3
		}
	case '\\':
		if len(data) == 1 {
			return "", 0
		}
		if data[1] != 'u' {
			if i := strings.IndexByte(`"\/bfnrt`, data[1]); i >= 0 {
				return "\"\\/\b\f\n\r\t"[i : i+1], 2
			}
			return "", 0
		}
		n, ok := hex(2, 4)
		if !ok {
			return "", 0
		}
		if !utf16.IsSurrogate(rune(n)) {
			return string(rune(n)), 6
		}
		if !bytes.HasPrefix(data[6:], []byte(`\u`)) {
			return "", 0
		}
		low, ok := hex(8, 4)
		if r := utf16.DecodeRune(rune(n), rune(low)); ok && r != utf8.RuneError {
			return string(r), 12
		}
	}
	return "", 0
}

// A number needs no semicolon at its end.
var entity = regexp.MustCompile(`^(#[0-9]+;?|#[xX][0-9A-Fa-f]+;?|[0-9A-Za-z]+;)`)

// anyEntity says how long the HTML reference is whose `&` is just before data. Over says that a number goes on after
// the bound: HTML has any number of zeros before one.
func anyEntity(data []byte) (taken int, over bool) {
	taken = len(entity.Find(data[:min(len(data), longestEntity)]))
	return taken, taken == longestEntity && data[taken-1] != ';'
}

// reading is what an escape stands for and how many bytes it takes; none when taken is 0.
type reading struct {
	text  string
	taken int
}

// finder finds secrets in data whose escapes it has read before it knows any secret.
type finder struct {
	// at says for each byte of data which of the escapes begins there, counted from 1.
	at      []int32
	escapes []struct{ plain, entity reading }
	places  []place
}

type place struct{ data, secret int }

// read reads the escapes of data. Overlong says that one is a number in HTML longer than it looks, so nobody knows.
func (f *finder) read(data []byte) (overlong bool) {
	f.at = append(f.at[:0], make([]int32, len(data))...)
	f.escapes = f.escapes[:0]
	for i, c := range data {
		if strings.IndexByte(escapeStarts, c) < 0 {
			continue
		}
		var plain, entity reading
		plain.text, plain.taken = unescape(data[i:])
		if plain.text == "&" {
			rest := data[i+plain.taken:]
			length, over := anyEntity(rest)
			overlong = overlong || over
			// The `&` may be an escape itself.
			name := "&" + string(rest[:length])
			if means := html.UnescapeString(name); means != name {
				entity = reading{means, plain.taken + length}
			}
		}
		if plain.taken > 0 || entity.taken > 0 {
			f.escapes = append(f.escapes, struct{ plain, entity reading }{plain, entity})
			f.at[i] = int32(len(f.escapes))
		}
	}
	return overlong
}

// find says how much of data the secret at start takes, whatever mix of escapes spells it; 0 when it is not there.
func (f *finder) find(data []byte, start int, secret string) (length int) {
	if data[start] != secret[0] && f.at[start] == 0 {
		return 0
	}
	f.places = append(f.places[:0], place{start, 0})
	step := func(from int, at place) {
		// A secret with the escapes' own characters can be read in more than one way.
		if !slices.Contains(f.places[from:], at) {
			f.places = append(f.places, at)
		}
	}
	for i := 0; i < len(f.places); i++ {
		at := f.places[i]
		if at.secret == len(secret) {
			length = max(length, at.data-start)
			continue
		}
		if at.data == len(data) {
			continue
		}
		want := secret[at.secret:]
		if data[at.data] == want[0] {
			step(i, place{at.data + 1, at.secret + 1})
		}
		if n := f.at[at.data]; n > 0 {
			for _, r := range []reading{f.escapes[n-1].plain, f.escapes[n-1].entity} {
				if r.taken > 0 && strings.HasPrefix(want, r.text) {
					step(i, place{at.data + r.taken, at.secret + len(r.text)})
				}
			}
		}
	}
	return length
}

// mask overwrites every secret that starts before end with asterisks of the same length. What is suspect must not be
// passed on.
func (f *finder) mask(data []byte, end int, secrets []string) (found, suspect bool) {
	if len(secrets) == 0 {
		return false, false
	}
	suspect = f.read(data)
	for _, s := range secrets {
		for i := 0; i < end; i++ {
			if n := f.find(data, i, s); n > 0 {
				found = true
				copy(data[i:i+n], strings.Repeat("*", n))
				i += n - 1
			}
		}
	}
	return found, suspect
}

// maskBytes keeps the length, so Content-Length stays true.
func maskBytes(data []byte, secrets []string) (found, suspect bool) {
	return new(finder).mask(data, len(data), secrets)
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

// partOfAnswer is as much as is read at once.
const partOfAnswer = 32 << 10

const lineEnds = "\r\n"

// maskReader masks a stream. Neither what it holds back until more has come nor its work may depend on how much of a
// secret is there, or a caller that has its own words echoed could guess one by single characters.
type maskReader struct {
	src     io.ReadCloser
	secrets []string
	onFound func()
	// file ends at a credential: with asterisks in it, it would be damaged and nobody would know.
	file bool
	// lines means that no secret goes over the end of a line, so whole lines of a text pass at once, as do the events
	// of a stream.
	lines bool
	// tail is as much as a secret can take, in steps that hide its length.
	tail  int
	look  finder
	ready []byte
	held  []byte
	err   error
	buf   []byte
}

func newMaskReader(src io.ReadCloser, secrets []string, onFound func()) *maskReader {
	const step = 4 << 10
	m := &maskReader{src: src, secrets: secrets, onFound: onFound, lines: true}
	for _, s := range secrets {
		m.tail = max(m.tail, (longestEscape*len(s)+step-1)/step*step)
		m.lines = m.lines && !strings.ContainsAny(s, lineEnds)
	}
	// A part is no shorter than the tail, which is looked through twice.
	m.buf = make([]byte, max(partOfAnswer, m.tail))
	return m
}

// newFileReader looks for the credentials in bytes that are not text.
func newFileReader(src io.ReadCloser, secrets []string, onFound func()) *maskReader {
	m := newMaskReader(src, secrets, onFound)
	m.file, m.lines = true, false
	return m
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
		keep := min(m.tail, len(data))
		if m.lines {
			keep = min(keep, len(data)-1-bytes.LastIndexAny(data, lineEnds))
		}
		end := len(data) - keep
		if err != nil {
			// Nothing comes after it, so a credential that goes over the cut has to be found now.
			end = len(data)
		}
		found, suspect := m.look.mask(data, end, m.secrets)
		if found {
			m.onFound()
		}
		if suspect || found && m.file {
			m.err, m.held = errSuspect, nil
			continue
		}
		if errors.Is(err, io.EOF) {
			keep = 0
		}
		m.ready = data[:len(data)-keep]
		m.held = bytes.Clone(data[len(data)-keep:])
	}
	n := copy(p, m.ready)
	m.ready = m.ready[n:]
	return n, nil
}

func (m *maskReader) Close() error { return m.src.Close() }
