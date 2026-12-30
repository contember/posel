package core

import (
	"context"
	"errors"
	"html"
	"io"
	"slices"
	"strings"
)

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

// partOfFile is as much of a file as is read at once.
const partOfFile = 32 << 10

// fileReader looks for the credentials in bytes that are not text and ends at the first: with asterisks in it the file
// would be damaged and nobody would know. Neither the size of what it passes nor its work may depend on how much of a
// credential is in the file, or a caller that has its own bytes echoed could guess one by single characters.
type fileReader struct {
	src     io.ReadCloser
	secrets []string
	onFound func()
	// tail is what stays back until more has come: as much as a credential can take, in steps that hide its length.
	tail  int
	look  finder
	ready []byte
	held  []byte
	err   error
	buf   []byte
}

func newFileReader(src io.ReadCloser, secrets []string, onFound func()) io.ReadCloser {
	const step = 4 << 10
	tail := 0
	for _, s := range secrets {
		tail = max(tail, (longestEscape*len(s)+step-1)/step*step)
	}
	// A part is no shorter than the tail, which is looked through twice.
	return &fileReader{src: src, secrets: secrets, onFound: onFound, tail: tail, buf: make([]byte, max(partOfFile, tail))}
}

func (f *fileReader) Read(p []byte) (int, error) {
	for len(f.ready) == 0 {
		if f.err != nil {
			return 0, f.err
		}
		n, err := f.src.Read(f.buf)
		f.err = err
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && !errors.Is(err, errTooLarge) {
			// Go's text may quote what the vendor sent.
			f.err = errAnswerBroken
		}
		data := append(f.held, f.buf[:n]...)
		keep := min(f.tail, len(data))
		end := len(data) - keep
		if err != nil {
			// Nothing comes after it, so a credential that goes over the cut has to be found now.
			end = len(data)
		}
		overlong := f.look.read(data)
		found := slices.ContainsFunc(f.secrets, func(s string) bool { return f.look.has(data, end, s) })
		if found {
			f.onFound()
		}
		if found || overlong && len(f.secrets) > 0 {
			f.err, f.held = errSuspect, nil
			continue
		}
		if errors.Is(err, io.EOF) {
			keep = 0
		}
		f.ready = data[:len(data)-keep]
		f.held = slices.Clone(data[len(data)-keep:])
	}
	n := copy(p, f.ready)
	f.ready = f.ready[n:]
	return n, nil
}

func (f *fileReader) Close() error { return f.src.Close() }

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
		plain.text, plain.taken, _ = unescape(data[i:])
		if plain.text == "&" {
			rest := data[i+plain.taken:]
			length, _, over := anyEntity(rest)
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

// has says whether the secret starts in data before end, whatever mix of escapes spells it.
func (f *finder) has(data []byte, end int, secret string) bool {
	for i := range end {
		if (data[i] == secret[0] || f.at[i] > 0) && f.spelledAt(data, i, secret) {
			return true
		}
	}
	return false
}

func (f *finder) spelledAt(data []byte, start int, secret string) bool {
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
			return true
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
	return false
}
