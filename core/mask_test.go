package core

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// parts gives one part per read.
type parts [][]byte

func (p *parts) Read(b []byte) (int, error) {
	if len(*p) == 0 {
		return 0, io.EOF
	}
	n := copy(b, (*p)[0])
	*p = (*p)[1:]
	return n, nil
}

func (*parts) Close() error { return nil }

// Wherever the vendor's parts split a credential, no byte of it gets out, and a file without one passes whole.
func TestFileReaderAcrossParts(t *testing.T) {
	const secret, before, after = "s3cr3t/key+0123456789=", "\x00\xff\xfbab", "\x00\xfe tail"
	long := func(c int) string { return fmt.Sprintf(`\u0026#%038d;`, c) }
	for _, spelling := range []string{secret, "s3cr3t%2Fkey%2B0123456789%3D", "s3cr3t&#47;key&plus;0123456789&equals;", `s3cr3t\/key\u002b0123456789=`, `s3cr3t\u0026sol;key%26plus;0123456789=`, "s3cr3t" + long(47) + "key" + long(43) + "0123456789="} {
		file := before + spelling + after
		for at := 1; at < len(file); at++ {
			for next := at; next < min(len(file), at+4); next++ {
				found := false
				src := parts{[]byte(file[:at]), []byte(file[at:next]), []byte(file[next:])}
				got, err := io.ReadAll(newFileReader(&src, []string{secret}, func() { found = true }))
				if !errors.Is(err, errSuspect) || !found || !strings.HasPrefix(before, string(got)) {
					t.Fatalf("%q split at %d and %d: %q %v", spelling, at, next, got, err)
				}
			}
		}
	}
	whole := before + secret[:len(secret)-1] + after
	for at := 1; at < len(whole); at++ {
		src := parts{[]byte(whole[:at]), []byte(whole[at:])}
		if got, err := io.ReadAll(newFileReader(&src, []string{secret}, func() {})); err != nil || string(got) != whole {
			t.Fatalf("split at %d: %q %v", at, got, err)
		}
	}
}

// The longest spelling the mask knows does not outgrow the part that waits for more.
func TestFileReaderHoldsTheLongestSpelling(t *testing.T) {
	const secret = "s3cr3t-key"
	spelling := ""
	for _, c := range []byte(secret) {
		spelling += fmt.Sprintf(`\u0026#%038d;`, c)
	}
	if len(spelling) != longestEscape*len(secret) {
		t.Fatalf("%d bytes, the longest is %d", len(spelling), longestEscape*len(secret))
	}
	for at := 1; at < len(spelling); at++ {
		src := parts{[]byte(spelling[:at]), []byte(spelling[at:])}
		if got, err := io.ReadAll(newFileReader(&src, []string{secret}, func() {})); !errors.Is(err, errSuspect) || len(got) > 0 {
			t.Fatalf("split at %d: %q %v", at, got, err)
		}
	}
}

// A file that breaks off passes nothing of a credential, wherever it breaks and whether the error comes with the bytes.
func TestBrokenFileKeepsTheCredential(t *testing.T) {
	for _, secret := range []string{"s3cr3t/key+0123456789=", strings.Repeat("k3y-", 50)} {
		before := strings.Repeat("\xff", 9000)
		file := before + secret + strings.Repeat("\xfe", 14000)
		for _, last := range []error{io.ErrUnexpectedEOF, errTooLarge, io.EOF} {
			tail := newFileReader(nil, []string{secret}, nil).tail
			for size := len(before); size <= len(file); size++ {
				// Where the credential itself is cut, and where the part that stays back begins inside it.
				if past := size - len(before); past > len(secret)+5 && (past < tail-5 || past > tail+len(secret)+5) {
					continue
				}
				got, _ := io.ReadAll(newFileReader(io.NopCloser(iotest.DataErrReader(io.MultiReader(strings.NewReader(file[:size]), iotest.ErrReader(last)))), []string{secret}, func() {}))
				if whole := size >= len(before)+len(secret); (whole || last != io.EOF) && len(got) > len(before) {
					t.Fatalf("%v after %d bytes: %d passed, %q", last, size, len(got), got[len(before):min(len(got), len(before)+30)])
				}
			}
		}
	}
	// Nor when a number that the mask does not read to its end comes after its beginning.
	secret := strings.Repeat("s3cr3t/key", 20)
	file := strings.Repeat("\xff", 20000) + strings.Replace(secret, "/", "&#"+strings.Repeat("0", 60)+"47;", 1) + strings.Repeat("\xfe", 20000)
	for _, src := range []io.Reader{strings.NewReader(file), iotest.HalfReader(strings.NewReader(file))} {
		if got, err := io.ReadAll(newFileReader(io.NopCloser(src), []string{secret}, func() {})); !errors.Is(err, errSuspect) || len(got) > 20000 {
			t.Errorf("%d %v", len(got), err)
		}
	}
}

// What a caller gets never depends on how much of a credential it has guessed: neither the asterisks, nor where a part
// ends, nor what is left of an answer that breaks off.
func TestReadersTellNothingOfTheSecret(t *testing.T) {
	const secret = "s3cr3t/key+0123456789="
	bounds := map[string]string{}
	for name, tail := range map[string]string{
		"plain":              "",
		"line end":           "\n",
		"unknown entities":   strings.Repeat("&a;", len(secret)-3),
		"wrong entities":     strings.Repeat("&copy;", len(secret)-3),
		"escaped entities":   strings.Repeat(`\u0026a;`, len(secret)-3),
		"a long number":      "&#" + strings.Repeat("0", 60) + "1;",
		"a cut escape":       `\u00`,
		"a cut percent":      "%",
		"a cut entity":       "&#4",
		"all but the last":   "",
		"entities before it": "",
	} {
		guesses := []string{"s3c", "s3x", "xyz"}
		switch name {
		case "all but the last":
			guesses = []string{secret[:len(secret)-1] + "x", "x" + secret[1:], strings.Repeat("x", len(secret))}
		case "entities before it":
			wild := strings.Repeat("&a;", len(secret)-1)
			guesses = []string{wild + "=", wild + "x"}
		}
		for reader, open := range map[string]func(io.ReadCloser, func()) io.ReadCloser{
			"text": func(src io.ReadCloser, found func()) io.ReadCloser {
				return newMaskReader(src, []string{secret}, found)
			},
			"file": func(src io.ReadCloser, found func()) io.ReadCloser {
				return newFileReader(src, []string{secret}, found)
			},
		} {
			for _, last := range []error{io.EOF, errTooLarge, io.ErrUnexpectedEOF} {
				for i, guess := range guesses {
					answer := strings.Repeat("0,", 5000) + "{" + guess + tail
					got := ""
					src := parts{[]byte(answer[:10002]), []byte(answer[10002:10003]), []byte(answer[10003:])}
					r := open(&ending{&src, last}, func() { t.Errorf("%s: %q was taken for the secret", name, guess) })
					for {
						b := make([]byte, 64<<10)
						n, err := r.Read(b)
						if !strings.HasPrefix(answer, string(b[:n])) {
							t.Errorf("%s, %s: %q came back as %q", reader, name, answer, b[:n])
						}
						answer = answer[min(n, len(answer)):]
						got += fmt.Sprintf("%d %v\n", n, err)
						if err != nil {
							break
						}
					}
					key := reader + name + last.Error()
					if i == 0 {
						bounds[key] = got
					} else if got != bounds[key] {
						t.Errorf("%s, %s, %v: the parts differ by the guess: %s and %s", reader, name, last, bounds[key], got)
					}
				}
			}
		}
	}
}

// Whole lines pass at once, whatever is in them. Only the last one waits, up to what a secret can take, 4 KiB here.
func TestTextWaitsForTheEndOfALine(t *testing.T) {
	const secret = "s3cr3t-key"
	long := strings.Repeat("x", 8<<10)
	for in, want := range map[string]int{"data: s3cr\n\n": 12, "data: s3cr\n\ndata: 1": 12, "data: 1": 0, "data: 1\r": 8, long: len(long) / 2} {
		src := parts{[]byte(in), []byte("\n")}
		n, err := newMaskReader(&src, []string{secret}, func() {}).Read(make([]byte, 64<<10))
		if want == 0 {
			want = len(in) + 1
		}
		if err != nil || n != want {
			t.Errorf("%.30q: %d %v, want %d", in, n, err, want)
		}
	}
	// No credential, nothing to wait for.
	src := parts{[]byte("data: 1"), []byte("\n")}
	if n, err := newMaskReader(&src, nil, func() {}).Read(make([]byte, 99)); err != nil || n != 7 {
		t.Errorf("%d %v", n, err)
	}
}

// ending ends with an error of its own instead of the end of the file.
type ending struct {
	*parts
	last error
}

func (e *ending) Read(b []byte) (int, error) {
	n, err := e.parts.Read(b)
	if err != nil {
		err = e.last
	}
	return n, err
}
