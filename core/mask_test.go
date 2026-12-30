package core

import (
	"bytes"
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
			tail := newFileReader(nil, []string{secret}, nil).(*fileReader).tail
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

// How a file is cut never depends on how much of a credential is in it.
func TestFileReaderTellsNothingOfTheSecret(t *testing.T) {
	const secret = "s3cr3t/key+0123456789="
	wild := strings.Repeat("&a;", len(secret)-3)
	long := "&#" + strings.Repeat("0", 60) + "1;"
	for name, tail := range map[string]string{"plain": "", "with entities": wild, "with a long number": long} {
		var deliveries []string
		for _, guess := range []string{"s3c", "s3x", "xyz"} {
			file := bytes.Repeat([]byte{0xff, 0}, 3000)
			copy(file[5000:], guess+tail)
			for _, last := range []error{io.EOF, errTooLarge} {
				var sizes []byte
				src := parts{file[:5003], file[5003:]}
				r := newFileReader(&ending{&src, last}, []string{secret}, func() { t.Errorf("%s: %q was taken for the secret", name, guess) })
				for {
					b := make([]byte, 64<<10)
					n, err := r.Read(b)
					sizes = append(sizes, []byte(strings.Join([]string{strings.Repeat("i", n), "\n"}, ""))...)
					if err != nil {
						sizes = append(sizes, err.Error()...)
						break
					}
				}
				deliveries = append(deliveries, string(sizes))
			}
		}
		for i, got := range deliveries {
			if got != deliveries[i%2] {
				t.Errorf("%s: delivery %d differs by the guess", name, i)
			}
		}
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
