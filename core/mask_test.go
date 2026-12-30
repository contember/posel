package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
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
