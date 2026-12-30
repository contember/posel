package core

import (
	"errors"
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
	for _, spelling := range []string{secret, "s3cr3t%2Fkey%2B0123456789%3D", "s3cr3t&#47;key&plus;0123456789&equals;", `s3cr3t\/key\u002b0123456789=`} {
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
