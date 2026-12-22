package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

func serialOf(l leaf) string {
	block, _ := pem.Decode([]byte(l.cert))
	return must(x509.ParseCertificate(block.Bytes)).SerialNumber.String()
}

func (w *world) remove(secret string) {
	if err := os.Remove(w.path("secrets/" + secret)); err != nil {
		w.t.Fatal(err)
	}
}

// outage makes reading fail without the secret being gone or access to it withdrawn.
func (w *world) outage(secret string) {
	if err := errors.Join(os.Rename(w.path("secrets/"+secret), w.path("kept-"+secret)), os.Mkdir(w.path("secrets/"+secret), 0o700)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) outageEnds(secret string) {
	if err := errors.Join(os.Remove(w.path("secrets/"+secret)), os.Rename(w.path("kept-"+secret), w.path("secrets/"+secret))); err != nil {
		w.t.Fatal(err)
	}
}

// peakMemory is the most memory the process has held so far.
func (p *posel) peakMemory() int {
	p.w.t.Helper()
	for _, line := range strings.Split(string(must(os.ReadFile(fmt.Sprintf("/proc/%d/status", p.cmd.Process.Pid)))), "\n") {
		var kib int
		if n, _ := fmt.Sscanf(line, "VmHWM: %d kB", &kib); n == 1 {
			return kib << 10
		}
	}
	p.w.t.Fatal("no VmHWM")
	return 0
}

// reissue gives a running mock a certificate for more names.
func (a *authority) reissue(v *vendor, names ...string) {
	v.TLS.Certificates = []tls.Certificate{a.issue(time.Hour, names...).pair()}
}

func ok(rw http.ResponseWriter, _ *http.Request) { respond(rw, 200, `{}`) }
