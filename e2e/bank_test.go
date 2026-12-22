package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

type bankEvent struct {
	Event, Method, URI, Head string
	Port                     int
	Certificate              *struct {
		Serial  string
		Trusted bool
	}
}

type bank struct {
	mu     sync.Mutex
	events []bankEvent
}

// of waits a moment first: the mock reports through a pipe, which may be slower than its answer.
func (b *bank) of(kind string) (out []bankEvent) {
	time.Sleep(50 * time.Millisecond)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.events {
		if e.Event == kind {
			out = append(out, e)
		}
	}
	return out
}

func (w *world) renegotiatingBank(host string) *bank {
	w.t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		w.t.Fatal("this test needs node: Go's TLS server cannot renegotiate")
	}
	cert := w.servers.issue(time.Hour, host)
	cmd := exec.Command(node, "testdata/renegotiating-server.mjs", w.file("bank.crt", cert.cert), w.file("bank.key", cert.key), w.path("callers.pem"))
	out := must(cmd.StdoutPipe())
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	b := &bank{}
	go func() {
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			var e bankEvent
			if json.Unmarshal(lines.Bytes(), &e) == nil {
				b.mu.Lock()
				b.events = append(b.events, e)
				b.mu.Unlock()
			}
		}
	}()
	eventually(w.t, "the bank listens", func() bool { return len(b.of("listening")) == 1 })
	w.addresses[host+":443"] = fmt.Sprintf("127.0.0.1:%d", b.of("listening")[0].Port)
	return b
}

const bankHost = "bank.example.com"

func (w *world) bankSpec(tls string) string {
	return w.specHead() + `
upstreams:
  bank:
    origin: https://bank.example.com
` + tls + `
    auth: [{module: header, name: X-Client-Id, value: "file://bank#clientId"}]
grants:
  read-transactions:
    principal: web
    upstream: bank
    method: GET
    path: /accounts/{account}/transactions
    params: {account: {in: ["123"]}}
    query: {from: {pattern: '\d{4}-\d{2}-\d{2}', optional: true}}
`
}

const bankTLS = `    tls: {certificate: "file://bank#certificate", key: "file://bank#key", passphrase: "file://bank#passphrase", renegotiation: true}`

func (w *world) bankSecret(l leaf) {
	passphrase := unique("passphrase")
	w.bundle("bank", map[string]string{"clientId": unique("client-id"), "certificate": l.cert, "key": encrypted(l.key, passphrase), "passphrase": passphrase})
}

// The certificate is asked for by renegotiation once the path is known, and a second header travels along.
func TestBankCertificateByRenegotiation(t *testing.T) {
	w := newWorld(t)
	b := w.renegotiatingBank(bankHost)
	first := w.callers.issue(time.Hour, "posel-client")
	w.bankSecret(first)
	p := w.start(options{spec: w.bankSpec(bankTLS)})

	p.get(bankHost, "/accounts/123/transactions?from=2026-01-01").want(t, 200, "answered", "")
	got := b.of("request")
	if len(got) != 1 || got[0].Certificate == nil || !got[0].Certificate.Trusted || got[0].Certificate.Serial != serialOf(first) {
		t.Fatalf("the bank saw %+v", got)
	}
	if !strings.Contains(got[0].Head, "X-Client-Id: client-id") {
		t.Fatalf("no client id in %q", got[0].Head)
	}
	for uri, reason := range map[string]string{
		"/accounts/456/transactions":                  "no-grant",
		"/accounts/123/transactions?account=456":      "query-refused",
		"/accounts/123/payments":                      "no-grant",
		"/accounts/456/../123/transactions":           "target-not-canonical",
		"//accounts/123/transactions":                 "target-not-canonical",
		"/ACCOUNTS/123/transactions":                  "no-grant",
		"/accounts/%31%32%33/transactions":            "target-not-canonical",
		"/accounts/123%2Ftransactions/x/transactions": "target-not-canonical",
	} {
		p.get(bankHost, uri).refused(t, reason)
	}
	p.post(bankHost, "/accounts/123/transactions", "{}").refused(t, "no-grant")
	if n := len(b.of("request")); n != 1 {
		t.Fatalf("a refused call reached the bank: %d requests", n)
	}

	// A new certificate is used without a restart, on a new connection.
	second := w.callers.issue(time.Hour, "posel-client")
	w.bankSecret(second)
	eventually(t, "the new certificate is in use", func() bool {
		p.get(bankHost, "/accounts/123/transactions").want(t, 200, "answered", "")
		all := b.of("request")
		return all[len(all)-1].Certificate.Serial == serialOf(second)
	})
	all := b.of("request")
	newPort := all[len(all)-1].Port
	for _, e := range all {
		if e.Port == newPort && e.Certificate.Serial != serialOf(second) {
			t.Fatal("the new certificate shares a connection with the old one")
		}
	}
}

// The bank refuses a missing certificate only after it has read the request, so nobody can say that nothing was sent.
func TestBankCertificateRefusedLate(t *testing.T) {
	w := newWorld(t)
	b := w.renegotiatingBank(bankHost)
	w.bankSecret(w.callers.issue(time.Hour, "posel-client"))
	p := w.start(options{spec: w.bankSpec("")})
	a := p.get(bankHost, "/accounts/123/transactions")
	if a.result != "maybe-sent" {
		t.Fatalf("got %s", a)
	}
	if len(b.of("request")) != 0 {
		t.Fatal("the bank answered without a certificate")
	}
}

// A certificate refused in the first handshake proves that nothing was sent.
func TestCertificateRefusedEarly(t *testing.T) {
	w := newWorld(t)
	v := w.vendorTLS(bankHost, w.callers, func(rw http_, r *req_) { respond(rw, 200, `{}`) })
	w.bankSecret(w.admins.issue(time.Hour, "foreign"))
	p := w.start(options{spec: w.bankSpec(bankTLS)})
	p.get(bankHost, "/accounts/123/transactions").want(t, 502, "not-sent", "certificate")
	v.expect(t, 0)
}

// An expired certificate stops the integration before anything is sent; there is no fallback to an older one.
func TestCertificateExpires(t *testing.T) {
	w := newWorld(t)
	b := w.renegotiatingBank(bankHost)
	w.bankSecret(w.callers.issue(4*time.Second, "posel-client"))
	p := w.start(options{spec: w.bankSpec(bankTLS)})
	p.get(bankHost, "/accounts/123/transactions").want(t, 200, "answered", "")
	eventually(t, "the certificate expires", func() bool {
		return p.get(bankHost, "/accounts/123/transactions").reason == "client-certificate-expired"
	})
	n := len(b.of("request"))
	p.get(bankHost, "/accounts/123/transactions").want(t, 502, "not-sent", "client-certificate-expired")
	if len(b.of("request")) != n {
		t.Fatal("a call was sent with an expired certificate")
	}
}
