package e2e

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const bankHost = "bank.example.com"

func (w *world) bankSpec(more string) string {
	return w.specHead() + `
upstreams:
  bank:
    origin: https://bank.example.com
    auth:
      - {module: client_certificate, certificate: "file://bank#certificate", key: "file://bank#key"` + more + `}
      - {module: header, name: X-Client-Id, value: "file://bank#client"}
      - {module: call_number, name: X-Request-Id}
    body: {module: json}
grants:
  statement: {principal: web, upstream: bank, method: GET, path: "/accounts/{id}"}
  payment: {principal: web, upstream: bank, method: POST, path: /payments, fields: {id: {}}}
`
}

func (w *world) bankKeys(l leaf) {
	w.bundle("bank", map[string]string{"certificate": l.cert, "key": l.key, "client": "client-1"})
}

// A vendor that lets in one certificate, wherever it asks for it, and wants each request numbered.
func TestClientCertificate(t *testing.T) {
	for name, version := range map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			clients := newAuthority("clients")
			first, second := clients.issue(time.Hour, "first"), clients.issue(time.Hour, "second")
			w.bankKeys(first)
			v := w.vendor(bankHost, func(rw http.ResponseWriter, r *http.Request) {
				respond(rw, 200, `{"name":"`+r.TLS.PeerCertificates[0].Subject.CommonName+`"}`)
			})
			pool := x509.NewCertPool()
			pool.AddCert(clients.cert)
			v.TLS.ClientAuth, v.TLS.ClientCAs, v.TLS.MinVersion, v.TLS.MaxVersion = tls.RequireAndVerifyClientCert, pool, version, version
			p := w.controller(options{})
			p.apply(w.bankSpec(""), 0)

			const number = "0a1b2c3d-0000-4000-8000-00000000abcd"
			a := p.call(ask{method: "GET", host: bankHost, uri: "/accounts/1", header: map[string]string{"X-Posel-Call": number, "X-Request-Id": "of the caller"}}).want(t, 200, "answered", "")
			if a.body != `{"name":"first"}` {
				t.Errorf("got %s", a.body)
			}
			p.post(bankHost, "/payments", `{"id":"1"}`).want(t, 200, "answered", "")
			got := v.expect(t, 2)
			if ids := got[0].Header.Values("X-Request-Id"); len(ids) != 1 || ids[0] != number {
				t.Errorf("the vendor got the numbers %q", ids)
			}

			// A new certificate needs no restart: a write opens a connection of its own.
			w.bankKeys(second)
			p.ok("operator", "refresh", "bank")
			if a := p.post(bankHost, "/payments", `{"id":"2"}`).want(t, 200, "answered", ""); a.body != `{"name":"second"}` {
				t.Errorf("after the change got %s", a.body)
			}

			// A read goes on by the connection it has, with the certificate it began with.
			if a := p.get(bankHost, "/accounts/1").want(t, 200, "answered", ""); a.body != `{"name":"first"}` {
				t.Errorf("an open connection got %s", a.body)
			}

			// A pair that does not fit is not sent, and nothing quotes it. An open connection does not help.
			w.bankKeys(leaf{first.cert, second.key})
			p.ok("operator", "refresh", "bank")
			p.get(bankHost, "/accounts/1").want(t, 502, "not-sent", "credential-unavailable")
			v.expect(t, 4)

			// Nor does it once the secret is gone.
			w.remove("bank")
			p.fails("", "operator", "refresh", "bank")
			p.get(bankHost, "/accounts/1").want(t, 502, "not-sent", "credential-unavailable")
			v.expect(t, 4)

			// One of another authority goes out too, so that the vendor's refusal has a name. In TLS 1.3 the client has
			// finished by then: nothing proves that the request did not arrive, and the broken connection can hide the alert.
			w.bankKeys(newAuthority("strangers").issue(time.Hour, "stranger"))
			p.ok("operator", "refresh", "bank")
			refused := p.post(bankHost, "/payments", `{"id":"3"}`)
			if version == tls.VersionTLS12 {
				refused.want(t, 502, "not-sent", "client-certificate")
			} else if refused.reason == "connection" {
				refused.want(t, 504, "maybe-sent", "connection")
			} else {
				refused.want(t, 504, "maybe-sent", "client-certificate")
			}
			v.expect(t, 4)
		})
	}
}

func TestClientCertificateSpec(t *testing.T) {
	w := newWorld(t)
	w.bankKeys(w.servers.issue(time.Hour, "first"))
	p := w.controller(options{})
	good := w.bankSpec("")
	line := `      - {module: client_certificate, certificate: "file://bank#certificate", key: "file://bank#key"}` + "\n"
	for want, bad := range map[string]string{
		"two modules set the client certificate": strings.Replace(good, line, line+line, 1),
		"reference":                              strings.Replace(good, `key: "file://bank#key"`, "key: abc", 1),
		"name must be":                           strings.Replace(good, "name: X-Request-Id", "name: Host", 1),
		"two modules set the header":             strings.Replace(good, "name: X-Request-Id", "name: x-client-id", 1),
	} {
		p.fails(want, "deployer", "validate", "-f", w.file("bad.yaml", bad))
	}
}

// Some vendors finish the first handshake without a certificate and ask for it once they have read the path. Go has no
// server that can, so openssl is one here: `R` on its input asks again, this time for a certificate.
func TestRenegotiation(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("needs openssl")
	}
	for name, c := range map[string]struct {
		more           string
		stranger       bool
		status         int
		result, reason string
	}{
		"allowed":               {", renegotiation: true", false, 200, "answered", ""},
		"not allowed":           {"", false, 504, "maybe-sent", "connection"},
		"the vendor refuses it": {", renegotiation: true", true, 504, "maybe-sent", "client-certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			clients := newAuthority("clients")
			own := clients
			if c.stranger {
				own = newAuthority("strangers")
			}
			w.bankKeys(own.issue(time.Hour, "first"))
			server := w.servers.issue(time.Hour, bankHost)
			address := freeAddress()
			w.addresses[bankHost+":443"] = address
			bank := exec.CommandContext(t.Context(), "openssl", "s_server", "-accept", address, "-tls1_2", "-crlf", "-naccept", "1", "-verify_return_error",
				"-cert", w.file("bank.crt", server.cert), "-key", w.file("bank.key", server.key), "-CAfile", w.file("clients.pem", clients.pem()))
			in, out := must(bank.StdinPipe()), bufio.NewScanner(must(bank.StdoutPipe()))
			if err := bank.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = bank.Process.Kill(); _ = bank.Wait() })
			for out.Scan() && out.Text() != "ACCEPT" {
			}
			go func() {
				for out.Scan() && !strings.HasPrefix(out.Text(), "X-Request-Id: ") {
				}
				_, _ = io.WriteString(in, "R\n")
				time.Sleep(500 * time.Millisecond)
				_, _ = io.WriteString(in, "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 2\n\n{}\n")
				for out.Scan() {
				}
			}()
			p := w.controller(options{})
			p.apply(w.bankSpec(c.more), 0)
			p.get(bankHost, "/accounts/1").want(t, c.status, c.result, c.reason)
		})
	}
}
