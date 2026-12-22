package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const financeHost = "finance.example.com"

func (w *world) financeSpec() string {
	return w.specHead() + `
upstreams:
  finance:
    origin: https://finance.example.com
    auth: [{module: json_login, url: https://finance.example.com/authentication/v1/partner, username: "file://finance#username", password: "file://finance#password", tokenField: accessToken, expiresField: expiresIn, lifetime: 2h}]
    body: {module: json}
grants:
  read-application: {principal: web, upstream: finance, method: GET, path: "/financing/v1/applications/{id}"}
  refund:
    principal: web
    upstream: finance
    method: POST
    path: /financing/v1/applications/{id}/refunds
    fields:
      totalPrice.amount: {max: 500000, min: 1}
      totalPrice.currency: {in: [CZK, EUR]}
      reason: {maxLength: 100, optional: true}
`
}

func refundBody(amount any) string {
	return fmt.Sprintf(`{"totalPrice":{"amount":%v,"currency":"CZK"},"reason":"order 1"}`, amount)
}

// A vendor with a JSON login: one login serves many calls, the amount is judged, a refused login is "not sent", a lost
// connection is "maybe sent", and a 401 is never answered by sending the refund again.
func TestJSONLogin(t *testing.T) {
	w := newWorld(t)
	username, password := unique("user"), unique("password")
	w.bundle("finance", map[string]string{"username": username, "password": password})
	var logins atomic.Int32
	var mode atomic.Value
	mode.Store("ok")
	v := w.vendor(financeHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authentication/v1/partner" {
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["username"] != username || body["password"] != password {
				// Like a careless vendor: the refusal repeats what was sent.
				respond(rw, 401, fmt.Sprintf(`{"error":"bad login %s"}`, body["password"]))
				return
			}
			token := fmt.Sprintf("%s-%d", unique("access"), logins.Add(1))
			w.never(token)
			respond(rw, 200, fmt.Sprintf(`{"accessToken":%q,"expiresIn":7200}`, token))
			return
		}
		if !strings.Contains(r.Header.Get("Authorization"), fmt.Sprintf("-%d", logins.Load())) {
			respond(rw, 401, `{}`)
			return
		}
		switch mode.Load() {
		case "cut":
			panic(http.ErrAbortHandler)
		case "expired":
			respond(rw, 401, `{"errors":[{"code":"UNAUTHORIZED"}]}`)
		default:
			respond(rw, 201, `{"id":"r1","token":"`+r.Header.Get("Authorization")+`"}`)
		}
	})
	p := w.start(options{spec: w.financeSpec()})
	refunds := func() (n int) {
		for _, r := range v.requests() {
			if strings.HasSuffix(r.URI, "/refunds") {
				n++
			}
		}
		return n
	}

	const uri = "/financing/v1/applications/a-1/refunds"
	p.post(financeHost, uri, refundBody(500000)).want(t, 201, "answered", "")
	p.get(financeHost, "/financing/v1/applications/a-1").want(t, 201, "answered", "")
	if logins.Load() != 1 || refunds() != 1 {
		t.Fatalf("%d logins, %d refunds", logins.Load(), refunds())
	}

	for _, body := range []string{
		refundBody(500001), refundBody(-1), refundBody(0), refundBody(`"1"`), refundBody("1e3"), refundBody("null"),
		`{"totalPrice":{"amount":1,"amount":999999,"currency":"CZK"}}`,
		`{"totalPrice":{"amount":1,"Amount":999999,"currency":"CZK"}}`,
		`{"totalPrice":{"amount":1,"currency":"CZK"},"totalPrice":{"amount":999999,"currency":"CZK"}}`,
		`{"totalPrice":{"amount":1,"currency":"USD"}}`,
		`{"totalPrice":{"amount":1,"currency":"CZK"},"extra":true}`,
		`{"totalPrice":[{"amount":1,"currency":"CZK"}]}`,
		`{"totalPrice":{"amount":1,"currency":"CZK"}}{"totalPrice":{"amount":999999}}`,
	} {
		if a := p.post(financeHost, uri, body); a.result != "refused" {
			t.Errorf("%s: %s", body, a)
		}
	}
	p.call(ask{method: "POST", host: financeHost, uri: uri, body: refundBody(1), header: map[string]string{"Content-Encoding": "gzip"}}).refused(t, "body-unreadable")
	if refunds() != 1 {
		t.Fatal("a refused refund was sent")
	}

	mode.Store("cut")
	p.call(ask{method: "POST", host: financeHost, uri: uri, body: refundBody(2), header: map[string]string{"Idempotency-Key": "k"}}).want(t, 504, "maybe-sent", "connection")
	if refunds() != 2 {
		t.Fatalf("%d refunds after a cut connection, want 2", refunds())
	}

	mode.Store("expired")
	p.post(financeHost, uri, refundBody(3)).want(t, 401, "answered", "")
	if refunds() != 3 || logins.Load() != 1 {
		t.Fatalf("a 401 was answered by %d refunds and %d logins", refunds(), logins.Load())
	}
	mode.Store("ok")
	p.post(financeHost, uri, refundBody(4)).want(t, 201, "answered", "")
	if logins.Load() != 2 {
		t.Fatal("the refused token was used again")
	}

	// A changed password drops the token of the old one; a wrong one means that the refund was not sent.
	n := refunds()
	w.bundle("finance", map[string]string{"username": username, "password": unique("wrong")})
	eventually(t, "the new password is in use", func() bool {
		a := p.get(financeHost, "/financing/v1/applications/a-1")
		return a.result == "not-sent"
	})
	p.post(financeHost, uri, refundBody(5)).want(t, 502, "not-sent", "token-refused")
	if refunds() != n {
		t.Fatal("a refund left without a login")
	}
}

// Many callers at once share one login.
func TestLoginIsShared(t *testing.T) {
	w := newWorld(t)
	w.bundle("finance", map[string]string{"username": unique("user"), "password": unique("password")})
	var logins atomic.Int32
	w.vendor(financeHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			logins.Add(1)
			time.Sleep(200 * time.Millisecond)
			respond(rw, 200, `{"accessToken":"`+unique("access")+`"}`)
			return
		}
		respond(rw, 200, `{}`)
	})
	p := w.start(options{spec: w.financeSpec()})
	done := make(chan answer)
	for range 20 {
		go func() { done <- p.get(financeHost, "/financing/v1/applications/a-1") }()
	}
	for range 20 {
		(<-done).want(t, 200, "answered", "")
	}
	if logins.Load() != 1 {
		t.Fatalf("%d logins", logins.Load())
	}
}
