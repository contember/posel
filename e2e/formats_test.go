package e2e

import (
	"net/http"
	"strings"
	"testing"
)

const deskHost = "desk.example.com"

// deskSpec is a vendor that takes JSON, a form and a file, and gives out one key for each of its two domains.
func (w *world) deskSpec() string {
	return w.specHead() + `
upstreams:
  desk:
    origin: https://desk.example.com
    auth: [{module: bearer, token: "file://desk#first"}]
    body: {module: json}
grants:
  ticket: {principal: web, upstream: desk, method: GET, path: "/tickets/{id}"}
  send-first:
    principal: web
    upstream: desk
    method: POST
    path: /emails
    fields: {from: {in: [info@first.example.com]}, text: {}}
  send-second:
    principal: web
    upstream: desk
    method: POST
    path: /emails
    auth: [{module: bearer, token: "file://desk#second"}]
    fields: {from: {in: [info@second.example.com]}, text: {}}
  orders:
    principal: web
    upstream: desk
    method: POST
    path: /orders
    fields: {"[].code": {pattern: '[a-z]+', maxItems: 1, optional: true}, "[].note": {optional: true}}
  call:
    principal: web
    upstream: desk
    method: POST
    path: "/calls/{id}"
    body: {module: form}
    fields: {Url: {pattern: 'https://shop\.example\.com/.*'}, Method: {in: [POST]}, Text: {optional: true}}
  file:
    principal: web
    upstream: desk
    method: POST
    path: /files
    query: {file: {optional: true}, page: {optional: true}}
    body: {module: multipart}
    fields:
      file.filename: {pattern: '[^/]{1,80}\.pdf'}
      file.type: {in: [application/pdf]}
      file.size: {min: 1, max: 1000}
      note: {optional: true, maxLength: 20}
`
}

func (w *world) desk() (v *vendor, first, second string) {
	first, second = unique("first"), unique("second")
	w.bundle("desk", map[string]string{"first": first, "second": second})
	v = w.vendor(deskHost, func(rw http.ResponseWriter, r *http.Request) {
		respond(rw, 200, `{"echo":"`+r.Header.Get("Authorization")+`"}`)
	})
	return v, first, second
}

func (v *vendor) last() received {
	got := v.requests()
	return got[len(got)-1]
}

// Two keys of one vendor: the grant that lets the call through decides which one it gets, and no caller can have the
// other.
func TestKeyOfTheGrant(t *testing.T) {
	w := newWorld(t)
	v, first, second := w.desk()
	p := w.controller(options{})
	p.apply(w.deskSpec(), 0)
	mail := func(from string) string { return `{"from":"` + from + `","text":"x"}` }
	for from, key := range map[string]string{"info@first.example.com": first, "info@second.example.com": second} {
		a := p.post(deskHost, "/emails", mail(from)).want(t, 200, "answered", "")
		if got := v.last(); got.Header.Get("Authorization") != "Bearer "+key || got.Body != mail(from) {
			t.Errorf("%s: the vendor got %+v", from, got)
		}
		if strings.Contains(a.body, key) || !strings.Contains(a.body, "***") {
			t.Errorf("%s: the key is not masked: %s", from, a.body)
		}
	}
	p.get(deskHost, "/tickets/1").want(t, 200, "answered", "")
	if got := v.last().Header.Get("Authorization"); got != "Bearer "+first {
		t.Errorf("a grant without a key of its own sent %s", got)
	}
	p.post(deskHost, "/emails", mail("info@third.example.com")).refused(t, "field-refused")
	v.expect(t, 3)

	// The key of a grant is refreshed and watched with those of its upstream.
	first, second = unique("first"), unique("second")
	w.bundle("desk", map[string]string{"first": first, "second": second})
	p.ok("operator", "refresh", "desk")
	p.post(deskHost, "/emails", mail("info@second.example.com")).want(t, 200, "answered", "")
	if got := v.last().Header.Get("Authorization"); got != "Bearer "+second {
		t.Errorf("after a refresh the vendor got %s", got)
	}
	w.bundle("desk", map[string]string{"first": first})
	p.ok("operator", "refresh", "desk")
	p.post(deskHost, "/emails", mail("info@second.example.com")).want(t, 502, "not-sent", "credential-unavailable")
	p.post(deskHost, "/emails", mail("info@first.example.com")).want(t, 200, "answered", "")
	if out := p.ok("viewer", "integrations"); !strings.Contains(out, `"missing"`) {
		t.Errorf("the state does not say that a key is missing: %s", out)
	}

	good := w.deskSpec()
	for want, change := range map[string][2]string{
		"auth is empty":                             {`auth: [{module: bearer, token: "file://desk#second"}]`, "auth: []"},
		"unknown module auth.other":                 {`auth: [{module: bearer, token: "file://desk#second"}]`, "auth: [{module: other}]"},
		"unknown module body.other":                 {"body: {module: form}", "body: {module: other}"},
		"maxItems is for the arrays of a JSON body": {"note: {optional: true, maxLength: 20}", "'note[]': {optional: true, maxItems: 1}"},
		"no fields to judge":                        {`path: "/tickets/{id}"}`, `path: "/tickets/{id}", body: {module: form}}`},
	} {
		p.fails(want, "deployer", "validate", "-f", w.file("bad.yaml", strings.Replace(good, change[0], change[1], 1)))
	}
}

// Two valid items in one call are refused where the grant allows one.
func TestItemsOfOneCall(t *testing.T) {
	w := newWorld(t)
	v, _, _ := w.desk()
	p := w.start(options{spec: w.deskSpec()})
	post := func(body string) answer {
		return p.call(ask{method: "POST", host: deskHost, uri: "/orders", body: body, header: map[string]string{"Content-Type": "application/json"}})
	}
	post(`[{"code":"a"}]`).want(t, 200, "answered", "")
	post(`[{"code":"b","note":"x"}]`).want(t, 200, "answered", "")
	for _, body := range []string{`[{"code":"a"},{"code":"b"}]`, `[{"code":"a"},{"note":"x"}]`} {
		post(body).refused(t, "field-refused")
	}
	v.expect(t, 2)
}

// The vendor gets the form or the file byte for byte, and nothing of it reaches the log.
func TestFormAndFile(t *testing.T) {
	w := newWorld(t)
	v, _, _ := w.desk()
	p := w.start(options{spec: w.deskSpec()})
	text, name, content := unique("text"), "letter-"+w.neverPlain("name")+".pdf", "%PDF\x00\xff\xfe\r\n"+unique("content")
	w.never(content[8:])

	const formType = "application/x-www-form-urlencoded"
	form := func(kind, body string) answer {
		return p.call(ask{method: "POST", host: deskHost, uri: "/calls/CA1", body: body, header: map[string]string{"Content-Type": kind}})
	}
	w.never(text)
	good := "Url=https%3A%2F%2Fshop.example.com%2Fanswer%3Fa%3D1&Method=POST&Text=" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(text)
	form(formType, good).want(t, 200, "answered", "")
	if got := v.last(); got.Body != good || got.Header.Get("Content-Type") != formType {
		t.Errorf("the vendor got %+v", got)
	}
	form(formType, strings.Replace(good, "shop.", "evil.", 1)).refused(t, "field-refused")
	form(formType, good+"&Record=true").refused(t, "field-refused")
	form(formType, good+"&Method=POST").refused(t, "field-refused")
	form(formType, good+"&method=GET").refused(t, "body-unreadable")
	form("application/json", `{"Url":"https://shop.example.com/","Method":"POST"}`).refused(t, "body-unreadable")

	const boundary = "----formdata-0123"
	uri := "/files"
	upload := func(name, kind, content, more string) answer {
		return p.call(ask{method: "POST", host: deskHost, uri: uri, header: map[string]string{"Content-Type": "multipart/form-data; boundary=" + boundary},
			body: "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\nContent-Type: " + kind + "\r\n\r\n" + content + "\r\n" + more + "--" + boundary + "--\r\n"})
	}
	upload(name, "application/pdf", content, "").want(t, 200, "answered", "")
	if got := v.last(); !strings.Contains(got.Body, "\r\n\r\n"+content+"\r\n--"+boundary) || got.Header.Get("Content-Type") != "multipart/form-data; boundary="+boundary {
		t.Errorf("the vendor got %+v", got)
	}
	upload(name, "text/html", content, "").refused(t, "field-refused")
	upload("letter.exe", "application/pdf", content, "").refused(t, "field-refused")
	upload("../letter.pdf", "application/pdf", content, "").refused(t, "body-unreadable")
	upload(name, "application/pdf", strings.Repeat("x", 1001), "").refused(t, "field-refused")
	upload(name, "application/pdf", content, "--"+boundary+"\r\nContent-Disposition: form-data; name=\"public\"\r\n\r\ntrue\r\n").refused(t, "field-refused")
	upload(name, "application/pdf", content+"\r\n--"+boundary+"--\r\n", "").refused(t, "body-unreadable")
	// The file is under a name of its own, which the query must not have too.
	uri = "/files?File=1"
	upload(name, "application/pdf", content, "").refused(t, "query-refused")
	uri = "/files?file=1"
	upload(name, "application/pdf", content, "").refused(t, "query-refused")
	p.post(deskHost, "/files", `{"file":{"filename":"a.pdf"}}`).refused(t, "body-unreadable")
	v.expect(t, 2)
}

// neverPlain is a value for a place that takes letters and digits only.
func (w *world) neverPlain(label string) string {
	value := strings.NewReplacer("+", "a", "/", "b", "=", "c").Replace(unique(label))
	w.never(value)
	return value
}
