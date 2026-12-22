package e2e

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

const stockHost = "stock.example.com"

func (w *world) stockSpec() string {
	return w.specHead() + `
upstreams:
  stock:
    origin: https://stock.example.com
    auth:
      - {module: header, name: X-Api-Key, value: "file://stock#key"}
      - {module: basic, username: "file://stock#name", password: "file://stock#password"}
grants:
  item: {principal: web, upstream: stock, method: GET, path: "/items/{id}"}
`
}

// A vendor that wants a key in its own header and a name with a password beside it.
func TestKeyBesideBasic(t *testing.T) {
	w := newWorld(t)
	key, password := unique("key"), unique("password")
	pair := func() string { return base64.StdEncoding.EncodeToString([]byte("shop-user:" + password)) }
	for !strings.HasSuffix(pair(), "=") {
		password += "x"
	}
	set := func(key, name, password string) {
		w.bundle("stock", map[string]string{"key": key, "name": name, "password": password})
	}
	set(key, "shop-user", password)
	v := w.vendor(stockHost, func(rw http.ResponseWriter, r *http.Request) {
		name, given, ok := r.BasicAuth()
		if !ok || name != "shop-user" || given != password || len(r.Header.Values("X-Api-Key")) != 1 || r.Header.Get("X-Api-Key") != key || r.Header.Get("X_Api_Key") != "" {
			respond(rw, 401, `{}`)
			return
		}
		respond(rw, 200, `{"key":"`+key+`","basic":"`+strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")+`","password":"`+password+`","name":"`+name+`","bare":"`+strings.TrimRight(strings.TrimPrefix(r.Header.Get("Authorization"), "Basic "), "=")+`"}`)
	})
	p := w.controller(options{})
	p.apply(w.stockSpec(), 0)
	a := p.call(ask{method: "GET", host: stockHost, uri: "/items/1", header: map[string]string{"X-Api-Key": "of the caller", "X_api_key": "too"}}).want(t, 200, "answered", "")
	stars := func(s string) string { return strings.Repeat("*", len(s)) }
	if want := `{"key":"` + stars(key) + `","basic":"` + stars(pair()) + `","password":"` + stars(password) + `","name":"` + stars("shop-user") + `","bare":"` + stars(strings.TrimRight(pair(), "=")) + `"}`; a.body != want {
		t.Errorf("got %s", a.body)
	}

	// A secret that cannot be sent as it is is not sent at all, and the log does not quote it.
	for name, bad := range map[string][3]string{
		"a line end in the key":      {key + "\r\nX-Other: 1", "shop-user", password},
		"a word before the key":      {"Token " + key, "shop-user", password},
		"a colon in the name":        {key, "shop:user", password},
		"a line end after the name":  {key, "shop-user\n", password},
		"a line end in the password": {key, "shop-user", password + "\r\nsecond"},
		"a zero in the password":     {key, "shop-user", password + "\x00"},
	} {
		set(bad[0], bad[1], bad[2])
		p.ok("operator", "refresh", "stock")
		if a := p.get(stockHost, "/items/1"); a.result != "not-sent" || a.reason != "credential-unavailable" {
			t.Errorf("%s: %s", name, a)
		}
	}
	v.expect(t, 1)

	mail := w.vendor(shopHost, func(rw http.ResponseWriter, _ *http.Request) { respond(rw, 200, `{}`) })
	w.secret("shop", unique("token")+"\n"+unique("rest"))
	p.apply(w.shopSpec(10, ""), 1)
	p.get(shopHost, "/orders/1").want(t, 502, "not-sent", "credential-unavailable")
	mail.expect(t, 0)
	p.apply(w.stockSpec(), 2)

	password = unique("password")
	set(key, "shop-user", password)
	p.ok("operator", "refresh", "stock")
	p.get(stockHost, "/items/1").want(t, 200, "answered", "")

	good := w.stockSpec()
	for want, change := range map[string][2]string{
		"two modules set the header": {"name: X-Api-Key", "name: AUTHORIZATION"},
		"name must be":               {"name: X-Api-Key", "name: Content-Length"},
		"such as X-Api-Key":          {"name: X-Api-Key", "name: X-Posel-Call"},
		"letters, digits and dashes": {"name: X-Api-Key", "name: X_Api_Key"},
		"reference":                  {`password: "file://stock#password"`, "password: abc"},
	} {
		p.fails(want, "deployer", "validate", "-f", w.file("bad.yaml", strings.Replace(good, change[0], change[1], 1)))
	}
	for _, taken := range []string{"Proxy-Connection", "Range", "Content-Language", "X-HTTP-Method-Override"} {
		p.fails("name must be", "deployer", "validate", "-f", w.file("bad.yaml", strings.Replace(good, "name: X-Api-Key", "name: "+taken, 1)))
	}
}
