package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	warehouseHost = "warehouse.example.com"
	tokenHost     = "tokens.example.com"
	accountName   = "reader@project.example.com"
)

// warehouse takes the token that its token service gives for a statement signed by the account's key.
type warehouse struct {
	*vendor
	tokens *vendor
	w      *world

	mu     sync.Mutex
	key    *rsa.PrivateKey
	token  string
	answer http.HandlerFunc // of the token service, instead of the usual one
}

func (w *world) warehouse(t *testing.T) *warehouse {
	h := &warehouse{w: w}
	h.rotate(func(key *rsa.PrivateKey) string {
		return pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))
	})
	h.tokens = w.vendor(tokenHost, func(rw http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.answer != nil {
			h.answer(rw, r)
			return
		}
		assertion := r.PostFormValue("assertion")
		w.never(assertion)
		statement, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.RS256})
		var c struct {
			jwt.Claims
			Scope string `json:"scope"`
		}
		if err != nil || statement.Claims(h.key.Public(), &c) != nil {
			respond(rw, 400, `{"error":"invalid_grant","error_description":"`+assertion+`"}`)
			return
		}
		if len(r.PostForm) != 2 || r.PostFormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || r.URL.Path != "/token" || r.Header.Get("Authorization") != "" {
			t.Errorf("the token service got %s %v", r.URL, r.PostForm)
		}
		if c.Issuer != accountName || c.Scope != "warehouse.read" || len(c.Audience) != 1 || c.Audience[0] != "https://"+tokenHost+"/token" || time.Until(c.Expiry.Time()) > time.Hour || time.Since(c.IssuedAt.Time()) > time.Minute {
			t.Errorf("the statement says %+v", c)
		}
		h.token = strings.ReplaceAll(unique("ya29.c"), "=", "") + "...."
		w.never(h.token)
		respond(rw, 200, string(must(json.Marshal(map[string]any{"access_token": h.token, "expires_in": 3599, "token_type": "Bearer"}))))
	})
	h.vendor = w.vendor(warehouseHost, func(rw http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+h.token {
			respond(rw, 401, `{}`)
			return
		}
		respond(rw, 200, `{"by":"`+accountName+`"}`)
	})
	return h
}

// rotate gives the account another key and stores it as the file that the vendor hands out.
func (h *warehouse) rotate(spell func(*rsa.PrivateKey) string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.key = must(rsa.GenerateKey(rand.Reader, 2048))
	text := spell(h.key)
	h.w.never(text)
	h.w.file("secrets/warehouse", string(must(json.Marshal(map[string]string{"type": "service_account", "client_email": accountName, "private_key": text}))))
}

func (h *warehouse) reply(f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.answer = f
}

func (w *world) warehouseSpec() string {
	return w.specHead() + `
upstreams:
  warehouse:
    origin: https://warehouse.example.com
    auth: [{module: jwt_bearer, url: "https://tokens.example.com/token", issuer: "file://warehouse#client_email", key: "file://warehouse#private_key", scope: warehouse.read}]
    body: {module: json}
grants:
  query: {principal: web, upstream: warehouse, method: POST, path: /queries, fields: {query: {pattern: 'SELECT name FROM shop\.[a-z]+'}}}
`
}

// A service account signs a statement with its key; the application holds neither the key nor the token.
func TestServiceAccount(t *testing.T) {
	w := newWorld(t)
	h := w.warehouse(t)
	p := w.controller(options{})
	p.apply(w.warehouseSpec(), 0)
	query := func() answer { return p.post(warehouseHost, "/queries", `{"query":"SELECT name FROM shop.goods"}`) }
	expect := func(when string, logins, operations int) {
		t.Helper()
		if l, o := len(h.tokens.requests()), len(h.requests()); l != logins || o != operations {
			t.Fatalf("%s: %d logins and %d operations, want %d and %d", when, l, o, logins, operations)
		}
	}

	// The name of the account is no credential and stays readable.
	if a := query().want(t, 200, "answered", ""); a.body != `{"by":"`+accountName+`"}` {
		t.Errorf("got %s", a.body)
	}
	query().want(t, 200, "answered", "")
	expect("one token serves more calls", 1, 2)
	p.post(warehouseHost, "/queries", `{"query":"SELECT name FROM other.goods"}`).refused(t, "field-refused")
	expect("a refused call needs no token", 1, 2)

	h.mu.Lock()
	h.token = "ended"
	h.mu.Unlock()
	query().want(t, 401, "answered", "")
	query().want(t, 200, "answered", "")
	expect("a refused token", 2, 4)

	h.rotate(func(key *rsa.PrivateKey) string {
		return pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	})
	p.ok("operator", "refresh", "warehouse")
	query().want(t, 200, "answered", "")
	expect("a new key", 3, 5)

	// Whatever goes wrong with the login, the operation was not sent.
	pkcs8 := func(key *rsa.PrivateKey) string {
		return pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))
	}
	for name, c := range map[string]struct {
		spell  func(*rsa.PrivateKey) string
		answer http.HandlerFunc
		reason string
	}{
		"refused, with an echo": {pkcs8, func(rw http.ResponseWriter, r *http.Request) {
			assertion := r.PostFormValue("assertion")
			w.never(assertion)
			respond(rw, 400, assertion)
		}, "login-refused"},
		"failed":            {pkcs8, func(rw http.ResponseWriter, _ *http.Request) { respond(rw, 503, ``) }, "login-unreachable"},
		"no token":          {pkcs8, ok, "login-answer"},
		"no lifetime":       {pkcs8, func(rw http.ResponseWriter, _ *http.Request) { respond(rw, 200, `{"access_token":"x"}`) }, "login-answer"},
		"a broken key":      {func(*rsa.PrivateKey) string { return "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" }, nil, "signing-key-invalid"},
		"two keys":          {func(key *rsa.PrivateKey) string { return pkcs8(key) + pkcs8(key) }, nil, "signing-key-invalid"},
		"a key that is not": {func(*rsa.PrivateKey) string { return w.servers.issue(time.Hour, "x").key }, nil, "signing-key-invalid"},
	} {
		h.reply(c.answer)
		h.rotate(c.spell)
		p.ok("operator", "refresh", "warehouse")
		if a := query(); a.result != "not-sent" || a.reason != c.reason {
			t.Errorf("%s: %s", name, a)
		}
	}
	if got := len(h.requests()); got != 5 {
		t.Errorf("%d operations were sent without a token", got-5)
	}

	good := w.warehouseSpec()
	for want, change := range map[string][2]string{
		"scope must name":  {"scope: warehouse.read", `scope: "a  b"`},
		"plain https":      {"https://tokens.example.com/token", "https://tokens.example.com/token?key=1"},
		"bootstrap allows": {"https://tokens.example.com/token", "https://tokens.example.org/token"},
		"reference":        {`"file://warehouse#private_key"`, "abc"},
	} {
		p.fails(want, "deployer", "validate", "-f", w.file("bad.yaml", strings.Replace(good, change[0], change[1], 1)))
	}
}
