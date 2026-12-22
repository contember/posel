package e2e

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Two integrations with one key and different scopes: neither gets the other's token.
func TestTokensKeepTheirScope(t *testing.T) {
	w := newWorld(t)
	w.bundle("account", map[string]string{"key": pkcs8(rsaKey())})
	w.vendor("login.example.com", func(rw http.ResponseWriter, r *http.Request) {
		token := must(jwt.ParseSigned(must(url.ParseQuery(body(r))).Get("assertion"), []jose.SignatureAlgorithm{jose.RS256}))
		c := map[string]any{}
		_ = token.UnsafeClaimsWithoutVerification(&c)
		respond(rw, 200, fmt.Sprintf(`{"access_token":"token-for-%s","expires_in":3600}`, c["scope"]))
	})
	spec, grants := w.specHead()+"upstreams:\n", "grants:\n"
	vendors := map[string]*vendor{}
	for _, scope := range []string{"write", "read"} {
		vendors[scope] = w.vendor(scope+".example.com", ok)
		spec += fmt.Sprintf("  %s: {origin: 'https://%s.example.com', auth: [{module: jwt_bearer, url: 'https://login.example.com/token', issuer: me, key: 'file://account#key', scope: %s}]}\n", scope, scope, scope)
		grants += fmt.Sprintf("  %s: {principal: web, upstream: %s, method: GET, path: /x}\n", scope, scope)
	}
	p := w.start(options{spec: spec + grants})
	for _, scope := range []string{"write", "read"} {
		p.get(scope+".example.com", "/x").want(t, 200, "answered", "")
		if got := vendors[scope].requests()[0].Header.Get("Authorization"); got != "Bearer token-for-"+scope {
			t.Errorf("%s got %q", scope, got)
		}
	}
}

// What is suspended stays so under another name.
func TestSuspensionFollowsRenames(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	spec := w.shopSpec(10, "")
	p.apply(spec, 0)
	revision := 1
	for _, c := range []struct {
		what   string
		change []string
	}{
		{"principal/web", []string{"web", "frontend"}},
		{"principal/web", []string{"web", "frontend", "platform", "cluster"}},
		{"grant/read", []string{"  read:", "  view:", "{id}", "{order}"}},
		{"upstream/shop", []string{"  shop:", "  store:"}},
	} {
		kind, target, _ := strings.Cut(c.what, "/")
		id := strings.TrimSpace(p.ok("operator", "pause", "--"+kind, target, "--reason", "incident"))
		renamed := strings.NewReplacer(c.change...).Replace(spec)
		if kind == "upstream" {
			renamed = strings.ReplaceAll(renamed, "upstream: shop", "upstream: store")
		}
		if kind == "principal" {
			renamed = strings.Replace(renamed, "app-frontend", "app-web", 1)
		}
		p.apply(renamed, revision)
		if a := p.get(shopHost, "/orders/1"); a.reason != "suspended" {
			t.Errorf("%s: %s", c.what, a)
		}
		p.apply(spec, revision+1)
		revision += 2
		p.ok("operator", "resume", id)
		p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	}
}

// A reload that fails leaves the old configuration running, so its suspensions must hold. Caddy starts its parts in
// random order, hence the repetition.
func TestNativeReloadFailureKeepsTheBrake(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{extra: "adminSocket: " + w.path("admin.sock") + "\n"})
	p.apply(w.shopSpec(10, ""), 0)
	p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident")
	taken := must(net.Listen("tcp", "127.0.0.1:0"))
	defer taken.Close()
	o := options{addr: taken.Addr().String(), name: "standalone", spec: w.shopSpec(10, ""), extra: "adminSocket: " + w.path("admin.sock") + "\n"}
	config := w.bootstrap(&o)
	for range 8 {
		out, err := exec.Command(binary("posel"), "reload", "--config", config, "--adapter", "posel", "--address", "unix/"+w.path("admin.sock")).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "address already in use") {
			t.Fatalf("the reload should fail on its port: %v %s", err, out)
		}
		p.get(shopHost, "/orders/1").refused(t, "suspended")
	}
}

// A stop made after a reload of Caddy, or by a request that began before it, reaches calls and rules on both sides.
func TestNativeReloadKeepsTheBrake(t *testing.T) {
	w := newWorld(t)
	w.streamVendors()
	o := options{extra: "adminSocket: " + w.path("admin.sock") + "\n"}
	p := w.controller(o)
	p.apply(w.streamUpstream(w.streamSpec()), 0)
	_, ended := p.stream()

	// A pause whose body is still on its way when the reload comes.
	id := w.admins.issue(time.Hour, people+"operator").pair()
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	slow := must(tls.Dial("tcp", p.manage, &tls.Config{RootCAs: pool, ServerName: "localhost", Certificates: []tls.Certificate{id}}))
	defer slow.Close()
	pause := `{"kind":"upstream","target":"finance","reason":"incident"}`
	fmt.Fprintf(slow, "POST /v1/suspensions HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s", len(pause), pause[:10])
	time.Sleep(200 * time.Millisecond)

	config := w.path("posel.yaml")
	reloaded := w.file("reloaded.yaml", strings.Replace(string(must(os.ReadFile(config))), "logLevel: DEBUG", "logLevel: DEBUG\ngracePeriod: 20s", 1))
	if out, err := exec.Command(binary("posel"), "reload", "--config", reloaded, "--adapter", "posel", "--address", "unix/"+w.path("admin.sock")).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	p.get(financeHost, "/financing/v1/applications/a-1").want(t, 200, "answered", "")
	_, _ = io.WriteString(slow, pause[10:])
	if res, err := http.ReadResponse(bufio.NewReader(slow), nil); err != nil || res.StatusCode != 200 {
		t.Fatalf("the pause failed: %v", err)
	}
	p.get(financeHost, "/financing/v1/applications/a-1").refused(t, "suspended")

	if !runs(ended, 300*time.Millisecond) {
		t.Fatal("the stream ended early")
	}
	p.ok("operator", "pause", "--upstream", "stream", "--reason", "incident")
	if runs(ended, 3*time.Second) {
		t.Fatal("a stream from before the reload outlived the stop")
	}
}

// rawVendor answers with bytes of the test's choice and may add some after the answer.
func (w *world) rawVendor(host string, reply func(key string) (answer, later string)) {
	cert := w.servers.issue(time.Hour, host)
	l := must(tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert.pair()}}))
	w.t.Cleanup(func() { l.Close() })
	w.addresses[host+":443"] = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				first, later := reply(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
				_, _ = io.WriteString(c, first)
				time.Sleep(200 * time.Millisecond)
				_, _ = io.WriteString(c, later)
				time.Sleep(200 * time.Millisecond)
			}(c)
		}
	}()
}

// Places where a vendor's echo passes by the mask: interim answers, trailers, two encodings, a short key and bytes on
// an idle connection. The leak check at the end reads logs and answers.
func TestEchoesBesideTheMask(t *testing.T) {
	const plain = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
	for name, c := range map[string]struct {
		reply func(key string) (string, string)
		want  string
	}{
		"interim answer": {func(k string) (string, string) {
			return "HTTP/1.1 103 Early Hints\r\nX-Debug: " + k + "\r\n\r\n" + plain, ""
		}, "answered"},
		"broken trailer": {func(k string) (string, string) {
			return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n" + k + "\r\n\r\n", ""
		}, "answered"},
		"two encodings": {func(k string) (string, string) {
			return "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}", ""
		}, "maybe-sent"},
		"idle connection": {func(k string) (string, string) { return plain, "HTTP/1.1 400 " + k + "\r\n\r\n" }, "answered"},
		"broken header":   {func(k string) (string, string) { return "HTTP/1.1 200 OK\r\n" + k + "\r\n\r\n", "" }, "maybe-sent"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.rawVendor(apiHost, c.reply)
			p := w.start(options{spec: w.apiSpec("")})
			if a := p.get(apiHost, "/v1/1"); a.result != c.want {
				t.Fatalf("got %s", a)
			}
			time.Sleep(500 * time.Millisecond)
			if name == "idle connection" && !strings.Contains(p.log.String(), "message was withheld") {
				t.Fatal("the library said nothing, so this test proves nothing")
			}
		})
	}
	t.Run("short key", func(t *testing.T) {
		w := newWorld(t)
		w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
			respond(rw, 200, `{"echo":"`+r.Header.Get("Authorization")+`"}`)
		})
		spec := w.apiSpec("")
		w.secret("api", "q7Zx1")
		p := w.start(options{spec: spec})
		if a := p.get(apiHost, "/v1/1"); strings.Contains(a.body, "q7Zx1") {
			t.Fatalf("got %s", a)
		}
	})
}

// A form field and a query parameter of one name: servers disagree which one counts.
func TestQueryAgainstBody(t *testing.T) {
	w := newWorld(t)
	w.secret("api", unique("key"))
	v := w.vendor(apiHost, ok)
	p := w.start(options{spec: w.specHead() + `
upstreams:
  api: {origin: https://api.example.com, auth: [{module: query, name: key, value: "file://api"}], body: {module: form}}
grants:
  pay: {principal: web, upstream: api, method: POST, path: "/pay/a:b", query: {account: {in: ["7"], optional: true}}, fields: {account: {optional: true}, amount: {optional: true}, key: {optional: true}}}
`})
	form(p, apiHost, "/pay/a:b?account=7", "amount=1").want(t, 200, "answered", "")
	form(p, apiHost, "/pay/a:b?account=7", "account=8").refused(t, "query-refused")
	form(p, apiHost, "/pay/a:b", "key=mine").refused(t, "query-refused")
	form(p, apiHost, "/pay/a%3Ab", "amount=1").refused(t, "no-grant")
	v.expect(t, 1)
}

// A replica speaks only for itself.
func TestReplicaCannotPoseAsAnother(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{w.admins.issue(time.Hour, "spiffe://example.org/posel/replica/b").pair()}}}}
	for instance, want := range map[string]int{"a": 403, "b": 200} {
		res := must(c.Post("https://localhost:"+port(p.manage)+"/v1/sync", "application/json", strings.NewReader(`{"instance":"`+instance+`","binary":"","modules":[],"active":0,"suspensionsRevision":0}`)))
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", instance, res.StatusCode, want)
		}
	}
}
