package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const apiHost = "api.example.com"

// apiSpec opens one vendor widely, for the tests that are about the way there and back.
func (w *world) apiSpec(more string) string {
	w.secret("api", unique("key"))
	return w.specHead() + `
upstreams:
  api:
    origin: https://api.example.com
    answerTimeout: 1s
    passHeaders: [X-Custom]
    auth: [{module: bearer, token: "file://api"}]
    body: {module: json}
` + more + `
grants:
  get: {principal: web, upstream: api, method: GET, path: "/v1/{id}", query: {q: {optional: true}}}
  post: {principal: web, upstream: api, method: POST, path: /v1/items, fields: {a: {max: 5}}}
  action: {principal: web, upstream: api, method: POST, path: "/v1/items/{id}/close"}
  put: {principal: web, upstream: api, method: PUT, path: "/v1/{id}", uncheckedBody: true}
  delete: {principal: web, upstream: api, method: DELETE, path: "/v1/{id}"}
`
}

// cutter answers until it is told to cut; then it reads the request and drops the connection without an answer. That
// is the moment in which Go's client, on a reused connection, sends some requests again.
func (w *world) cutter(host string) (*vendor, *atomic.Bool) {
	cut := &atomic.Bool{}
	return w.vendor(host, func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if cut.Load() {
			panic(http.ErrAbortHandler)
		}
		respond(rw, 200, `{}`)
	}), cut
}

var idempotent = map[string]string{"Idempotency-Key": "k-1", "Content-Type": "application/json"}

// No request is ever sent twice, not even where Go or Caddy would: an idempotency key, a buffered body, no body, and
// a connection that was used before.
func TestNeverTwice(t *testing.T) {
	w := newWorld(t)
	v, cut := w.cutter(apiHost)
	p := w.start(options{spec: w.apiSpec("")})
	for name, a := range map[string]ask{
		"read":                 {method: "GET", uri: "/v1/1"},
		"read with key":        {method: "GET", uri: "/v1/1", header: idempotent},
		"judged body with key": {method: "POST", uri: "/v1/items", body: `{"a":1}`, header: idempotent},
		"no body with key":     {method: "POST", uri: "/v1/items/1/close", header: idempotent},
		"streamed with key":    {method: "PUT", uri: "/v1/1", body: "plain", header: idempotent},
		"chunked with key":     {method: "PUT", uri: "/v1/1", reader: io.MultiReader(strings.NewReader("plain")), header: idempotent},
		"delete with key":      {method: "DELETE", uri: "/v1/1", header: idempotent},
	} {
		a.host = apiHost
		for range 3 {
			cut.Store(false)
			p.get(apiHost, "/v1/1").want(t, 200, "answered", "")
			p.get(apiHost, "/v1/1").want(t, 200, "answered", "")
			before := v.requests()
			if n := len(before); before[n-1].Connection != before[n-2].Connection {
				t.Fatal("reads do not share a connection, so this test proves nothing")
			}
			cut.Store(true)
			got := p.call(a)
			if got.result != "maybe-sent" || got.status != 504 {
				t.Errorf("%s: %s", name, got)
			}
			if n := len(v.requests()) - len(before); n != 1 {
				t.Errorf("%s: sent %d times", name, n)
			}
		}
	}
}

// The same with Caddy's own HTTP transport, as evidence why Posel has one: it does send twice.
func TestStockTransportSendsTwice(t *testing.T) {
	w := newWorld(t)
	v, cut := w.cutter(apiHost)
	listen := freeAddress()
	config := fmt.Sprintf(`{"admin":{"disabled":true,"config":{"persist":false}},"apps":{"http":{"servers":{"s":{"listen":[%q],"automatic_https":{"disable":true},"routes":[{"handle":[{"handler":"reverse_proxy","request_buffers":65536,"upstreams":[{"dial":%q}],"transport":{"protocol":"http","tls":{"server_name":"api.example.com","ca":{"provider":"file","pem_files":[%q]}}}}]}]}}}}}`,
		listen, v.Listener.Addr(), w.path("servers.pem"))
	cmd := exec.Command(binary("posel"), "run", "--config", w.file("stock.json", config))
	cmd.Env = []string{"HOME=" + w.dir}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	send := func(method, body string) int {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req := must(http.NewRequest(method, "http://"+listen+"/v1/1", reader))
		req.Header.Set("Idempotency-Key", "k-1")
		res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
		if err != nil {
			return 0
		}
		res.Body.Close()
		return res.StatusCode
	}
	eventually(t, "Caddy answers", func() bool { return send("GET", "") == 200 })
	twice := false
	for name, body := range map[string]string{"no body": "", "buffered body": `{"a":1}`} {
		cut.Store(false)
		send("GET", "")
		send("GET", "")
		n := len(v.requests())
		cut.Store(true)
		status := send("POST", body)
		sent := len(v.requests()) - n
		t.Logf("POST with an idempotency key, %s: sent %d times, the caller got %d", name, sent, status)
		twice = twice || sent > 1
	}
	if !twice {
		t.Fatal("Caddy's transport no longer repeats; the reason for our own is weaker")
	}
}

// The target is judged and sent in one spelling only.
func TestCanonicalTarget(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{}`) })
	p := w.start(options{spec: w.apiSpec("")})
	for uri, reason := range map[string]string{
		"/v1/../admin": "target-not-canonical", "/v1/./1": "target-not-canonical", "//v1/1": "target-not-canonical", "/v1//1": "target-not-canonical",
		"/v1/%2e%2e": "target-not-canonical", "/v1/%2E%2E": "target-not-canonical", "/v1/1%2F..%2Fadmin": "target-not-canonical", "/v1/%5c..": "target-not-canonical",
		"/v1/1;x=1": "target-not-canonical", "/v1/%31": "target-not-canonical", "/%761/1": "target-not-canonical", "/v1/a%00": "target-not-canonical",
		"/v1/%c3%28": "target-not-canonical", "/v1/%C3%28": "target-not-canonical", "/v1/1%252F2": "target-not-canonical", `/v1/1\2`: "target-not-canonical",
		"/v1/1:cancel": "no-grant", "/V1/1": "no-grant", "/v1/1/": "no-grant", "/v1/1?q=1&q=2": "query-refused", "/v1/1?x=1": "query-refused",
		"/v1/1?q=1;x=2": "query-not-canonical", "/v1/1?": "query-not-canonical", "/v1/1?q": "query-not-canonical", "/v1/1?q=%zz": "query-not-canonical",
	} {
		if a := p.get(apiHost, uri); a.result != "refused" || a.reason != reason {
			t.Errorf("%s: %s, want %s", uri, a, reason)
		}
	}
	// What Go's client would not write.
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	for _, line := range []string{"GET https://api.example.com/v1/1 HTTP/1.1", "GET http://other.example.com/v1/1 HTTP/1.1", "GET /v1/1#x HTTP/1.1", "CONNECT api.example.com:443 HTTP/1.1"} {
		c := must(tls.Dial("tcp", p.addr, &tls.Config{RootCAs: pool, ServerName: proxyHost}))
		fmt.Fprintf(c, "%s\r\nHost: api.example.com\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", line, w.identityToken(nil))
		res, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil && res.StatusCode < 400 {
			t.Errorf("%s: %d", line, res.StatusCode)
		}
		c.Close()
	}
	v.expect(t, 0)
	p.get(apiHost, "/v1/a-1?q=a%20b%2Fc").want(t, 200, "answered", "")
	if got := v.expect(t, 1)[0].URI; got != "/v1/a-1?q=a%20b%2Fc" {
		t.Fatalf("the vendor got %s", got)
	}
}

// The four outcomes an application acts on, each with its cause.
func TestOutcomes(t *testing.T) {
	w := newWorld(t)
	var mode atomic.Value
	mode.Store("")
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case "slow":
			time.Sleep(1500 * time.Millisecond)
		case "redirect":
			rw.Header().Set("Location", "https://elsewhere.example.com/")
			respond(rw, 307, ``)
		case "gzip":
			rw.Header().Set("Content-Encoding", "gzip")
			respond(rw, 200, "xx")
		case "500":
			rw.Header().Set("X-Posel-Result", "not-sent")
			respond(rw, 500, `{"vendor":"error"}`)
		case "401", "429", "503", "555":
			respond(rw, must(strconv.Atoi(mode.Load().(string))), `{}`)
		default:
			respond(rw, 200, `{}`)
		}
	})
	w.addresses["down.example.com:443"] = "127.0.0.1:1"
	w.addresses["private.example.com:443"] = "10.1.2.3:443"
	impostor := w.vendor("impostor.example.com", func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{}`) })
	w.addresses["real.example.com:443"] = impostor.Listener.Addr().String()
	more, grants := "", ""
	for _, name := range []string{"down", "private", "real"} {
		more += fmt.Sprintf("  %s: {origin: 'https://%s.example.com', auth: [{module: bearer, token: 'file://api'}]}\n", name, name)
		grants += fmt.Sprintf("  %s: {principal: web, upstream: %s, method: POST, path: /x}\n", name, name)
	}
	p := w.start(options{spec: w.apiSpec(more) + grants})
	post := func(host string) answer { return p.call(ask{method: "POST", host: host, uri: "/x"}) }

	post("down.example.com").want(t, 502, "not-sent", "connection")
	post("private.example.com").want(t, 502, "not-sent", "address-refused")
	post("real.example.com").want(t, 502, "not-sent", "vendor-certificate")
	impostor.expect(t, 0)
	post("unknown.example.com").want(t, 421, "refused", "unknown-host")

	item := func() answer { return p.post(apiHost, "/v1/items", `{"a":1}`) }
	for how, want := range map[string]func(answer) bool{
		"slow":     func(a answer) bool { return a.status == 504 && a.result == "maybe-sent" && a.reason == "timeout" },
		"redirect": func(a answer) bool { return a.status == 307 && a.result == "answered" },
		"gzip": func(a answer) bool {
			return a.status == 504 && a.result == "maybe-sent" && a.reason == "answer-encoded"
		},
		"500": func(a answer) bool {
			return a.status == 500 && a.result == "answered" && strings.Contains(a.body, "vendor")
		},
		"555": func(a answer) bool { return a.status == 555 && a.result == "answered" },
	} {
		mode.Store(how)
		n := len(v.requests())
		if a := item(); !want(a) {
			t.Errorf("%s: %s", how, a)
		}
		if sent := len(v.requests()) - n; sent != 1 {
			t.Errorf("%s: sent %d times", how, sent)
		}
	}
	if len(item().header.Get("X-Posel-Call")) < 16 {
		t.Error("no call ID")
	}
}

// What a caller cannot smuggle out and what a vendor cannot smuggle in.
func TestHeaders(t *testing.T) {
	w := newWorld(t)
	spec := w.apiSpec("")
	key := strings.TrimSpace(string(must(os.ReadFile(w.path("secrets/api")))))
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		// A vendor that repeats the credential wherever it can.
		rw.Header().Set("X-Debug", "got "+r.Header.Get("Authorization"))
		rw.Header().Set("Set-Cookie", "session="+key)
		rw.Header().Set("Trailer", "X-Tail")
		rw.WriteHeader(200)
		half := len(key) / 2
		_, _ = io.WriteString(rw, "echo "+key[:half])
		_ = http.NewResponseController(rw).Flush()
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(rw, key[half:]+" end")
		rw.Header().Set("X-Tail", key)
	})
	p := w.start(options{spec: spec})
	a := p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", header: map[string]string{
		"X-HTTP-Method-Override": "DELETE", "X_Http_Method_Override": "DELETE", "X-Original-URL": "/admin", "X-Forwarded-For": "1.2.3.4", "X-Forwarded-Host": "x",
		"Cookie": "a=b", "Proxy-Authorization": "x", "X-Posel-Subject": "", "Accept-Encoding": "gzip", "Traceparent": "00-x", "X-Custom": "kept", "X-Account": "other",
	}}).want(t, 200, "answered", "")
	if !strings.HasPrefix(a.body, "echo ***") || !strings.HasSuffix(a.body, "** end") || a.header.Get("Set-Cookie") != "" || strings.Contains(a.header.Get("X-Debug"), key) {
		t.Fatalf("got %s %v", a, a.header)
	}
	got := v.expect(t, 1)[0]
	want := []string{"Accept-Encoding", "Authorization", "User-Agent", "X-Custom"}
	var names []string
	for name := range got.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, want) || got.Header.Get("Authorization") != "Bearer "+key || got.Header.Get("Accept-Encoding") != "identity" {
		t.Fatalf("the vendor got %v", got.Header)
	}
	p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", header: map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}}).refused(t, "protocol-refused")
	p.call(ask{method: "POST", host: apiHost, uri: "/v1/items", body: `{"a":1}`, header: map[string]string{"Connection": "content-type"}}).refused(t, "protocol-refused")
	if !strings.Contains(p.log.String(), "a vendor echoed a credential") {
		t.Error("the echo is not in the log")
	}
}

// Who is calling: every wrong proof is refused, and a certificate works through the same interface as the token.
func TestIdentity(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{}`) })
	spec := strings.NewReplacer(
		"principals:\n", "  mesh: {module: mtls}\nprincipals:\n  other: {identities: [{trust: mesh, subject: \"spiffe://example.org/app/other\"}]}\n",
		`subject: "`+roleWeb+`"}]`, `subject: "`+roleWeb+`"}, {trust: mesh, subject: "`+uriWeb+`"}]`).Replace(w.apiSpec(""))
	p := w.start(options{spec: spec, clientCA: true})
	bearer := func(token string) answer {
		return p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", anonymous: true, header: map[string]string{"Authorization": "Bearer " + token}})
	}
	now := time.Now()
	for name, change := range map[string]claims{
		"expired": {"exp": now.Add(-2 * time.Minute).Unix()}, "other audience": {"aud": "someone-else"}, "other issuer": {"iss": "https://other.example.com"},
		"not yet valid": {"nbf": now.Add(10 * time.Minute).Unix()}, "no expiry": {"exp": nil},
	} {
		if a := bearer(w.identityToken(change)); a.status != 401 || a.reason != "identity-invalid" {
			t.Errorf("%s: %s", name, a)
		}
	}
	bearer(w.identityToken(claims{"sub": roleOther})).want(t, 401, "refused", "identity-unknown")
	forged := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(strings.Repeat("k", 32))}, (&jose.SignerOptions{}).WithHeader("kid", "k1")))
	bearer(must(jwt.Signed(forged).Claims(claims{"iss": issuer, "aud": audience, "sub": roleWeb, "exp": now.Add(time.Minute).Unix()}).Serialize())).want(t, 401, "refused", "identity-invalid")
	parts := strings.Split(w.identityToken(nil), ".")
	bearer("eyJhbGciOiJub25lIn0."+parts[1]+".").want(t, 401, "refused", "identity-invalid")
	p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", anonymous: true}).want(t, 401, "refused", "identity-missing")

	with := func(uri string, ca *authority, anonymous bool) answer {
		cert := ca.issue(time.Hour, uri)
		return p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", anonymous: anonymous, certificate: &cert})
	}
	with(uriWeb, w.callers, true).want(t, 200, "answered", "")
	with(uriWeb, w.callers, false).want(t, 200, "answered", "")
	with("spiffe://example.org/app/other", w.callers, true).refused(t, "no-grant")
	with("spiffe://example.org/app/other", w.callers, false).refused(t, "identity-ambiguous")
	if a := with(uriWeb, w.admins, true); a.err == nil && a.status != 401 {
		t.Fatalf("a certificate of another CA: %s", a)
	}
	v.expect(t, 2)
	if got := v.requests()[0].Header.Get("Authorization"); strings.HasPrefix(got, "Bearer ey") {
		t.Fatal("the identity token reached the vendor")
	}
}

// Large bodies pass through without being held, with their length.
func TestLargeBodies(t *testing.T) {
	w := newWorld(t)
	const size = 48 << 20
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	var received atomic.Int64
	w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			received.Store(must(io.Copy(io.Discard, r.Body)))
			respond(rw, 200, fmt.Sprintf(`{"length":%d}`, r.ContentLength))
			return
		}
		rw.Header().Set("Content-Length", strconv.Itoa(size))
		for range size / len(chunk) {
			_, _ = rw.Write(chunk)
		}
	})
	p := w.start(options{spec: w.apiSpec("")})
	before := p.peakMemory()
	defer func() {
		grew := p.peakMemory() - before
		t.Logf("a %d MiB answer and a 20 MiB upload raised the peak memory by %d MiB", size>>20, grew>>20)
		if grew > 40<<20 {
			t.Errorf("memory grew by %d MiB", grew>>20)
		}
	}()
	res := must(p.client(nil).Do(p.request(ask{method: "GET", host: apiHost, uri: "/v1/1"})))
	h := sha256.New()
	n := must(io.Copy(h, res.Body))
	res.Body.Close()
	if want := sha256.Sum256(bytes.Repeat(chunk, size/len(chunk))); n != size || res.ContentLength != size || !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatalf("got %d bytes, announced %d", n, res.ContentLength)
	}
	req := p.request(ask{method: "PUT", host: apiHost, uri: "/v1/1", reader: io.LimitReader(zeros{}, 20<<20)})
	req.ContentLength = 20 << 20
	res = must(p.client(nil).Do(req))
	raw := string(must(io.ReadAll(res.Body)))
	res.Body.Close()
	if received.Load() != 20<<20 || raw != `{"length":20971520}` {
		t.Fatalf("the vendor got %d bytes: %s", received.Load(), raw)
	}
	req = p.request(ask{method: "PUT", host: apiHost, uri: "/v1/1", reader: io.LimitReader(zeros{}, 65<<20)})
	req.ContentLength = 65 << 20
	if res, err := p.client(nil).Do(req); err == nil {
		res.Body.Close()
		if res.StatusCode != 413 {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

// A Node client that only changes where it connects.
func TestNodeClient(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node")
	}
	w := newWorld(t)
	w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{"ok":true}`) })
	p := w.start(options{spec: w.apiSpec("")})
	host, port, _ := net.SplitHostPort(p.addr)
	script := `const https=require("https"),fs=require("fs");
const agent=new https.Agent({host:process.argv[1],port:process.argv[2],servername:"posel.example.com",ca:fs.readFileSync(process.argv[3])});
agent.createConnection=((make)=>(o,cb)=>make.call(agent,{...o,host:process.argv[1],port:process.argv[2],servername:"posel.example.com"},cb))(agent.createConnection);
const r=https.request("https://api.example.com/v1/items",{agent,method:"POST",headers:{authorization:"Bearer "+process.argv[4],"content-type":"application/json"}},(res)=>{let b="";res.on("data",(c)=>b+=c);res.on("end",()=>console.log(res.statusCode,res.headers["x-posel-result"],b))});r.end('{"a":2}');`
	out, err := exec.Command(node, "-e", script, host, port, w.path("servers.pem"), w.identityToken(nil)).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != `200 answered {"ok":true}` {
		t.Fatalf("%v %s", err, out)
	}
}
