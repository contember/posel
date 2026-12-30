package e2e

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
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
    auth: [{module: bearer, token: "file://api"}]
    body: {module: json}
` + more + `
grants:
  get: {principal: web, upstream: api, method: GET, path: "/v1/{id}", query: {q: {optional: true}}}
  post: {principal: web, upstream: api, method: POST, path: /v1/items, fields: {a: {max: 5}}}
  action: {principal: web, upstream: api, method: POST, path: "/v1/items/{id}/close"}
  put: {principal: web, upstream: api, method: PUT, path: "/v1/{id}", fields: {a: {max: 5}}}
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

// No request is ever sent twice, not even where Go would: an idempotency key, a buffered body, no body, and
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
		"put with key":         {method: "PUT", uri: "/v1/1", body: `{"a":1}`, header: idempotent},
		"chunked with key":     {method: "PUT", uri: "/v1/1", header: idempotent},
		"delete with key":      {method: "DELETE", uri: "/v1/1", header: idempotent},
	} {
		a.host = apiHost
		for range 3 {
			if name == "chunked with key" {
				a.reader = io.MultiReader(strings.NewReader(`{"a":1}`)) // a type whose length Go cannot tell
			}
			cut.Store(false)
			// Two calls of the same kind first, as each kind may have connections of its own.
			for range 2 {
				p.call(a).want(t, 200, "answered", "")
				if a.reader != nil {
					a.reader = io.MultiReader(strings.NewReader(`{"a":1}`))
				}
			}
			before := v.requests()
			if n := len(before); (before[n-1].Connection == before[n-2].Connection) != (a.method == "GET") {
				t.Fatalf("%s: a read must meet a used connection here and a write must not", name)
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
		rw.Header().Set("Location", "/?key="+url.QueryEscape(key))
		rw.Header().Set("Etag", key)
		rw.Header().Set("Retry-After", "7")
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
		"Cookie": "a=b", "Proxy-Authorization": "x", "Accept-Encoding": "gzip", "Traceparent": "00-x", "X-Account": "other",
	}}).want(t, 200, "answered", "")
	if !strings.HasPrefix(a.body, "echo ***") || !strings.HasSuffix(a.body, "** end") || a.header.Get("Retry-After") != "7" || !strings.HasPrefix(a.header.Get("Etag"), "***") {
		t.Fatalf("got %s %v", a, a.header)
	}
	for name := range a.header {
		if !slices.Contains([]string{"Content-Type", "Date", "Etag", "Retry-After", headerWhat, "X-Posel-Call"}, name) {
			t.Errorf("the application got the vendor's %s", name)
		}
	}
	got := v.expect(t, 1)[0]
	want := []string{"Accept-Encoding", "Authorization", "User-Agent"}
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

// Only JSON and the types that the spec names reach the application. Of the rest it learns the status, and that there
// was more.
func TestAnswerTypes(t *testing.T) {
	w := newWorld(t)
	spec := strings.Replace(w.apiSpec(""), "    body: {module: json}\n", "    body: {module: json}\n    answerTypes: [application/xml]\n", 1)
	key := strings.TrimSpace(string(must(os.ReadFile(w.path("secrets/api")))))
	spelled := strings.NewReplacer("+", "&plus;", "/", "&#0000000047;", "=", "&equals;").Replace(key)
	var status int
	var types []string
	var body, tag, language string
	w.vendor(apiHost, func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header()["Content-Type"] = types
		rw.Header().Set("Etag", tag)
		rw.Header().Set("Content-Language", language)
		rw.WriteHeader(status)
		_, _ = io.WriteString(rw, body)
	})
	p := w.start(options{spec: spec})
	for name, c := range map[string]struct {
		status int
		types  []string
		body   string
		reason string
	}{
		"an error page":        {500, []string{"text/html"}, "<p>" + spelled, "answer-withheld"},
		"a page that is fine":  {200, []string{"text/html"}, "<p>", "answer-withheld"},
		"no type":              {200, nil, "{}", "answer-withheld"},
		"two types":            {200, []string{"application/json", "text/html"}, "{}", "answer-withheld"},
		"a broken type":        {200, []string{"application/json; ="}, "{}", "answer-withheld"},
		"JSON in UTF-16":       {200, []string{"application/json; charset=utf-16"}, "{\x00}\x00", "answer-withheld"},
		"JSON":                 {200, []string{"Application/JSON; charset=UTF-8"}, `{"e":"` + spelled + `"}`, ""},
		"JSON of another name": {404, []string{"application/problem+json"}, `{}`, ""},
		"a named type":         {200, []string{"application/xml"}, "<e>" + spelled + "</e>", ""},
		"nothing":              {200, nil, "", ""},
		"nothing by status":    {204, nil, "", ""},
	} {
		status, types, body = c.status, c.types, c.body
		a := p.get(apiHost, "/v1/1")
		want := strings.ReplaceAll(c.body, spelled, strings.Repeat("*", len(spelled)))
		if c.reason != "" {
			want = ""
		}
		if a.err != nil || a.status != c.status || a.result != "answered" || a.reason != c.reason || a.body != want {
			t.Errorf("%s: got %s", name, a)
		}
		if c.reason != "" && a.header.Get("Content-Type") != "" {
			t.Errorf("%s: the type of a body that is not there", name)
		}
	}
	// Neither may a header carry what the mask cannot judge.
	status, types, body = 200, []string{"application/json"}, "{}"
	tag, language = longNumber(key), "\xe1"
	if a := p.get(apiHost, "/v1/1").want(t, 200, "answered", ""); a.body != "{}" || a.header.Get("Etag")+a.header.Get("Content-Language") != "" {
		t.Errorf("got %s %v", a, a.header)
	}
	if !strings.Contains(p.log.String(), `"reason":"answer-withheld"`) {
		t.Error("the log does not say it")
	}
}

// A file of a named type passes byte by byte. One that is too large or has a credential in it never looks whole.
func TestBinaryAnswers(t *testing.T) {
	w := newWorld(t)
	const limit = 200_000
	spec := strings.Replace(w.apiSpec(""), "    body: {module: json}\n", "    body: {module: json}\n    binaryAnswers: {types: [audio/mpeg], maxBytes: "+strconv.Itoa(limit)+"}\n", 1)
	key := strings.TrimSpace(string(must(os.ReadFile(w.path("secrets/api")))))
	noise := func(size int) string {
		b := make([]byte, size)
		_, _ = rand.NewChaCha8([32]byte{1}).Read(b)
		return "ID3\x04\x00\xff\xfb" + string(b[7:])
	}
	var status int
	var kind, body string
	var announced bool
	w.vendor(apiHost, func(rw http.ResponseWriter, _ *http.Request) {
		if kind == "" {
			rw.Header()["Content-Type"] = nil
		} else {
			rw.Header().Set("Content-Type", kind)
		}
		if announced {
			rw.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		rw.WriteHeader(status)
		_ = http.NewResponseController(rw).Flush()
		_, _ = io.WriteString(rw, body)
	})
	p := w.start(options{spec: spec})
	inside := func(at int, what string) string {
		file := noise(limit)
		return file[:at] + what + file[at+len(what):]
	}
	const whole, withheld, broken, refused = "whole", "withheld", "broken", "refused"
	for name, c := range map[string]struct {
		status    int
		kind      string
		body      string
		announced bool
		want      string
	}{
		"a file":                                 {200, "audio/mpeg", noise(1000), true, whole},
		"zero bytes alone":                       {200, "audio/mpeg", strings.Repeat("\x00", 1000), true, whole},
		"a file up to the limit":                 {200, "audio/mpeg", noise(limit), true, whole},
		"one of unknown length up to the limit":  {200, "audio/mpeg", noise(limit), false, whole},
		"a file over the limit":                  {200, "audio/mpeg", noise(limit + 1), true, refused},
		"one of unknown length over the limit":   {200, "audio/mpeg", noise(limit + 1), false, broken},
		"an unnamed type":                        {200, "audio/wav", noise(1000), true, withheld},
		"bytes of no type":                       {200, "", noise(1000), true, withheld},
		"bytes that say they are JSON":           {200, "application/json", noise(1000), true, withheld},
		"an error with bytes":                    {500, "audio/mpeg", noise(1000), true, withheld},
		"a credential at the start":              {200, "audio/mpeg", inside(100, key), true, withheld},
		"a credential further on":                {200, "audio/mpeg", inside(150_000, key), true, broken},
		"a credential across two parts":          {200, "audio/mpeg", inside(4*32<<10-len(key)/2, key), true, broken},
		"a credential escaped for a URL":         {200, "audio/mpeg", inside(150_000, url.QueryEscape(key)), true, broken},
		"a credential escaped for HTML":          {200, "audio/mpeg", inside(150_000, strings.NewReplacer("+", "&plus;", "/", "&#47;", "=", "&equals;").Replace(key)), true, broken},
		"a credential escaped for JSON":          {200, "audio/mpeg", inside(150_000, fmt.Sprintf("\\u%04x", key[0])+key[1:]), true, broken},
		"a credential at the very end":           {200, "audio/mpeg", inside(limit-len(key), key), true, broken},
		"the beginning of a credential, no more": {200, "audio/mpeg", inside(limit-len(key)+1, key[:len(key)-1]), true, whole},
	} {
		status, kind, body, announced = c.status, c.kind, c.body, c.announced
		a := p.get(apiHost, "/v1/1")
		var fine bool
		switch c.want {
		case whole:
			fine = a.err == nil && a.status == 200 && a.result == "answered" && a.reason == "" && a.body == c.body && a.header.Get("Content-Type") == "audio/mpeg"
		case withheld:
			fine = a.err == nil && a.status == c.status && a.result == "answered" && a.reason == "answer-withheld" && a.body == ""
		case broken:
			fine = a.err != nil && a.status == 200 && a.result == "answered" && !strings.Contains(a.body, key) && !strings.Contains(a.body, "***")
		case refused:
			fine = a.err == nil && a.result == "maybe-sent" && a.reason == "answer-too-large"
		}
		if !fine {
			t.Errorf("%s: not %s: %d %s %s, %d bytes, %v", name, c.want, a.status, a.result, a.reason, len(a.body), a.err)
		}
	}
	eventually(t, "the log tells both kinds of a file over the limit", func() bool { return strings.Count(p.log.String(), `"reason":"answer-too-large"`) == 2 })
	if !strings.Contains(p.log.String(), "a vendor echoed a credential") {
		t.Error("the echo is not in the log")
	}
}

// A file that ends with the connection may have been cut, and a HEAD asks for no file at all.
func TestBinaryAnswersWithoutEnd(t *testing.T) {
	w := newWorld(t)
	w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			rw.Header().Set("Content-Type", "audio/mpeg")
			rw.Header().Set("Content-Length", "5000")
			return
		}
		connection, out, err := http.NewResponseController(rw).Hijack()
		if err != nil {
			panic(err)
		}
		defer connection.Close()
		length := ""
		if r.URL.Path == "/v1/2" {
			length = "Content-Length: 500\r\n"
		}
		_, _ = out.WriteString("HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\n" + length + "Connection: close\r\n\r\n" + strings.Repeat("\xff", 100))
		_ = out.Flush()
	})
	spec := strings.Replace(w.apiSpec(""), "    body: {module: json}\n", "    body: {module: json}\n    binaryAnswers: {types: [audio/mpeg], maxBytes: 1000}\n", 1)
	p := w.start(options{spec: spec + "  head: {principal: web, upstream: api, method: HEAD, path: \"/v1/{id}\"}\n"})
	if a := p.get(apiHost, "/v1/1"); a.result != "maybe-sent" || a.reason != "answer-without-end" {
		t.Errorf("no length: %s", a)
	}
	if a := p.get(apiHost, "/v1/2"); a.status != 200 || a.err == nil {
		t.Errorf("shorter than announced: %s", a)
	}
	p.call(ask{method: "HEAD", host: apiHost, uri: "/v1/1"}).want(t, 200, "answered", "")
}

// A file passes in parts, not from memory.
func TestLargeFile(t *testing.T) {
	w := newWorld(t)
	const small, large = 8 << 20, 48 << 20
	chunk := make([]byte, 64<<10)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(chunk)
	w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		size := small
		if r.URL.Path == "/v1/2" {
			size = large
		}
		rw.Header().Set("Content-Type", "audio/mpeg")
		for range size / len(chunk) {
			_, _ = rw.Write(chunk)
		}
	})
	p := w.start(options{spec: strings.Replace(w.apiSpec(""), "    body: {module: json}\n", "    body: {module: json}\n    binaryAnswers: {types: [audio/mpeg], maxBytes: "+strconv.Itoa(large)+"}\n", 1)})
	get := func(uri string, size int) {
		t.Helper()
		res := must(p.client().Do(p.request(ask{method: "GET", host: apiHost, uri: uri})))
		defer res.Body.Close()
		h := sha256.New()
		n := must(io.Copy(h, res.Body))
		if want := sha256.Sum256(bytes.Repeat(chunk, size/len(chunk))); n != int64(size) || !bytes.Equal(h.Sum(nil), want[:]) {
			t.Fatalf("got %d bytes", n)
		}
	}
	// The first file brings the process to what any file takes, which the race detector multiplies.
	get("/v1/1", small)
	before := p.peakMemory()
	get("/v1/2", large)
	grew := p.peakMemory() - before
	t.Logf("memory grew by %d MiB", grew>>20)
	if grew > (large-small)/2 {
		t.Errorf("memory grew by %d MiB", grew>>20)
	}
}

// Who is calling: every wrong proof is refused, and each issuer's token counts under its own trust only.
func TestIdentity(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	const second = "https://second.example.com"
	trust := func(name, issuer string) string {
		return "  " + name + ": {module: token, issuer: '" + issuer + "', audience: posel, keys: " + w.path("jwks.json") + "}\n"
	}
	spec := strings.Replace(w.apiSpec(""), "principals:\n", trust("second", second)+trust("twin-a", "https://twin.example.com")+trust("twin-b", "https://twin.example.com")+`principals:
  other: {identities: [{trust: second, subject: "`+roleWeb+`"}, {trust: twin-a, subject: "`+roleWeb+`"}]}
  third: {identities: [{trust: twin-b, subject: "`+roleWeb+`"}]}
`, 1)
	p := w.start(options{spec: spec})
	bearer := func(token string) answer {
		return p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", anonymous: true, header: map[string]string{"Authorization": "Bearer " + token}})
	}
	now := time.Now()
	for name, change := range map[string]claims{
		"expired": {"exp": now.Add(-2 * time.Minute).Unix()}, "other audience": {"aud": "someone-else"}, "other issuer": {"iss": "https://other.example.com"},
		"not yet valid": {"nbf": now.Add(10 * time.Minute).Unix()}, "no expiry": {"exp": nil}, "issued for an hour": {"exp": now.Add(time.Hour).Unix()},
		"no issuer": {"iss": nil}, "no subject": {"sub": nil},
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
	p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", anonymous: true, header: map[string]string{"Authorization": "Basic d2ViOg=="}}).want(t, 401, "refused", "identity-invalid")
	// The same subject from another issuer is somebody else.
	bearer(w.identityToken(claims{"iss": second})).refused(t, "no-grant")
	bearer(w.identityToken(claims{"iss": "https://twin.example.com"})).want(t, 401, "refused", "identity-ambiguous")
	v.expect(t, 0)
	bearer(w.identityToken(nil)).want(t, 200, "answered", "")
	if got := v.requests()[0].Header.Get("Authorization"); strings.HasPrefix(got, "Bearer ey") {
		t.Fatal("the identity token reached the vendor")
	}
}

// A large answer passes through without being held, with its length. A request body has a limit.
func TestLargeBodies(t *testing.T) {
	w := newWorld(t)
	const size = 48 << 20
	chunk := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Length", strconv.Itoa(size))
		for range size / len(chunk) {
			_, _ = rw.Write(chunk)
		}
	})
	p := w.start(options{spec: w.apiSpec("")})
	before := p.peakMemory()
	res := must(p.client().Do(p.request(ask{method: "GET", host: apiHost, uri: "/v1/1"})))
	h := sha256.New()
	n := must(io.Copy(h, res.Body))
	res.Body.Close()
	if want := sha256.Sum256(bytes.Repeat(chunk, size/len(chunk))); n != size || res.ContentLength != size || !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatalf("got %d bytes, announced %d", n, res.ContentLength)
	}
	if grew := p.peakMemory() - before; grew > size/2 {
		t.Errorf("memory grew by %d MiB", grew>>20)
	}
	p.post(apiHost, "/v1/items", `{"a":1,"b":"`+strings.Repeat("x", 64<<10)+`"}`).want(t, 413, "refused", "body-too-large")
	v.expect(t, 1)
}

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
