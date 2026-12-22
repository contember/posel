package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const streamHost = "stream.example.com"

func (w *world) streamSpec() string {
	return w.financeSpec() + `  stream: {principal: web, upstream: stream, method: GET, path: /events}
  slow: {principal: web, upstream: stream, method: GET, path: /slow}
`
}

func (w *world) streamUpstream(spec string) string {
	return strings.Replace(spec, "upstreams:\n", "upstreams:\n  stream:\n    origin: https://stream.example.com\n    auth: [{module: bearer, token: \"file://stream\"}]\n", 1)
}

// streamVendors are a login vendor that counts its logins, and one with an endless stream and a slow answer.
func (w *world) streamVendors() *atomic.Int32 {
	w.bundle("finance", map[string]string{"username": unique("user"), "password": unique("password")})
	w.secret("stream", unique("key"))
	logins := &atomic.Int32{}
	w.vendor(financeHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			logins.Add(1)
			token := unique("access")
			w.never(token)
			respond(rw, 200, `{"accessToken":"`+token+`"}`)
			return
		}
		respond(rw, 200, `{}`)
	})
	w.vendor(streamHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(1500 * time.Millisecond)
			respond(rw, 200, `{"slow":true}`)
			return
		}
		rw.Header().Set("Content-Type", "text/event-stream")
		for i := 0; r.Context().Err() == nil; i++ {
			fmt.Fprintf(rw, "data: %d\n\n", i)
			_ = http.NewResponseController(rw).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	})
	return logins
}

// stream opens the event stream and reports when it ends.
func (p *posel) stream() (first time.Duration, ended <-chan time.Time) {
	p.w.t.Helper()
	started := time.Now()
	c := p.client(nil)
	c.Timeout = 0
	res, err := c.Do(p.request(ask{method: "GET", host: streamHost, uri: "/events"}))
	if err != nil {
		p.w.t.Fatal(err)
	}
	p.w.t.Cleanup(func() { res.Body.Close() })
	lines := bufio.NewReader(res.Body)
	if line, err := lines.ReadString('\n'); err != nil || line != "data: 0\n" {
		p.w.t.Fatalf("first event %q: %v", line, err)
	}
	first = time.Since(started)
	done := make(chan time.Time, 1)
	go func() {
		_, _ = io.Copy(io.Discard, lines)
		done <- time.Now()
	}()
	return first, done
}

func runs(ended <-chan time.Time, d time.Duration) bool {
	select {
	case <-ended:
		return false
	case <-time.After(d):
		return true
	}
}

// Caddy's native reload with the spec in its configuration: a request in flight finishes, an open stream goes
// on under the old rules even past the grace period, and the vendors' tokens are kept in Caddy's pool for shared state.
func TestNativeReload(t *testing.T) {
	w := newWorld(t)
	logins := w.streamVendors()
	spec := w.streamUpstream(w.streamSpec())
	o := options{spec: spec, extra: "adminSocket: " + w.path("admin.sock") + "\ngracePeriod: 3s\n"}
	p := w.start(o)
	application := func() answer { return p.get(financeHost, "/financing/v1/applications/a-1") }
	application().want(t, 200, "answered", "")

	_, ended := p.stream()
	inFlight := make(chan answer, 1)
	go func() { inFlight <- p.get(streamHost, "/slow") }()
	time.Sleep(300 * time.Millisecond)

	reload := func(spec string) (string, error) {
		o := o
		o.addr, o.spec = p.addr, spec
		out, err := exec.Command(binary("posel"), "reload", "--config", w.bootstrap(&o), "--adapter", "posel", "--address", "unix/"+w.path("admin.sock")).CombinedOutput()
		return string(out), err
	}
	started := time.Now()
	if out, err := reload(strings.Replace(spec, "max: 500000", "max: 1", 1)); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Logf("a reload took %s", time.Since(started).Round(time.Millisecond))
	p.post(financeHost, "/financing/v1/applications/a-1/refunds", refundBody(2)).refused(t, "field-refused")
	(<-inFlight).want(t, 200, "answered", "")
	application().want(t, 200, "answered", "")
	if logins.Load() != 1 {
		t.Fatalf("%d logins, the reload lost the token", logins.Load())
	}
	if !runs(ended, 5*time.Second) {
		t.Fatal("the reload cut the stream; the documentation of gracePeriod is wrong then")
	}

	// A configuration that does not load leaves the running one alone.
	if out, err := reload(strings.Replace(spec, "module: bearer", "module: bearerr", 1)); err == nil {
		t.Fatalf("a bad configuration loaded: %s", out)
	}
	application().want(t, 200, "answered", "")
}

// Our apply swaps only the rules: neither a request in flight nor a stream notices, whatever its length.
func TestApplyKeepsStreams(t *testing.T) {
	w := newWorld(t)
	logins := w.streamVendors()
	spec := w.streamUpstream(w.streamSpec())
	p := w.controller(options{extra: "gracePeriod: 1s\n"})
	p.apply(spec, 0)
	application := func() answer { return p.get(financeHost, "/financing/v1/applications/a-1") }
	application().want(t, 200, "answered", "")
	first, ended := p.stream()
	if first > 2*time.Second {
		t.Fatalf("the first event took %s", first)
	}
	inFlight := make(chan answer, 1)
	go func() { inFlight <- p.get(streamHost, "/slow") }()
	time.Sleep(300 * time.Millisecond)
	// The new revision has no stream upstream at all.
	p.apply(w.financeSpec(), 1)
	p.get(streamHost, "/slow").refused(t, "unknown-host")
	(<-inFlight).want(t, 200, "answered", "")
	application().want(t, 200, "answered", "")
	if logins.Load() != 1 {
		t.Fatalf("%d logins, the apply lost the token", logins.Load())
	}
	if !runs(ended, 3*time.Second) {
		t.Fatal("the apply cut an open stream")
	}
}

// Why replicas do not use Caddy's own way of pulling a configuration (admin.config.load with load_delay): after one
// configuration that fails to load it stops asking, so the replica never hears of the correction.
func TestCaddyPullStopsAfterBadConfig(t *testing.T) {
	var asked atomic.Int32
	var serve atomic.Value
	source := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		respond(rw, 200, serve.Load().(string))
	})}
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	go func() { _ = source.Serve(l) }()
	t.Cleanup(func() { source.Close() })
	listen := freeAddress()
	config := func(handler string) string {
		return fmt.Sprintf(`{"admin":{"disabled":true,"config":{"persist":false,"load_delay":"200ms","load":{"module":"http","url":"http://%s/"}}},"apps":{"http":{"servers":{"s":{"listen":[%q],"automatic_https":{"disable":true},"routes":[{"handle":[%s]}]}}}}}`,
			l.Addr(), listen, handler)
	}
	text := func(s string) string { return fmt.Sprintf(`{"handler":"static_response","body":%q}`, s) }
	serve.Store(config(text("one")))
	w := newWorld(t)
	log := &syncBuffer{}
	cmd := exec.Command(binary("posel"), "run", "--config", w.file("pull.json", config(text("zero"))))
	cmd.Env = []string{"HOME=" + w.dir}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	body := func() string {
		res, err := http.Get("http://" + listen)
		if err != nil {
			return ""
		}
		defer res.Body.Close()
		return string(must(io.ReadAll(res.Body)))
	}
	eventually(t, "the pulled configuration runs", func() bool { return body() == "one" })
	serve.Store(config(text("two")))
	eventually(t, "a change is pulled", func() bool { return body() == "two" })
	serve.Store(config(`{"handler":"missing_module"}`))
	eventually(t, "the bad configuration is refused", func() bool { return strings.Contains(log.String(), "missing_module") })
	n := asked.Load()
	serve.Store(config(text("three")))
	time.Sleep(3 * time.Second)
	if body() != "two" || asked.Load() != n {
		t.Fatalf("Caddy recovered: it serves %q and asked %d more times. Its own pull can be considered again.", body(), asked.Load()-n)
	}
}

// Caddy's own admin API has no roles: whoever opens the socket reads the whole configuration and can replace it. That
// is why it is off, and why the management API stands beside it.
func TestCaddyAdminHasNoRoles(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.start(options{spec: w.shopSpec(10, ""), extra: "adminSocket: " + w.path("admin.sock") + "\n"})
	c := &http.Client{Transport: &http.Transport{Dial: func(string, string) (net.Conn, error) { return net.Dial("unix", w.path("admin.sock")) }}}
	res := must(c.Get("http://localhost/config/apps/posel/spec/grants/refund/fields/amount/max"))
	raw := must(io.ReadAll(res.Body))
	res.Body.Close()
	if strings.TrimSpace(string(raw)) != "10" {
		t.Fatalf("read %s", raw)
	}
	p.post(shopHost, "/refunds", `{"amount":11}`).refused(t, "field-refused")
	req := must(http.NewRequest("PATCH", "http://localhost/config/apps/posel/spec/grants/refund/fields/amount/max", strings.NewReader("1000")))
	req.Header.Set("Content-Type", "application/json")
	res = must(c.Do(req))
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	p.post(shopHost, "/refunds", `{"amount":11}`).want(t, 200, "answered", "")
	res = must(c.Get("http://localhost/config/"))
	raw = must(io.ReadAll(res.Body))
	res.Body.Close()
	w.saw(string(raw)) // references only, also here
	if !json.Valid(raw) || !strings.Contains(string(raw), "file://shop") {
		t.Fatalf("read %s", raw)
	}
}

// A stop is a brake: it also ends what is running. A payment in progress is reported as "maybe sent", because nobody
// can take back what the vendor has already read; calls of other integrations go on.
func TestSuspensionCutsRunningCalls(t *testing.T) {
	w := newWorld(t)
	w.streamVendors()
	release := make(chan struct{})
	defer close(release)
	pay := w.vendor("pay.example.com", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release
		respond(rw, 200, `{}`)
	})
	loginAsked := make(chan struct{}, 1)
	w.vendor("slow-login.example.com", func(rw http.ResponseWriter, r *http.Request) {
		loginAsked <- struct{}{}
		<-release
		respond(rw, 200, `{"access_token":"x","expires_in":60}`)
	})
	w.secret("pay", unique("key"))
	spec := strings.Replace(w.streamUpstream(w.streamSpec()), "upstreams:\n", `upstreams:
  pay: {origin: https://pay.example.com, auth: [{module: bearer, token: "file://pay"}], body: {module: json}}
  late: {origin: https://pay.example.com:8443, auth: [{module: oauth2_refresh, url: https://slow-login.example.com/token, refreshToken: "file://pay"}], body: {module: json}}
`, 1) + `  pay: {principal: web, upstream: pay, method: POST, path: /payments, fields: {amount: {max: 10}}}
  late: {principal: web, upstream: late, method: POST, path: /payments, fields: {amount: {max: 10}}}
`
	p := w.controller(options{})
	p.apply(spec, 0)
	r := w.replica(p, options{name: "replica"}, "2s")
	eventually(t, "the replica serves", func() bool { return r.get(financeHost, "/financing/v1/applications/a-1").status == 200 })

	for _, instance := range []*posel{p, r} {
		_, stopped := instance.stream()
		sent, waiting := make(chan answer, 1), make(chan answer, 1)
		n := len(pay.requests())
		go func() { sent <- instance.post("pay.example.com", "/payments", `{"amount":1}`) }()
		go func() { waiting <- instance.post("pay.example.com:8443", "/payments", `{"amount":1}`) }()
		eventually(t, "the payment is with the vendor", func() bool { return len(pay.requests()) == n+1 })
		<-loginAsked

		var ids []string
		for _, what := range [][]string{{"--upstream", "pay"}, {"--grant", "late"}} {
			ids = append(ids, strings.TrimSpace(p.ok("operator", append([]string{"pause", "--reason", "incident"}, what...)...)))
		}
		(<-sent).want(t, 504, "maybe-sent", "suspended")
		(<-waiting).want(t, 502, "not-sent", "suspended")
		if !runs(stopped, 300*time.Millisecond) {
			t.Fatal("a stop of one integration cut another")
		}
		started := time.Now()
		ids = append(ids, strings.TrimSpace(p.ok("operator", "pause", "--upstream", "stream", "--reason", "incident")))
		select {
		case <-stopped:
			t.Logf("%s: the stream ended %s after the operator pressed enter", map[*posel]string{p: "controller", r: "replica"}[instance], time.Since(started).Round(time.Millisecond))
		case <-time.After(3 * time.Second):
			t.Fatal("the stream outlived the stop")
		}
		if n := len(pay.requests()) - n; n != 1 {
			t.Fatalf("the vendor got %d payments", n)
		}
		for _, id := range ids {
			p.ok("operator", "resume", id)
		}
		eventually(t, "the stream is open again", func() bool { return r.get(streamHost, "/slow").status == 200 })
	}

	// A replica that no longer hears of stops cuts its running calls at its limit too.
	_, stopped := r.stream()
	p.stop()
	select {
	case <-stopped:
	case <-time.After(6 * time.Second):
		t.Fatal("a stream outlived the replica's limit")
	}
}
