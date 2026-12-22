package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const streamHost = "stream.example.com"

// streamSpec has an endless stream and a payment beside a plain vendor.
func (w *world) streamSpec() string {
	return strings.Replace(w.shopSpec(10, `  stream: {principal: web, upstream: stream, method: GET, path: /events}
  slow: {principal: web, upstream: stream, method: GET, path: /slow}
  pay: {principal: web, upstream: pay, method: POST, path: /payments, fields: {amount: {max: 10}}}
`), "upstreams:\n", `upstreams:
  stream: {origin: https://stream.example.com, auth: [{module: bearer, token: "file://shop"}]}
  pay: {origin: https://pay.example.com, auth: [{module: bearer, token: "file://shop"}], body: {module: json}}
`, 1)
}

// streamVendors returns the vendor of payments, which never answers one before the test ends.
func (w *world) streamVendors() *vendor {
	w.shop()
	release := make(chan struct{})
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
	pay := w.vendor("pay.example.com", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release
		respond(rw, 200, `{}`)
	})
	w.t.Cleanup(func() { close(release) })
	return pay
}

// stream opens the event stream and reports when it ends.
func (p *posel) stream() (ended <-chan error) {
	p.w.t.Helper()
	started := time.Now()
	c := p.client()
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
	if first := time.Since(started); first > 2*time.Second {
		p.w.t.Fatalf("the first event took %s", first)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, lines)
		done <- err
	}()
	return done
}

func runs(ended <-chan error, d time.Duration) bool {
	select {
	case <-ended:
		return false
	case <-time.After(d):
		return true
	}
}

// An apply swaps only the rules: neither a request in flight nor a stream notices.
func TestApplyKeepsStreams(t *testing.T) {
	w := newWorld(t)
	w.streamVendors()
	p := w.controller(options{})
	p.apply(w.streamSpec(), 0)
	ended := p.stream()
	inFlight := make(chan answer, 1)
	go func() { inFlight <- p.get(streamHost, "/slow") }()
	time.Sleep(300 * time.Millisecond)
	// The new revision has no stream upstream at all.
	p.apply(w.shopSpec(10, ""), 1)
	p.get(streamHost, "/slow").refused(t, "unknown-host")
	(<-inFlight).want(t, 200, "answered", "")
	if !runs(ended, 2*time.Second) {
		t.Fatal("the apply cut an open stream")
	}
}

// A stop is a brake: it also ends what is running. A payment in progress is reported as "maybe sent", because nobody
// can take back what the vendor has already read; calls of other integrations go on.
func TestSuspensionCutsRunningCalls(t *testing.T) {
	w := newWorld(t)
	pay := w.streamVendors()
	p := w.controller(options{})
	p.apply(w.streamSpec(), 0)
	ended := p.stream()
	sent := make(chan answer, 1)
	go func() { sent <- p.post("pay.example.com", "/payments", `{"amount":1}`) }()
	eventually(t, "the payment is with the vendor", func() bool { return len(pay.requests()) == 1 })
	p.ok("operator", "pause", "--upstream", "pay", "--reason", "incident")
	(<-sent).want(t, 504, "maybe-sent", "suspended")
	if !runs(ended, 300*time.Millisecond) {
		t.Fatal("a stop of one integration cut another")
	}
	p.ok("operator", "pause", "--upstream", "stream", "--reason", "incident")
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the cut stream looks complete")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the stream outlived the stop")
	}
	pay.expect(t, 1)
}

// A stop reaches a call that still waits for its credential, and such a call was not sent.
func TestSuspensionBeforeTheCredential(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	asked, release := make(chan struct{}, 8), make(chan struct{})
	aws := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		asked <- struct{}{}
		<-release
		rw.WriteHeader(500)
	}))
	t.Cleanup(aws.Close)
	t.Cleanup(func() { close(release) })
	p := w.controller(options{providers: awsProvider(aws.URL), env: awsEnv})
	p.apply(strings.Replace(w.shopSpec(10, ""), "file://shop", "aws://shop", 1), 0)
	<-asked
	waiting := make(chan answer, 1)
	go func() { waiting <- p.post(shopHost, "/refunds", `{"amount":1}`) }()
	time.Sleep(300 * time.Millisecond)
	p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident")
	(<-waiting).want(t, 502, "not-sent", "suspended")
	v.expect(t, 0)
}

// peerSerial says which certificate a new connection gets.
func (w *world) peerSerial(address string) string {
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	c, err := tls.Dial("tcp", address, &tls.Config{RootCAs: pool, ServerName: proxyHost})
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// A new server certificate is used without a restart and without cutting anything. A pair that does not fit together,
// or none at all, leaves the last good one in use.
func TestServerCertificateChanges(t *testing.T) {
	w := newWorld(t)
	w.streamVendors()
	p := w.controller(options{})
	p.apply(w.streamSpec(), 0)
	ended := p.stream()
	first := w.peerSerial(p.addr)

	next := w.servers.issue(time.Hour, proxyHost, "localhost")
	w.serverCertificate(next)
	eventually(t, "the new certificate is in use", func() bool { return w.peerSerial(p.addr) == serialOf(next) })
	if serialOf(next) == first {
		t.Fatal("this test proves nothing")
	}
	p.ok("viewer", "status") // management uses the new one too
	w.serverCertificate(leaf{w.servers.issue(time.Hour, proxyHost).cert, next.key})
	eventually(t, "the bad pair is noticed", func() bool {
		if got := w.peerSerial(p.addr); got != serialOf(next) {
			t.Fatalf("got %s", got)
		}
		return strings.Contains(p.log.String(), "not usable")
	})
	w.remove("posel")
	eventually(t, "the loss is noticed", func() bool { w.peerSerial(p.addr); return strings.Contains(p.log.String(), "secret gone") })
	if got := w.peerSerial(p.addr); got != serialOf(next) {
		t.Fatalf("got %s", got)
	}
	if !runs(ended, 100*time.Millisecond) {
		t.Fatal("a change of the certificate cut a stream")
	}
}

// Who gets into management follows the CA at once: no last good one, and no resumed session.
func TestManagementFollowsItsCA(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	p.ok("viewer", "status")
	old := w.admins
	w.admins = newAuthority("new admins")
	w.secret("admins", w.admins.pem())
	eventually(t, "the new CA is let in", func() bool { _, err := p.ctl("viewer", "status"); return err == nil })
	w.admins = old
	if out, err := p.ctl("viewer", "status"); err == nil {
		t.Fatalf("the old CA is let in: %s", out)
	}
	// A session from before the change must not be a way around it.
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	config := &tls.Config{RootCAs: pool, ServerName: "localhost", ClientSessionCache: tls.NewLRUClientSessionCache(4), Certificates: []tls.Certificate{w.admins.issue(time.Hour, people+"viewer").pair()}}
	w.admins = newAuthority("third")
	w.secret("admins", w.admins.pem())
	eventually(t, "the third CA is let in", func() bool { _, err := p.ctl("viewer", "status"); return err == nil })
	config.Certificates = []tls.Certificate{w.admins.issue(time.Hour, people+"viewer").pair()}
	for i := range 3 {
		c, err := tls.Dial("tcp", p.manage, config)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
		_, _ = io.ReadAll(c)
		if c.ConnectionState().DidResume {
			t.Errorf("connection %d resumed a session", i)
		}
		c.Close()
	}
	w.remove("admins")
	eventually(t, "without a CA nobody is let in", func() bool { _, err := p.ctl("viewer", "status"); return err != nil })
}

// The end of the process: no new calls, the running ones finish, and one that does not finish in time still tells its
// caller that the vendor may have it.
func TestGracefulStop(t *testing.T) {
	w := newWorld(t)
	pay := w.streamVendors()
	p := w.start(options{spec: w.streamSpec(), extra: "gracePeriod: 3s\n"})
	slow, sent := make(chan answer, 1), make(chan answer, 1)
	go func() { slow <- p.get(streamHost, "/slow") }()
	go func() { sent <- p.post("pay.example.com", "/payments", `{"amount":1}`) }()
	eventually(t, "the payment is with the vendor", func() bool { return len(pay.requests()) == 1 })
	started := time.Now()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the port closes", func() bool {
		c, err := net.Dial("tcp", p.addr)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
	(<-slow).want(t, 200, "answered", "")
	(<-sent).want(t, 504, "maybe-sent", "stopping")
	<-p.exited
	if took := time.Since(started); took < 2*time.Second || took > 6*time.Second {
		t.Errorf("the process ended after %s, the grace period is 3s", took)
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 0 {
		t.Errorf("exit code %d", code)
	}
}

// Settings that cannot work end the process before it opens a port, and say why.
func TestBootstrapIsStrict(t *testing.T) {
	w := newWorld(t)
	w.shop()
	good := options{spec: w.shopSpec(10, ""), addr: freeAddress()}
	for name, c := range map[string]struct{ from, to, want string }{
		"unknown field":      {"logLevel: DEBUG", "logLevel: DEBUG\nadmin: x", "admin"},
		"unknown level":      {"logLevel: DEBUG", "logLevel: LOUD", "LOUD"},
		"key in the clear":   {"file://posel#key", "secret-key", "reference"},
		"no certificate":     {"file://posel#certificate", "file://nothing", "no server certificate"},
		"no spec":            {"spec: ", "# ", "spec or management"},
		"number for a time":  {"logLevel: DEBUG", "logLevel: DEBUG\ngracePeriod: 5", "a duration is text"},
		"unknown provider":   {"module: file", "module: vault", "vault"},
		"no host":            {"['*.example.com']", "[]", "allowedHosts is empty"},
		"bad address range":  {"127.0.0.0/8", "127.0.0.0/99", "allowPrivate"},
		"spec does not load": {"*.example.com", "*.example.org", "allows"},
	} {
		config := w.bootstrap(&good)
		text := string(must(os.ReadFile(config)))
		if !strings.Contains(text, c.from) {
			t.Fatalf("%s: nothing to change", name)
		}
		bad := w.file("bad.yaml", strings.Replace(text, c.from, c.to, 1))
		// Without the refusal the program would serve and never end.
		limit, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		out, err := exec.CommandContext(limit, program, "run", "--config", bad).CombinedOutput()
		cancel()
		w.saw(string(out))
		if err == nil || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %v %s", name, err, out)
		}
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

// A field of the body and a query parameter of one name: servers disagree which one counts.
func TestQueryAgainstBody(t *testing.T) {
	w := newWorld(t)
	w.secret("api", unique("key"))
	v := w.vendor(apiHost, ok)
	p := w.start(options{spec: w.specHead() + `
upstreams:
  api: {origin: https://api.example.com, auth: [{module: bearer, token: "file://api"}], body: {module: json}}
grants:
  pay: {principal: web, upstream: api, method: POST, path: /pay, query: {account: {in: ["7"], optional: true}}, fields: {account: {optional: true}, amount: {optional: true}}}
`})
	p.post(apiHost, "/pay?account=7", `{"amount":1}`).want(t, 200, "answered", "")
	p.post(apiHost, "/pay?account=7", `{"account":"8"}`).refused(t, "query-refused")
	v.expect(t, 1)
}

// The files in examples/ load.
func TestExamples(t *testing.T) {
	if out, err := exec.Command(program, "check", "--config", "../examples/posel.yaml").CombinedOutput(); err != nil {
		t.Errorf("%v %s", err, out)
	}
	w := newWorld(t)
	o := options{addr: freeAddress(), spec: string(must(os.ReadFile("../examples/mail.yaml")))}
	if out, err := exec.Command(program, "check", "--config", w.bootstrap(&o)).CombinedOutput(); err != nil {
		t.Errorf("%v %s", err, out)
	}
}
