package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// connect opens a bare connection to one of the ports, for what an HTTP client would not do.
func (w *world) connect(address, name string, certs ...tls.Certificate) *tls.Conn {
	w.t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	c, err := tls.Dial("tcp", address, &tls.Config{RootCAs: pool, ServerName: name, Certificates: certs})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { c.Close() })
	return c
}

func (p *posel) raw(line string, headers ...string) *tls.Conn {
	c := p.w.connect(p.addr, proxyHost)
	head := append([]string{line, "Host: " + apiHost, "Authorization: Bearer " + p.w.identityToken(nil)}, headers...)
	if _, err := io.WriteString(c, strings.Join(head, "\r\n")+"\r\n\r\n"); err != nil {
		p.w.t.Fatal(err)
	}
	return c
}

func readAnswer(t *testing.T, c net.Conn, limit time.Duration) *http.Response {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(limit)); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer within %s: %v", limit, err)
	}
	return res
}

func closes(t *testing.T, c net.Conn, limit time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(limit))
	if _, err := io.Copy(io.Discard, c); err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatalf("the connection was open after %s", limit)
		}
	}
}

// A body that is small on the wire stays small in memory, whatever its shape.
func TestBodyCannotExhaustMemory(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	// The race detector takes several times the memory of the program itself.
	plain := w.path("posel-plain")
	if out, err := exec.Command("go", "build", "-o", plain, "../cmd/posel").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	p := w.start(options{program: plain, spec: strings.Replace(w.apiSpec(""), "body: {module: json}", "body: {module: json}\n    maxBody: 20971520", 1)})
	before := p.peakMemory()
	list := func(n int) string { return strings.Repeat("0,", n-1) + "0" }
	for range 3 {
		p.post(apiHost, "/v1/items", `{"`+strings.Repeat("k", 32_000)+`":[`+list(16_000)+`]}`).want(t, 400, "refused", "body-unreadable")
		p.post(apiHost, "/v1/items", `{"a":[`+list(10_000_000)+`]}`).want(t, 400, "refused", "body-unreadable")
	}
	// The two bodies of 20 MiB themselves are held, in a buffer that doubles as it grows.
	if grew := p.peakMemory() - before; grew > 200<<20 {
		t.Errorf("memory grew by %d MiB", grew>>20)
	}
	v.expect(t, 0)
}

// The vendor's answer begins and breaks off at once. The caller sees that an answer began, so its client does not take
// the used connection for a dead one and send the call again.
func TestBrokenAnswerIsNotRepeated(t *testing.T) {
	w := newWorld(t)
	for name, announced := range map[string]string{"known length": "100", "stream": ""} {
		t.Run(name, func(t *testing.T) {
			v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					respond(rw, 200, `{}`)
					return
				}
				if announced != "" {
					rw.Header().Set("Content-Length", announced)
				}
				_, _ = io.WriteString(rw, "{\"a\": ")
				_ = http.NewResponseController(rw).Flush()
				panic(http.ErrAbortHandler)
			})
			p := w.start(options{spec: w.apiSpec("")})
			c := p.client()
			defer c.CloseIdleConnections()
			for i := range 3 {
				res := must(c.Do(p.request(ask{method: "GET", host: apiHost, uri: "/v1/1"})))
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				before := len(v.requests())
				reused := false
				req := p.request(ask{method: "POST", host: apiHost, uri: "/v1/items", body: `{"a":1}`, header: idempotent})
				req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
				res, err := c.Do(req)
				if err != nil {
					t.Fatalf("the caller saw no answer: %v", err)
				}
				_, err = io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != 200 || res.Header.Get(headerWhat) != "answered" || err == nil {
					t.Errorf("status %d, result %q, body error %v", res.StatusCode, res.Header.Get(headerWhat), err)
				}
				if !reused {
					t.Fatal("the caller's connection is new, so this test proves nothing")
				}
				if n := len(v.requests()) - before; n != 1 {
					t.Errorf("round %d: sent %d times", i, n)
				}
			}
			if !strings.Contains(p.log.String(), `"reason":"answer-broken"`) {
				t.Error("the log does not say that the answer broke")
			}
		})
	}
}

// stalling is a vendor that accepts a connection and then reads or writes only as much as the test wants.
func (w *world) stalling(host string, act func(c net.Conn)) {
	cert := w.servers.issue(time.Hour, host)
	l := must(tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert.pair()}}))
	w.addresses[host+":443"] = l.Addr().String()
	end := make(chan struct{})
	w.t.Cleanup(func() { close(end); l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				act(c)
				<-end
			}()
		}
	}()
}

// A vendor that falls silent at any point meets a limit: while it takes the request, before it answers and in the
// middle of its answer. A stream that goes on is not cut.
func TestSilentVendor(t *testing.T) {
	w := newWorld(t)
	w.stalling(apiHost, func(c net.Conn) { _, _ = io.ReadFull(c, make([]byte, 100)) })
	w.stalling("half.example.com", func(c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
	})
	w.vendor("steady.example.com", func(rw http.ResponseWriter, r *http.Request) {
		for range 10 {
			_, _ = io.WriteString(rw, "data\n")
			_ = http.NewResponseController(rw).Flush()
			time.Sleep(300 * time.Millisecond)
		}
	})
	more := ""
	for _, name := range []string{"half", "steady"} {
		more += fmt.Sprintf("  %s: {origin: 'https://%s.example.com', answerTimeout: 1s, auth: [{module: bearer, token: 'file://api'}]}\n", name, name)
	}
	spec := strings.Replace(w.apiSpec(more), "body: {module: json}", "body: {module: json}\n    maxBody: 33554432", 1)
	spec = strings.Replace(spec, "fields: {a: {max: 5}}", "fields: {a: {max: 5}, b: {optional: true}}", 1) +
		"  half: {principal: web, upstream: half, method: GET, path: /x}\n  steady: {principal: web, upstream: steady, method: GET, path: /x}\n"
	p := w.start(options{spec: spec})

	started := time.Now()
	p.post(apiHost, "/v1/items", `{"a":1,"b":"`+strings.Repeat("x", 16<<20)+`"}`).want(t, 504, "maybe-sent", "timeout")
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("a stalled upload took %s", took)
	}
	started = time.Now()
	if a := p.get("half.example.com", "/x"); a.status != 200 || a.err == nil || time.Since(started) > 4*time.Second {
		t.Errorf("an answer that stops in the middle: %s after %s", a, time.Since(started))
	}
	if a := p.get("steady.example.com", "/x"); a.err != nil || strings.Count(a.body, "data") != 10 {
		t.Errorf("a stream longer than the limit: %s", a)
	}
}

// flood is a vendor that sends without an end.
func flood(rw http.ResponseWriter, r *http.Request) {
	for block := bytes.Repeat([]byte("x"), 64<<10); r.Context().Err() == nil; {
		if _, err := rw.Write(block); err != nil {
			return
		}
	}
}

// A caller that stops reading holds a call neither against a stop nor for ever.
func TestCallerStopsReading(t *testing.T) {
	calls := func(p *posel, reason string) int { return strings.Count(p.log.String(), `"reason":"`+reason+`"`) }
	stuck := func(p *posel) {
		c := p.raw("GET /v1/1 HTTP/1.1")
		if res := readAnswer(p.w.t, c, 5*time.Second); res.StatusCode != 200 {
			p.w.t.Fatal(res.Status)
		}
		time.Sleep(300 * time.Millisecond) // until every buffer on the way is full
	}
	t.Run("a stop", func(t *testing.T) {
		w := newWorld(t)
		ended := make(chan struct{})
		w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { flood(rw, r); close(ended) })
		p := w.controller(options{})
		p.apply(w.apiSpec(""), 0)
		stuck(p)
		p.ok("operator", "pause", "--upstream", "api", "--reason", "incident")
		select {
		case <-ended:
		case <-time.After(time.Second):
			t.Error("the vendor still sends after the stop")
		}
		// Go gives the caller another 5 seconds to take the end of the connection.
		eventually(t, "the call ends", func() bool { return calls(p, "suspended") == 1 })
	})
	t.Run("the time limit", func(t *testing.T) {
		w := newWorld(t)
		w.vendor(apiHost, flood)
		p := w.start(options{spec: w.apiSpec(""), extra: "callerTimeout: 1s\n"})
		stuck(p)
		eventually(t, "the call ends", func() bool { return calls(p, "answer-broken")+calls(p, "caller-gone") == 1 })
	})
	t.Run("a slow reader is fine", func(t *testing.T) {
		w := newWorld(t)
		const size = 24 << 20
		w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(bytes.Repeat([]byte("x"), size)) })
		p := w.start(options{spec: w.apiSpec(""), extra: "callerTimeout: 1s\n"})
		res := must(p.client().Do(p.request(ask{method: "GET", host: apiHost, uri: "/v1/1"})))
		defer res.Body.Close()
		got, err := int64(0), error(nil)
		for err == nil {
			var n int64
			n, err = io.CopyN(io.Discard, res.Body, 4<<20)
			got += n
			time.Sleep(300 * time.Millisecond)
		}
		if err != io.EOF || got != size {
			t.Fatalf("%d bytes, %v", got, err)
		}
	})
}

// A request that never ends is refused at once when it can be, and otherwise after the caller's limit, on both ports.
func TestIncompleteRequests(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	p := w.controller(options{extra: "callerTimeout: 1s\n"})
	p.apply(w.apiSpec(""), 0)

	c := w.connect(p.addr, proxyHost)
	fmt.Fprintf(c, "POST /v1/items HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\n\r\n", apiHost)
	started := time.Now()
	if res := readAnswer(t, c, 5*time.Second); res.StatusCode != 401 || res.Header.Get(headerWhy) != "identity-missing" {
		t.Errorf("without an identity: %d %v", res.StatusCode, res.Header)
	}
	if took := time.Since(started); took > 700*time.Millisecond {
		t.Errorf("a refusal waited %s for the rest of the request", took)
	}
	closes(t, c, 5*time.Second)

	c = p.raw("POST /v1/items HTTP/1.1", "Content-Type: application/json", "Content-Length: 7")
	if res := readAnswer(t, c, 5*time.Second); res.StatusCode != 400 || res.Header.Get(headerWhy) != "body-unreadable" {
		t.Errorf("a body that does not come: %d %v", res.StatusCode, res.Header)
	}
	closes(t, c, 5*time.Second)

	c = w.connect(p.addr, proxyHost)
	_, _ = io.WriteString(c, "GET /v1/1 HTTP/1.1\r\nHost: ")
	closes(t, c, 5*time.Second)

	admin := w.admins.issue(time.Hour, people+"operator").pair()
	c = w.connect(p.manage, "localhost", admin)
	_, _ = io.WriteString(c, "POST /v1/suspensions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n{")
	closes(t, c, 5*time.Second)
	v.expect(t, 0)

	// The limit is for a request, not for a wait between two of them or for the vendor.
	client := p.client()
	defer client.CloseIdleConnections()
	for range 2 {
		res := must(client.Do(p.request(ask{method: "POST", host: apiHost, uri: "/v1/items", body: `{"a":1}`})))
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatal(res.Status)
		}
		time.Sleep(1300 * time.Millisecond)
	}
	if got := v.expect(t, 2); len(got) != 2 {
		t.Fatal(got)
	}
}

// The caller's limit ends with the request: a long answer has a limit of its own.
func TestLongAnswerOutlivesTheCallersLimit(t *testing.T) {
	w := newWorld(t)
	w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		for range 8 {
			_, _ = io.WriteString(rw, "data\n")
			_ = http.NewResponseController(rw).Flush()
			time.Sleep(300 * time.Millisecond)
		}
	})
	p := w.start(options{spec: w.apiSpec(""), extra: "callerTimeout: 1s\n"})
	for name, a := range map[string]answer{"GET": p.get(apiHost, "/v1/1"), "POST": p.post(apiHost, "/v1/items", `{"a":1}`)} {
		if a.status != 200 || a.err != nil || strings.Count(a.body, "data") != 8 {
			t.Errorf("%s: %s", name, a)
		}
	}
}

// The process ends while a caller is still sending its request. The caller learns that nothing was sent.
func TestStopDuringUpload(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	p := w.start(options{spec: w.apiSpec(""), extra: "gracePeriod: 300ms\n"})
	c := p.raw("POST /v1/items HTTP/1.1", "Content-Type: application/json", "Content-Length: 7", "Expect: 100-continue")
	in := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := in.ReadString('\n'); err != nil || !strings.Contains(line, "100") {
		t.Fatalf("%q %v", line, err)
	}
	_, _ = in.ReadString('\n')
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatalf("the caller learned nothing: %v", err)
	}
	if res.Header.Get(headerWhat) != "not-sent" || res.Header.Get(headerWhy) != "stopping" || !res.Close {
		t.Errorf("%s %v", res.Status, res.Header)
	}
	<-p.exited
	v.expect(t, 0)
}

// A suspended caller is refused before it sends its body, unless the body may name an operation that went out before.
func TestSuspendedBeforeTheBody(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	p := w.controller(options{})
	p.apply(w.apiSpec(""), 0)
	p.ok("operator", "pause", "--principal", "web", "--reason", "incident")
	c := p.raw("POST /v1/items HTTP/1.1", "Content-Type: application/json", "Content-Length: 7", "Expect: 100-continue")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 403 || res.Header.Get(headerWhy) != "suspended" {
		t.Errorf("%s %v", res.Status, res.Header)
	}
	v.expect(t, 0)
}

// A call that a stop has cut does not begin afterwards: once the stop is confirmed, the vendor gets nothing more.
func TestNothingBeginsAfterAStop(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	p := w.controller(options{})
	p.apply(w.apiSpec(""), 0)
	ctx, end := context.WithCancel(t.Context())
	defer end()
	for range 6 {
		go func() {
			for ctx.Err() == nil {
				p.call(ask{method: "POST", host: apiHost, uri: "/v1/items/1/close"})
			}
		}()
	}
	for range 5 {
		eventually(t, "calls pass", func() bool { return len(v.requests()) > 0 })
		id := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "api", "--reason", "incident"))
		time.Sleep(20 * time.Millisecond) // for what the vendor had received and not yet noted
		n := len(v.requests())
		time.Sleep(150 * time.Millisecond)
		if later := len(v.requests()); later != n {
			t.Fatalf("%d calls began after the stop", later-n)
		}
		p.ok("operator", "resume", id)
		v.mu.Lock()
		v.got = nil
		v.mu.Unlock()
	}
}

// An HTTP/1.0 caller could not see that an answer broke off, and two content types leave open which one the vendor reads.
func TestProtocolRefusals(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, ok)
	p := w.start(options{spec: w.apiSpec("")})
	if res := readAnswer(t, p.raw("GET /v1/1 HTTP/1.0"), 5*time.Second); res.Header.Get(headerWhy) != "protocol-refused" {
		t.Errorf("HTTP/1.0: %s %v", res.Status, res.Header)
	}
	c := p.raw("POST /v1/items HTTP/1.1", "Content-Type: application/json", "Content-Type: text/plain", "Content-Length: 7")
	_, _ = io.WriteString(c, `{"a":1}`)
	if res := readAnswer(t, c, 5*time.Second); res.Header.Get(headerWhy) != "body-unreadable" {
		t.Errorf("two content types: %s %v", res.Status, res.Header)
	}
	p.post(apiHost, "/v1/items", `{"a":1,"A":9}`).want(t, 400, "refused", "body-unreadable")
	v.expect(t, 0)
}

// Two parts of an answer would carry a credential past the mask, so a caller cannot ask for a part.
func TestRangeIsNotPassed(t *testing.T) {
	w := newWorld(t)
	v := w.vendor(apiHost, func(rw http.ResponseWriter, r *http.Request) {
		http.ServeContent(rw, r, "echo.txt", time.Time{}, strings.NewReader("you sent "+r.Header.Get("Authorization")))
	})
	p := w.start(options{spec: w.apiSpec("")})
	for _, part := range []string{"bytes=0-24", "bytes=25-"} {
		p.call(ask{method: "GET", host: apiHost, uri: "/v1/1", header: map[string]string{"Range": part}}).want(t, 200, "answered", "")
	}
	for _, r := range v.expect(t, 2) {
		if r.Header.Get("Range") != "" {
			t.Error("the vendor got a Range")
		}
	}
}
