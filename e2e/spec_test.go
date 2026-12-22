package e2e

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
)

// Two separate edits change everything the stop could be recognized by. It holds all the same, also over a restart and
// a rollback.
func TestStopHoldsOverTwoEdits(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	w.addresses["api.example.com:443"] = v.Listener.Addr().String()
	w.servers.reissue(v, shopHost, apiHost)
	moved := func(s string) string {
		return strings.Replace(s, "https://shop.example.com", "https://api.example.com", 1)
	}
	renamed := func(s string) string {
		return strings.ReplaceAll(strings.Replace(s, "  shop:", "  store:", 1), "upstream: shop", "upstream: store")
	}
	spec := w.shopSpec(10, "")
	for name, first := range map[string]func(string) string{"origin first": moved, "name first": renamed} {
		t.Run(name, func(t *testing.T) {
			_ = os.Remove(w.path("state.db"))
			p := w.controller(options{})
			p.apply(spec, 0)
			p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
			id := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident"))
			p.apply(first(spec), 1)
			last := renamed(moved(spec))
			p.apply(last, 2)
			p.get(apiHost, "/orders/1").refused(t, "suspended")
			p.stop()
			p = w.controller(options{addr: p.addr, manage: p.manage})
			p.get(apiHost, "/orders/1").refused(t, "suspended")
			p.ok("deployer", "rollback", "--to", "1", "--if-revision", "3")
			p.get(shopHost, "/orders/1").refused(t, "suspended")
			p.ok("operator", "resume", id)
			p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
			p.stop()
		})
	}
}

// What was refused before a restart is refused after it, also at the last digit of a limit.
func TestRestartKeepsTheRules(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{})
	spec := strings.Replace(w.shopSpec(10, ""), `path: "/orders/{id}"`, `path: "/orders/{id}", query: {after: {max: 9007199254740995, optional: true}}`, 1)
	p.apply(spec, 0)
	check := func() {
		t.Helper()
		p.get(shopHost, "/orders/1?after=9007199254740995").want(t, 200, "answered", "")
		p.get(shopHost, "/orders/1?after=9007199254740996").refused(t, "query-refused")
		p.post(shopHost, "/refunds", "").refused(t, "body-missing")
	}
	check()
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage})
	check()
	v.expect(t, 2)
	next := w.file("next.yaml", strings.Replace(spec, "9007199254740995", "9007199254740996", 1))
	if out := p.ok("deployer", "plan", "-f", next); !strings.Contains(out, "9007199254740995 → 9007199254740996") {
		t.Fatal(out)
	}
	p.apply(strings.Replace(spec, "9007199254740995", "9007199254740996", 1), 1)
	p.ok("deployer", "rollback", "--to", "1", "--if-revision", "2")
	check()
}

// The stored revision could not run. Applying it again once it can does start it, and says so when it still cannot.
func TestApplyingAnInactiveRevision(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	spec := w.shopSpec(10, "")
	p.apply(spec, 0)
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage, hosts: "elsewhere.example.com"})
	p.get(shopHost, "/orders/1").want(t, 503, "refused", "not-ready")
	file := w.file("same.yaml", spec)
	p.fails("allows", "deployer", "apply", "-f", file, "--if-revision", "1")
	if out := p.ok("viewer", "spec"); !strings.Contains(out, `"active": false`) {
		t.Fatal(out)
	}
	if out := p.ok("auditor", "audit"); !strings.Contains(out, `"invalid"`) {
		t.Fatal(out)
	}
}

// A mistyped name must not look like a stop.
func TestPauseOfAnUnknownName(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	for _, kind := range []string{"upstream", "principal", "grant"} {
		p.fails("nothing was stopped", "operator", "pause", "--"+kind, "shopp", "--reason", "incident")
	}
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	if out := p.ok("viewer", "suspensions"); strings.TrimSpace(out) != "[]" {
		t.Fatal(out)
	}
}

// An apply does not cut running calls, so a stream can outlive its place in the spec. It can still be stopped by name.
func TestStopOfWhatLeftTheSpec(t *testing.T) {
	w := newWorld(t)
	w.streamVendors()
	p := w.controller(options{})
	revision := 0
	for _, kind := range []string{"upstream", "grant"} {
		p.apply(w.streamSpec(), revision)
		ended := p.stream()
		p.apply(w.shopSpec(10, ""), revision+1)
		revision += 2
		id := strings.TrimSpace(p.ok("operator", "pause", "--"+kind, "stream", "--reason", "incident"))
		if runs(ended, 3*time.Second) {
			t.Errorf("the %s is stopped and its stream goes on", kind)
		}
		p.ok("operator", "resume", id)
		p.fails("nothing was stopped", "operator", "pause", "--"+kind, "stream", "--reason", "nothing runs any more")
	}
}

// A call whose body is still on its way has no grant yet. It can be stopped by name too when that left the spec.
func TestStopOfAnUploadThatLeftTheSpec(t *testing.T) {
	w := newWorld(t)
	pay := w.streamVendors()
	p := w.controller(options{})
	p.apply(w.streamSpec(), 0)
	body, upload := io.Pipe()
	defer upload.Close()
	done := make(chan answer, 1)
	go func() {
		done <- p.call(ask{method: "POST", host: "pay.example.com", uri: "/payments", reader: body,
			header: map[string]string{"Content-Type": "application/json", "Expect": "100-continue"}})
	}()
	// The client begins the body when Posel asks for it.
	if _, err := io.WriteString(upload, `{"amount"`); err != nil {
		t.Fatal(err)
	}
	p.apply(w.shopSpec(10, ""), 1)
	p.ok("operator", "pause", "--upstream", "pay", "--reason", "incident")
	if _, err := io.WriteString(upload, `:1}`); err != nil {
		t.Fatal(err)
	}
	upload.Close()
	(<-done).refused(t, "suspended")
	pay.expect(t, 0)
}

// Under stops that come and go no caller gets an empty connection: its client would send the call again.
func TestStopNeverHidesAnAnswer(t *testing.T) {
	w := newWorld(t)
	w.vendor(apiHost, ok)
	p := w.controller(options{})
	p.apply(w.apiSpec(""), 0)
	var callers sync.WaitGroup
	over := make(chan struct{})
	for range 8 {
		callers.Go(func() {
			c := p.client()
			defer c.CloseIdleConnections()
			for {
				select {
				case <-over:
					return
				default:
				}
				req := p.request(ask{method: "POST", host: apiHost, uri: "/v1/items/1/close", header: map[string]string{"Idempotency-Key": "k"}})
				res, err := c.Do(req)
				if err != nil {
					t.Errorf("the caller learned nothing: %v", err)
					return
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
		})
	}
	for range 15 {
		p.ok("operator", "resume", strings.TrimSpace(p.ok("operator", "pause", "--upstream", "api", "--reason", "incident")))
	}
	close(over)
	callers.Wait()
	for line := range strings.SplitSeq(p.log.String(), "\n") {
		if strings.Contains(line, `"msg":"call"`) && strings.Contains(line, `"status":0`) {
			t.Fatalf("a call without an answer: %s", line)
		}
	}
}

// Taking the CA away ends what a connection opened before could do.
func TestManagementConnectionsAreNotKept(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{w.admins.issue(time.Hour, people+"operator").pair()}}}}
	status := func() error {
		req := must(http.NewRequest("GET", "https://localhost:"+port(p.manage)+"/v1/status", nil))
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
			if i.Reused {
				t.Error("a management connection was used twice")
			}
		}}))
		res, err := c.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		return err
	}
	for range 2 {
		if err := status(); err != nil {
			t.Fatal(err)
		}
	}
	w.remove("admins")
	eventually(t, "the same client is refused", func() bool { return status() != nil })
}

// Applies and a stop at the same time: whichever comes first, the stop holds in the end.
func TestPauseDuringApply(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	names := []string{"shop", "store"}
	for round := range 6 {
		now, next := names[round%2], names[(round+1)%2]
		spec := strings.ReplaceAll(strings.Replace(w.shopSpec(10, ""), "  shop:", "  "+next+":", 1), "upstream: shop", "upstream: "+next)
		file := w.file("race.yaml", spec)
		var wait sync.WaitGroup
		var stopped error
		var id string
		wait.Go(func() {
			if out, err := p.ctlAs("race-apply", "deployer", "apply", "-f", file, "--if-revision", fmt.Sprint(round+1)); err != nil {
				t.Errorf("%v %s", err, out)
			}
		})
		wait.Go(func() {
			time.Sleep(time.Duration(round) * time.Millisecond)
			id, stopped = p.ctlAs("race-pause", "operator", "pause", "--upstream", now, "--reason", "incident")
		})
		wait.Wait()
		if stopped != nil {
			// The apply was first and the old name is gone, which the operator was told.
			if !strings.Contains(id, "nothing was stopped") {
				t.Fatal(id)
			}
			continue
		}
		p.get(shopHost, "/orders/1").refused(t, "suspended")
		p.ok("operator", "resume", strings.TrimSpace(id))
	}
}

// Explain refuses what the gateway refuses.
func TestExplainAgreesWithTraffic(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{})
	p.apply(strings.Replace(w.shopSpec(10, ""), "path: /refunds,", "path: /refunds, query: {amount: {optional: true}},", 1), 0)
	for name, c := range map[string]struct{ uri, body, want string }{
		"allowed":               {"/refunds", `{"amount":1}`, ""},
		"query against body":    {"/refunds?amount=1", `{"amount":1}`, "query-refused"},
		"body over the limit":   {"/refunds", `{"amount":1` + strings.Repeat(" ", 64<<10) + `}`, "body-too-large"},
		"body that is not JSON": {"/refunds", `{"amount":1`, "body-unreadable"},
		"value over the limit":  {"/refunds", `{"amount":11}`, "field-refused"},
	} {
		before := len(v.requests())
		if got := p.post(shopHost, c.uri, c.body); got.reason != c.want {
			t.Errorf("%s: %s", name, got)
		}
		sent := len(v.requests()) - before
		out := p.ok("viewer", "explain", "--principal", "web", "--upstream", "shop", "--method", "POST", "--path", c.uri, "--body", w.file("body.json", c.body))
		if strings.Contains(out, `"allowed": true`) != (sent == 1) || !strings.Contains(out, c.want) {
			t.Errorf("%s: sent %d, explain says %s", name, sent, out)
		}
	}
}

// A refresh that did not read the secret fails, for the operator and in the audit.
func TestFailedRefresh(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{secrets: "{refresh: 1h, maxStaleness: 2h}"})
	p.apply(w.shopSpec(10, ""), 0)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	w.outage("shop")
	p.fails("file://shop: failed", "operator", "refresh", "shop")
	if out := p.ok("auditor", "audit", "--limit", "1"); !strings.Contains(out, `"refresh"`) || !strings.Contains(out, `"failed"`) {
		t.Fatal(out)
	}
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	w.outageEnds("shop")
	p.ok("operator", "refresh", "shop")

	// An empty secret is none: the vendor must not get an empty credential.
	w.file("secrets/shop", "\n")
	p.ok("operator", "refresh", "shop")
	p.get(shopHost, "/orders/1").want(t, 502, "not-sent", "credential-unavailable")
}

// A whole document followed by more is refused, not cut to size.
func TestManagementRequestLimit(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{w.admins.issue(time.Hour, people+"viewer").pair()}}}}
	call := `{"principal":"web","upstream":"shop","method":"GET","path":"/orders/1"}`
	for size, want := range map[int]int{4 << 20: 503, 4<<20 + 1: 413} {
		body := call + strings.Repeat(" ", size-len(call))
		res, err := c.Post("https://localhost:"+port(p.manage)+"/v1/explain", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%d bytes: %d, want %d", size, res.StatusCode, want)
		}
	}
}
