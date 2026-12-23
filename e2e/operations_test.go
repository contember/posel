package e2e

import (
	"net/http"
	"os/exec"
	"strings"
	"testing"
)

// The platform learns whether calls can come here, also from an image that has nothing but the binary.
func TestHealth(t *testing.T) {
	w := newWorld(t)
	w.secret("shop", unique("key"))
	arrived, done := make(chan bool, 1), make(chan bool)
	w.vendor(shopHost, func(rw http.ResponseWriter, r *http.Request) {
		arrived <- true
		select {
		case <-done:
		case <-r.Context().Done():
		}
		respond(rw, 200, `{}`)
	})
	address := freeAddress()
	p := w.controller(options{extra: "health: " + address + "\ngracePeriod: 10s\n"})
	ask := func() string {
		out, err := exec.Command(program, "health", "--config", w.path("posel.yaml")).CombinedOutput()
		if err == nil {
			return "ready"
		}
		return string(out)
	}
	if got := ask(); !strings.Contains(got, "no revision runs") {
		t.Errorf("before the first spec: %s", got)
	}
	p.apply(w.shopSpec(10, ""), 0)
	if got := ask(); got != "ready" {
		t.Error(got)
	}
	res := must(http.Get("http://" + address + "/health"))
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Error(res.Status)
	}
	res = must(http.Get("http://" + address + "/v1/spec"))
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("the port gives more than the health: %s", res.Status)
	}

	last := make(chan answer, 1)
	go func() { last <- p.get(shopHost, "/orders/1") }()
	<-arrived
	go p.stop()
	eventually(t, "it says that it is ending", func() bool { return strings.Contains(ask(), "stopping") })
	close(done)
	(<-last).want(t, 200, "answered", "")
	eventually(t, "nobody answers", func() bool { return strings.Contains(ask(), "refused") })
}

// A call that only the last check refuses takes nothing from the minute. A limit that comes later counts what runs.
func TestCallLimitsCountWhatGoesOut(t *testing.T) {
	w := newWorld(t)
	w.secret("shop", unique("key"))
	arrived, done := make(chan bool, 1), make(chan bool)
	w.vendor(shopHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders/slow" {
			arrived <- true
			select {
			case <-done:
			case <-r.Context().Done():
			}
		}
		respond(rw, 200, `{}`)
	})
	const daily = "  back: {principal: web, upstream: shop, method: POST, path: /back, fields: {amount: {max: 10}}, daily: {amount: amount, max: 5, once: [X-Posel-Operation]}}\n"
	spec := func(calls string) string {
		return strings.Replace(w.shopSpec(10, daily), "origin: https://shop.example.com", "origin: https://shop.example.com"+calls, 1)
	}
	p := w.controller(options{})
	p.apply(spec("\n    calls: {perMinute: 1}"), 0)
	p.post(shopHost, "/back", `{"amount":1}`).want(t, 400, "refused", "operation-missing")
	p.call(ask{method: "POST", host: shopHost, uri: "/back", body: `{"amount":6}`, header: map[string]string{"X-Posel-Operation": "operation-1"}}).want(t, 403, "refused", "daily-limit")
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	p.get(shopHost, "/orders/1").want(t, 429, "refused", "calls-per-minute")

	p.apply(spec(""), 1)
	slow := make(chan answer, 1)
	go func() { slow <- p.get(shopHost, "/orders/slow") }()
	<-arrived
	p.apply(spec("\n    calls: {atOnce: 1}"), 2)
	p.get(shopHost, "/orders/1").want(t, 429, "refused", "calls-at-once")
	close(done)
	(<-slow).want(t, 200, "answered", "")
}

// The limits hold for the upstream whatever it is called and whichever revision runs.
func TestCallLimits(t *testing.T) {
	w := newWorld(t)
	w.secret("shop", unique("key"))
	arrived, done := make(chan bool, 9), make(chan bool)
	v := w.vendor(shopHost, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders/slow" {
			arrived <- true
			select {
			case <-done:
			case <-r.Context().Done():
			}
		}
		respond(rw, 200, `{}`)
	})
	limited := func(calls string) string {
		return strings.Replace(w.shopSpec(10, ""), "origin: https://shop.example.com", "origin: https://shop.example.com\n    calls: "+calls, 1)
	}
	p := w.controller(options{})
	p.apply(limited("{atOnce: 2}"), 0)
	slow := make(chan answer, 2)
	for range 2 {
		go func() { slow <- p.get(shopHost, "/orders/slow") }()
		<-arrived
	}
	p.get(shopHost, "/orders/1").want(t, 429, "refused", "calls-at-once")
	p.apply(strings.NewReplacer("  shop:", "  store:", "upstream: shop", "upstream: store").Replace(limited("{atOnce: 2}")), 1)
	p.get(shopHost, "/orders/1").want(t, 429, "refused", "calls-at-once")
	close(done)
	for range 2 {
		(<-slow).want(t, 200, "answered", "")
	}
	eventually(t, "the two have ended", func() bool { return p.get(shopHost, "/orders/1").status == 200 })
	v.expect(t, 3)

	p.apply(limited("{perMinute: 2}"), 2)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	p.get(shopHost, "/orders/2").want(t, 200, "answered", "")
	p.get(shopHost, "/orders/3").want(t, 429, "refused", "calls-per-minute")
	v.expect(t, 5)
	plan := p.ok("deployer", "plan", "-f", w.file("next.yaml", limited("{perMinute: 3}")))
	if !strings.Contains(plan, "calls.perMinute: 2 → 3   [the limit of calls changes]") {
		t.Error(plan)
	}
	for _, bad := range []string{"{}", "{atOnce: 0}", "{perMinute: -1}", "{perMinute: 100001}"} {
		p.fails("calls", "deployer", "validate", "-f", w.file("bad.yaml", limited(bad)))
	}
}
