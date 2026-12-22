package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

const people = "spiffe://example.org/people/"

// controller starts a managed instance; the state survives a restart with the same name.
func (w *world) controller(o options) *posel {
	if o.manage == "" {
		o.manage = freeAddress()
	}
	o.management = fmt.Sprintf(`listen: %s
tls: {certificate: %s, key: %s, clientCa: %s}
controller:
  state: %s
  roles:
    %sviewer: [viewer]
    %soperator: [viewer, operator]
    %sdeployer: [viewer, deployer]
    %sauditor: [auditor]
    spiffe://example.org/posel/replica/*: [replica]
`, o.manage, w.path("posel.crt"), w.path("posel.key"), w.path("admins.pem"), w.path("state.db"), people, people, people, people)
	return w.start(o)
}

func (w *world) replica(controller *posel, o options, stale string) *posel {
	id := w.admins.issue(time.Hour, "spiffe://example.org/posel/replica/"+o.name)
	o.management = fmt.Sprintf(`replica:
  instance: %s
  controller: https://%s
  certificate: %s
  key: %s
  ca: %s
  poll: 100ms
  maxStaleness: %s
`, o.name, "localhost:"+port(controller.manage), w.file(o.name+".mgmt.crt", id.cert), w.file(o.name+".mgmt.key", id.key), w.path("servers.pem"), stale)
	return w.start(o)
}

func port(address string) string { return address[strings.LastIndex(address, ":")+1:] }

// ctl runs the command line client with a person's certificate.
func (p *posel) ctl(who string, args ...string) (string, error) {
	id := p.w.admins.issue(time.Hour, people+who)
	cmd := exec.Command(binary("posel"), append([]string{"ctl"}, args...)...)
	cmd.Env = []string{"HOME=" + p.w.dir, "POSEL_SERVER=https://localhost:" + port(p.manage), "POSEL_CA=" + p.w.path("servers.pem"),
		"POSEL_CERT=" + p.w.file(who+".crt", id.cert), "POSEL_KEY=" + p.w.file(who+".key", id.key)}
	out, err := cmd.CombinedOutput()
	p.w.saw(string(out))
	return string(out), err
}

func (p *posel) ok(who string, args ...string) string {
	p.w.t.Helper()
	out, err := p.ctl(who, args...)
	if err != nil {
		p.w.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func (p *posel) fails(want, who string, args ...string) {
	p.w.t.Helper()
	out, err := p.ctl(who, args...)
	if err == nil || !strings.Contains(out, want) {
		p.w.t.Fatalf("%v: %v, want a failure with %q\n%s", args, err, want, out)
	}
}

func (p *posel) apply(spec string, ifRevision int) string {
	p.w.t.Helper()
	return p.ok("deployer", "apply", "-f", p.w.file("next.yaml", spec), "--if-revision", fmt.Sprint(ifRevision))
}

// shop is a small vendor with one key, enough for everything about management.
const shopHost = "shop.example.com"

func (w *world) shopSpec(limit int, extra string) string {
	return w.specHead() + fmt.Sprintf(`
upstreams:
  shop:
    origin: https://shop.example.com
    auth: [{module: bearer, token: "file://shop"}]
    body: {module: json}
grants:
  read: {principal: web, upstream: shop, method: GET, path: "/orders/{id}"}
  refund: {principal: web, upstream: shop, method: POST, path: /refunds, fields: {amount: {max: %d}}}
%s`, limit, extra)
}

// withCards adds an upstream that needs a module posel-lite does not have.
func (w *world) withCards(limit int) string {
	w.addresses[cardHost+":443"] = "127.0.0.1:1"
	return strings.Replace(w.shopSpec(limit, `  lookup: {principal: web, upstream: cards, method: POST, path: /pay, operation: getPaymentDetail, fields: {messageId: {}, provider: {}, merchantNumber: {}, paymentNumber: {}}}
`), "upstreams:\n", `upstreams:
  cards:
    origin: https://cards.example.com
    auth: [{module: gpwebpay, key: "file://cards#key", gatewayCertificate: "file://cards#certificate"}]
    body: {module: gpwebpay}
`, 1)
}

func (w *world) shop() *vendor {
	w.secret("shop", unique("key"))
	return w.vendor(shopHost, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, `{}`) })
}

// The specification: unknown fields, unknown modules, repeated keys and literal secrets are refused, before a start
// as well as by a running instance, and the message says where.
func TestSpecIsStrict(t *testing.T) {
	w := newWorld(t)
	w.shop()
	good := w.shopSpec(10, "")
	p := w.controller(options{})
	p.ok("deployer", "validate", "-f", w.file("good.yaml", good))
	for name, c := range map[string]struct{ from, to, want string }{
		"unknown field":            {"method: GET,", "method: GET, metod: GET,", "metod"},
		"unknown field in rule":    {"{max: 10}", "{max: 10, maximum: 5}", "maximum"},
		"unknown field, module":    {`token: "file://shop"`, `token: "file://shop", tokn: x`, "tokn"},
		"unknown module":           {"module: bearer", "module: bearerr", "bearerr"},
		"literal secret":           {"file://shop", "abc", "reference"},
		"unknown provider":         {"file://shop", "vault://shop", "vault"},
		"repeated key":             {"  read:", "  refund: {}\n  read:", "already defined"},
		"unknown principal":        {"principal: web, upstream: shop, method: GET", "principal: wob, upstream: shop, method: GET", "wob"},
		"default port spelled out": {"https://shop.example.com", "https://shop.example.com:443", "default port"},
		"port in another form":     {"https://shop.example.com", "https://shop.example.com:0443", "leading zeros"},
		"credential in an address": {w.path("jwks.json"), "'https://keys.example.com/jwks?key=abc'", "without a query"},
		"plain http":               {"https://shop", "http://shop", "https"},
		"target not allowed":       {"https://shop.example.com", "https://shop.example.org", "allows"},
		"pattern in the method":    {"method: GET", "method: '*'", "method"},
		"other version":            {"posel/v1", "posel/v2", "apiVersion"},
		"rule without a format":    {"    body: {module: json}\n", "", "body format"},
		"limit is not a number":    {"{max: 10}", "{max: lots}", "lots"},
		"path is not canonical":    {`"/orders/{id}"`, `"/orders/../{id}"`, "canonical"},
		"two documents":            {"apiVersion", "a: 1\n---\napiVersion", "one document"},
		"parameter not in path":    {`"/orders/{id}"`, `"/orders/{id}", params: {ip: {}}`, "ip"},
		"wrong type of a field":    {"method: GET", "method: [GET]", "method"},
		"principal shares an ID":   {"principals:\n", "principals:\n  wab: {identities: [{trust: platform, subject: \"" + roleWeb + "\"}]}\n", "share"},
	} {
		if !strings.Contains(good, c.from) {
			t.Fatalf("%s: nothing to change", name)
		}
		bad := w.file("bad.yaml", strings.Replace(good, c.from, c.to, 1))
		if out, err := p.ctl("deployer", "validate", "-f", bad); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: %v %s", name, err, out)
		}
		if out, err := p.ctl("deployer", "apply", "-f", bad, "--if-revision", "0"); err == nil {
			t.Errorf("%s was applied: %s", name, out)
		}
	}
	p.fails("nothing applied", "viewer", "spec")

	// The same adapter and the same modules without a running instance: `caddy validate`.
	validate := func(spec string) (string, error) {
		o := options{name: "offline", spec: spec, addr: "127.0.0.1:0"}
		out, err := exec.Command(binary("posel"), "validate", "--config", w.bootstrap(&o), "--adapter", "posel").CombinedOutput()
		return string(out), err
	}
	if out, err := validate(good); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, change := range [][2]string{{"method: GET,", "method: GET, metod: GET,"}, {"module: bearer", "module: bearerr"}, {`token: "file://shop"`, `token: "file://shop", tokn: x`}} {
		if out, err := validate(strings.Replace(good, change[0], change[1], 1)); err == nil {
			t.Fatalf("offline validation passed %q: %s", change[1], out)
		}
	}
}

// Plan, apply with an expected revision, a conflict, a rollback as a new revision and explain.
func TestPlanApplyRollbackExplain(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{})
	p.get(shopHost, "/orders/1").want(t, 503, "refused", "not-ready")

	if out := p.apply(w.shopSpec(10, ""), 0); !strings.Contains(out, "revision 1") {
		t.Fatal(out)
	}
	p.post(shopHost, "/refunds", `{"amount":11}`).refused(t, "field-refused")

	wider := w.file("wider.yaml", w.shopSpec(20, "  list: {principal: web, upstream: shop, method: GET, path: /orders}\n"))
	plan := p.ok("deployer", "plan", "-f", w.file("missing.yaml", strings.Replace(string(must(os.ReadFile(wider))), "file://shop", "file://nothing", 1)))
	for _, want := range []string{"against revision 1", "+ grant list", "[widens access]", "fields.amount.max: 10 → 20", "! secret file://nothing cannot be read"} {
		if !strings.Contains(plan, want) {
			t.Errorf("no %q in the plan:\n%s", want, plan)
		}
	}
	t.Logf("the plan reads:\n%s", plan)
	p.post(shopHost, "/refunds", `{"amount":11}`).refused(t, "field-refused") // a plan changes nothing

	// Two deployers planned against revision 1; exactly one wins.
	results := make(chan error, 2)
	for i := range 2 {
		id := fmt.Sprintf("racer%d.yaml", i)
		f := w.file(id, w.shopSpec(20+i, ""))
		who := []string{"deployer", "deployer"}[i]
		go func() {
			_, err := p.ctlAs(id, who, "apply", "-f", f, "--if-revision", "1")
			results <- err
		}()
	}
	lost := 0
	for range 2 {
		if <-results != nil {
			lost++
		}
	}
	if lost != 1 {
		t.Fatalf("%d of two concurrent applies failed, want 1", lost)
	}
	p.fails("409", "deployer", "apply", "-f", wider, "--if-revision", "1")
	p.post(shopHost, "/refunds", `{"amount":11}`).want(t, 200, "answered", "")

	if out := p.ok("deployer", "rollback", "--to", "1", "--if-revision", "2"); !strings.Contains(out, "revision 3") {
		t.Fatal(out)
	}
	p.post(shopHost, "/refunds", `{"amount":11}`).refused(t, "field-refused")
	p.fails("409", "deployer", "rollback", "--to", "1", "--if-revision", "2")
	if out := p.apply(w.shopSpec(10, ""), 3); !strings.Contains(out, "no changes") || !strings.Contains(out, "revision 3") {
		t.Fatalf("an unchanged spec made a revision: %s", out)
	}

	// Explain gives the same verdict as the traffic and sends nothing.
	n := len(v.requests())
	explain := func(args ...string) string {
		return p.ok("viewer", append([]string{"explain", "--principal", "web", "--upstream", "shop"}, args...)...)
	}
	big := w.file("big.json", `{"amount":11}`)
	for want, args := range map[string][]string{
		`"allowed": true`:             {"--path", "/orders/1"},
		`"no-grant"`:                  {"--path", "/customers"},
		`"target-not-canonical"`:      {"--path", "/orders/../orders/1"},
		`"needs-body"`:                {"--method", "POST", "--path", "/refunds"},
		`"detail": "amount"`:          {"--method", "POST", "--path", "/refunds", "--body", big},
		`"query-refused"`:             {"--path", "/orders/1?all=true"},
		`the decision depends on: am`: {"--method", "POST", "--path", "/refunds"},
	} {
		if out := explain(args...); !strings.Contains(out, want) {
			t.Errorf("explain %v: want %s\n%s", args, want, out)
		}
	}
	v.expect(t, n)

	audit := p.ok("auditor", "audit")
	for _, want := range []string{people + "deployer", `"apply"`, `"rollback"`, `"conflict"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("no %s in the audit\n%s", want, audit)
		}
	}
}

// ctlAs is ctl with its own certificate files, for calls at the same time.
func (p *posel) ctlAs(file, who string, args ...string) (string, error) {
	id := p.w.admins.issue(time.Hour, people+who)
	args = append(append([]string{"ctl"}, args...), "--cert", p.w.file(file+".crt", id.cert), "--key", p.w.file(file+".key", id.key))
	out, err := exec.Command(binary("posel"), append(args, "--server", "https://localhost:"+port(p.manage), "--ca", p.w.path("servers.pem"))...).CombinedOutput()
	return string(out), err
}

// Two people stop the same integration for two reasons. Both stops outlive an apply, a rollback, a restart and a spec
// that does not load; the traffic returns only when both are lifted.
func TestSuspensionsSurvive(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	first := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "vendor incident"))
	second := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "key is being changed"))
	stopped := func(when string) {
		t.Helper()
		if a := p.get(shopHost, "/orders/1"); a.result != "refused" || a.reason != "suspended" {
			t.Fatalf("%s: %s", when, a)
		}
	}
	stopped("after pause")
	if out := p.ok("viewer", "explain", "--principal", "web", "--upstream", "shop", "--path", "/orders/1"); !strings.Contains(out, "suspended") {
		t.Fatal(out)
	}
	p.apply(w.shopSpec(20, ""), 1)
	stopped("after apply")
	p.ok("deployer", "rollback", "--to", "1", "--if-revision", "2")
	stopped("after rollback")

	// The same account under another name is still the stopped account.
	renamed := strings.ReplaceAll(strings.ReplaceAll(w.shopSpec(10, ""), "  shop:", "  store:"), "upstream: shop", "upstream: store")
	p.apply(renamed, 3)
	stopped("after a rename")
	p.apply(w.shopSpec(10, ""), 4)

	restart := func(binary string, secrets string) {
		p.stop()
		p = w.controller(options{binary: binary, addr: p.addr, manage: p.manage, secrets: secrets})
	}
	restart("posel", "")
	stopped("after restart")

	// The stored spec cannot run: the binary lost a module. The stops are in force and can still be managed.
	w.bundle("cards", map[string]string{"key": pkcs8(rsaKey()), "certificate": selfSigned(rsaKey())})
	p.apply(w.withCards(10), 5)
	restart("posel-lite", "")
	if a := p.get(shopHost, "/orders/1"); a.result != "refused" || a.reason != "not-ready" {
		t.Fatalf("got %s", a)
	}
	if out := p.ok("viewer", "suspensions"); strings.Count(out, `"id"`) != 2 {
		t.Fatal(out)
	}
	third := strings.TrimSpace(p.ok("operator", "pause", "--principal", "web", "--reason", "made while nothing loads"))
	restart("posel", "")
	p.ok("operator", "resume", third)
	stopped("after the spec loads again")

	p.ok("operator", "resume", first)
	stopped("after one resume")
	p.fails("404", "operator", "resume", first)
	p.ok("operator", "resume", second)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	v.expect(t, 2)

	// A stop with an end lifts itself; a grant can be stopped alone.
	p.ok("operator", "pause", "--grant", "read", "--reason", "short", "--for", "3s")
	stopped("by grant")
	p.post(shopHost, "/refunds", `{"amount":1}`).want(t, 200, "answered", "")
	eventually(t, "the stop ends", func() bool { return p.get(shopHost, "/orders/1").status == 200 })
}

// Who may do what. The decision stands on the certificate, and what was refused is in the audit.
func TestRoles(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	spec := w.file("spec.yaml", w.shopSpec(11, ""))
	commands := map[string][]string{
		"status":  {"status"},
		"explain": {"explain", "--principal", "web", "--upstream", "shop", "--path", "/orders/1"},
		"pause":   {"pause", "--upstream", "shop", "--reason", "x"},
		"refresh": {"refresh", "shop"},
		"plan":    {"plan", "-f", spec},
		"apply":   {"apply", "-f", spec, "--if-revision", "99"},
		"audit":   {"audit"},
	}
	may := map[string][]string{
		"viewer": {"status", "explain"}, "operator": {"status", "explain", "pause", "refresh"},
		"deployer": {"status", "explain", "plan", "apply"}, "auditor": {"audit"}, "stranger": {},
	}
	for who, allowed := range may {
		for name, args := range commands {
			out, _ := p.ctl(who, args...)
			if got, want := !strings.Contains(out, "403:"), contains(allowed, name); got != want {
				t.Errorf("%s %s: allowed %v, want %v: %s", who, name, got, want, out)
			}
		}
	}
	if out := p.ok("auditor", "audit"); !strings.Contains(out, people+"stranger") || !strings.Contains(out, "forbidden") {
		t.Fatal(out)
	}

	// Without a certificate of the management CA nothing answers, and the traffic port has no management.
	pool := x509.NewCertPool()
	pool.AddCert(w.servers.cert)
	for name, certs := range map[string][]tls.Certificate{"none": nil, "an application's": {w.callers.issue(time.Hour, people+"deployer").pair()}} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs}}}
		if res, err := c.Get("https://localhost:" + port(p.manage) + "/v1/status"); err == nil {
			res.Body.Close()
			t.Errorf("with %s certificate: %d", name, res.StatusCode)
		}
	}
	if a := p.get("management.example.com", "/v1/status"); a.result != "refused" {
		t.Fatalf("got %s", a)
	}
	// Caddy's own admin API, which has no roles, is not there at all.
	if res, err := http.Get("http://127.0.0.1:2019/config/"); err == nil {
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(raw), "posel") {
			t.Fatal("Caddy's admin API answers")
		}
	}
}

func contains(list []string, x string) bool {
	for _, y := range list {
		if y == x {
			return true
		}
	}
	return false
}

// A changed key is used without a restart, no call mixes the two, and one that can no longer be read stops the
// integration after its limit instead of being used for ever.
func TestSecretChanges(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{secrets: "{refresh: 200ms, maxStaleness: 2s}"})
	p.apply(w.shopSpec(10, ""), 0)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	key := func() string { got := v.requests(); return got[len(got)-1].Header.Get("Authorization") }
	old := key()

	next := w.secret("shop", unique("key"))
	eventually(t, "the new key is in use", func() bool {
		p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
		return key() == "Bearer "+next
	})
	if old == key() {
		t.Fatal("the old key is in use")
	}
	if n := strings.Count(p.log.String(), "serving initial configuration"); n > 1 {
		t.Fatalf("Caddy started %d times", n)
	}

	// Unreadable, not gone: the last value holds for maxStaleness.
	started := time.Now()
	w.outage("shop")
	time.Sleep(time.Second)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	eventually(t, "the stale key stops", func() bool { return p.get(shopHost, "/orders/1").result == "not-sent" })
	if d := time.Since(started); d < 1500*time.Millisecond || d > 4*time.Second {
		t.Fatalf("a stale key was used for %s, the limit is 2s", d)
	}
	p.get(shopHost, "/orders/1").want(t, 502, "not-sent", "credential-unavailable")

	w.outageEnds("shop")
	eventually(t, "the key is back", func() bool { return p.get(shopHost, "/orders/1").status == 200 })
	// Gone: somebody took it away on purpose, so it stops at once.
	w.remove("shop")
	eventually(t, "a removed key stops", func() bool { return p.get(shopHost, "/orders/1").reason == "credential-unavailable" })
}

// refresh does at once, on every replica, what the interval would do later.
func TestRefreshNow(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{secrets: "{refresh: 1h, maxStaleness: 2h}"})
	p.apply(w.shopSpec(10, ""), 0)
	r := w.replica(p, options{name: "replica", secrets: "{refresh: 1h, maxStaleness: 2h}"}, "10s")
	eventually(t, "the replica serves", func() bool { return r.get(shopHost, "/orders/1").status == 200 })
	next := w.secret("shop", unique("key"))
	time.Sleep(300 * time.Millisecond)
	r.get(shopHost, "/orders/1")
	last := func() string { got := v.requests(); return got[len(got)-1].Header.Get("Authorization") }
	if last() == "Bearer "+next {
		t.Fatal("the key changed before the refresh")
	}
	p.ok("operator", "refresh", "shop")
	p.get(shopHost, "/orders/1")
	if last() != "Bearer "+next {
		t.Fatal("the controller kept the old key")
	}
	eventually(t, "the replica reads the key", func() bool { r.get(shopHost, "/orders/1"); return last() == "Bearer "+next })
}

// Two instances. A revision and a stop reach the other one; one that lacks a module refuses the revision and keeps the
// last good one; one cut off from the controller stops after its limit.
func TestReplicas(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	w.bundle("cards", map[string]string{"key": pkcs8(rsaKey()), "certificate": selfSigned(rsaKey())})
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	full := w.replica(p, options{name: "full"}, "3s")
	lite := w.replica(p, options{name: "lite", binary: "posel-lite"}, "3s")
	serves := func(r *posel) bool { return r.get(shopHost, "/orders/1").status == 200 }
	eventually(t, "both replicas serve", func() bool { return serves(full) && serves(lite) })

	type state struct {
		Desired  int `json:"desiredRevision"`
		Replicas []struct {
			Instance, RejectedFor, Binary string
			Active, Rejected              int
			Confirmed                     bool
		}
	}
	status := func() (s state) {
		if err := json.Unmarshal([]byte(p.ok("viewer", "status")), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	eventually(t, "both confirm revision 1", func() bool {
		s := status()
		return len(s.Replicas) == 2 && s.Replicas[0].Confirmed && s.Replicas[1].Confirmed
	})

	// A revision with a module only one of them has.
	withCards := w.withCards(20)
	f := w.file("cards.yaml", withCards)
	if out := p.ok("deployer", "plan", "-f", f); !strings.Contains(out, "replica lite has no module posel.auth.gpwebpay") {
		t.Fatalf("the plan does not warn:\n%s", out)
	}
	p.apply(withCards, 1)
	eventually(t, "one runs the revision and the other refuses it", func() bool {
		s := status()
		return s.Replicas[0].Active == 2 && s.Replicas[1].Active == 1 && s.Replicas[1].Rejected == 2
	})
	if s := status(); !s.Replicas[0].Confirmed || s.Replicas[1].Confirmed || !strings.Contains(s.Replicas[1].RejectedFor, "gpwebpay") || s.Replicas[0].Binary == s.Replicas[1].Binary {
		t.Fatalf("%+v", s)
	}
	full.post(shopHost, "/refunds", `{"amount":15}`).want(t, 200, "answered", "")
	lite.post(shopHost, "/refunds", `{"amount":15}`).refused(t, "field-refused")

	// A stop reaches also the one that could not take the revision.
	id := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident"))
	for _, r := range []*posel{full, lite} {
		eventually(t, "the stop arrives", func() bool { return r.get(shopHost, "/orders/1").reason == "suspended" })
	}
	p.ok("operator", "resume", id)
	eventually(t, "both serve again", func() bool { return serves(full) && serves(lite) })

	// The module arrives with a new binary, and the replica takes the revision it refused.
	lite.stop()
	lite = w.replica(p, options{name: "lite"}, "3s")
	eventually(t, "both run revision 2", func() bool {
		s := status()
		return s.Replicas[0].Confirmed && s.Replicas[1].Confirmed && s.Replicas[1].Active == 2 && s.Replicas[1].Rejected == 0
	})
	lite.post(shopHost, "/refunds", `{"amount":15}`).want(t, 200, "answered", "")

	p.apply(w.shopSpec(30, ""), 2)
	eventually(t, "both run revision 3", func() bool { s := status(); return s.Replicas[0].Active == 3 && s.Replicas[1].Active == 3 })

	// The controller is gone: no call notices for a while, then the replicas stop.
	p.stop()
	if !serves(full) {
		t.Fatal("a call needs the controller")
	}
	started := time.Now()
	eventually(t, "the cut-off replica stops", func() bool { return full.get(shopHost, "/orders/1").reason == "management-stale" })
	if d := time.Since(started); d < time.Second || d > 5*time.Second {
		t.Fatalf("stopped after %s, the limit is 3s", d)
	}
	n := len(v.requests())
	full.get(shopHost, "/orders/1").want(t, 503, "refused", "management-stale")
	v.expect(t, n)

	p = w.controller(options{addr: p.addr, manage: p.manage})
	eventually(t, "news brings it back", func() bool { return serves(full) })
}

// The state on disk names secrets and never holds one; checkLeaks reads the file too.
func TestStateHoldsReferencesOnly(t *testing.T) {
	w := newWorld(t)
	w.shop()
	p := w.controller(options{})
	p.apply(w.shopSpec(10, ""), 0)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	spec := p.ok("viewer", "spec")
	if !strings.Contains(spec, "file://shop") {
		t.Fatal(spec)
	}
	if out := p.ok("viewer", "status"); !strings.Contains(out, "shop") || regexp.MustCompile(`key\+/`).MatchString(out) {
		t.Fatal(out)
	}
}
