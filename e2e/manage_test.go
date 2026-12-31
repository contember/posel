package e2e

import (
	"cmp"
	"crypto/tls"
	"crypto/x509"
	"fmt"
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
	w.managed(&o)
	return w.start(o)
}

func (w *world) managed(o *options) {
	o.name = cmp.Or(o.name, "posel")
	if o.manage == "" {
		o.manage = freeAddress()
	}
	if o.state == "" {
		o.state = "{file: '" + w.path("state.db") + "'}"
	}
	managed := ""
	if o.spec != "" {
		managed, o.spec = "spec: "+w.file(o.name+".managed.yaml", o.spec)+"\n", ""
	}
	o.management = o.more + fmt.Sprintf(`listen: %s
tls: {certificate: 'file://posel#certificate', key: 'file://posel#key', clientCa: 'file://admins'}
state: %s
%sroles:
  %sviewer: [viewer]
  %soperator: [viewer, operator]
  %sdeployer: [viewer, deployer]
  %sauditor: [auditor]
`, o.manage, o.state, managed, people, people, people, people)
}

func port(address string) string { return address[strings.LastIndex(address, ":")+1:] }

// ctl runs the command line client with a person's certificate.
func (p *posel) ctl(who string, args ...string) (string, error) {
	id := p.w.admins.issue(time.Hour, people+who)
	cmd := exec.Command(program, args...)
	cmd.Env = []string{"GORACE=" + noWait, "HOME=" + p.w.dir, "POSEL_SERVER=https://localhost:" + port(p.manage), "POSEL_CA=" + p.w.path("servers.pem"),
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
		"unknown field":             {"method: GET,", "method: GET, metod: GET,", "metod"},
		"unknown field in rule":     {"{max: 10}", "{max: 10, maximum: 5}", "maximum"},
		"unknown field, module":     {`token: "file://shop"`, `token: "file://shop", tokn: x`, "tokn"},
		"unknown module":            {"module: bearer", "module: bearerr", "bearerr"},
		"literal secret":            {"file://shop", "abc", "reference"},
		"unknown provider":          {"file://shop", "vault://shop", "vault"},
		"repeated key":              {"  read:", "  refund: {}\n  read:", "already defined"},
		"unknown principal":         {"principal: web, upstream: shop, method: GET", "principal: wob, upstream: shop, method: GET", "wob"},
		"default port spelled out":  {"https://shop.example.com", "https://shop.example.com:443", "default port"},
		"port in another form":      {"https://shop.example.com", "https://shop.example.com:0443", "leading zeros"},
		"credential in an address":  {w.path("jwks.json"), "'https://keys.example.com/jwks?key=abc'", "without a query"},
		"plain http":                {"https://shop", "http://shop", "https"},
		"target not allowed":        {"https://shop.example.com", "https://shop.example.org", "allows"},
		"pattern in the method":     {"method: GET", "method: '*'", "method"},
		"other version":             {"posel/v1", "posel/v2", "apiVersion"},
		"rule without a format":     {"    body: {module: json}\n", "", "body format"},
		"limit is not a number":     {"{max: 10}", "{max: lots}", "lots"},
		"path is not canonical":     {`"/orders/{id}"`, `"/orders/../{id}"`, "canonical"},
		"two documents":             {"apiVersion", "a: 1\n---\napiVersion", "one document"},
		"parameter not in path":     {`"/orders/{id}"`, `"/orders/{id}", params: {ip: {}}`, "ip"},
		"wrong type of a field":     {"method: GET", "method: [GET]", "method"},
		"answer type with a star":   {"    body: {module: json}", "    body: {module: json}\n    answerTypes: ['text/*']", "answerTypes"},
		"binary answer in text":     {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {types: [text/plain], maxBytes: 10}", "text/plain"},
		"binary answer of any kind": {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {types: ['audio/*'], maxBytes: 10}", "audio/*"},
		"binary answer unknown":     {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {types: [application/octet-stream], maxBytes: 10}", "octet-stream"},
		"binary answer in a PDF":    {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {types: [application/pdf], maxBytes: 10}", "application/pdf"},
		"binary answer, no limit":   {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {types: [audio/mpeg]}", "maxBytes"},
		"binary answer, no type":    {"    body: {module: json}", "    body: {module: json}\n    binaryAnswers: {maxBytes: 10}", "types"},
		"one type as text and file": {"    body: {module: json}", "    body: {module: json}\n    answerTypes: [audio/mpeg]\n    binaryAnswers: {types: [audio/mpeg], maxBytes: 10}", "as well"},
		"principal shares an ID":    {"principals:\n", "principals:\n  wab: {identities: [{trust: platform, subject: \"" + roleWeb + "\"}]}\n", "share"},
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

	// The same check without a running instance.
	validate := func(spec string) (string, error) {
		o := options{name: "offline", spec: spec, addr: "127.0.0.1:0"}
		out, err := exec.Command(program, "check", "--config", w.bootstrap(&o)).CombinedOutput()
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
	// Names of fields may hold dots, brackets and stars; reading the secrets of a spec must not trip over them.
	dotted := strings.Replace(w.shopSpec(10, ""), "fields: {amount:", `fields: {"order.items[].id": {optional: true}, amount:`, 1)
	if out := p.ok("deployer", "plan", "-f", w.file("dotted.yaml", dotted)); !strings.Contains(out, "order.items[].id") {
		t.Fatal(out)
	}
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
	p.fails("not text in UTF-8", "viewer", "explain", "--principal", "web", "--upstream", "shop", "--method", "POST", "--path", "/refunds", "--body", w.file("binary.json", "{\"amount\":\"\xff\"}"))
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
	args = append(args, "--cert", p.w.file(file+".crt", id.cert), "--key", p.w.file(file+".key", id.key))
	out, err := exec.Command(program, append(args, "--server", "https://localhost:"+port(p.manage), "--ca", p.w.path("servers.pem"))...).CombinedOutput()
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

	restart := func(hosts string) {
		p.stop()
		p = w.controller(options{addr: p.addr, manage: p.manage, hosts: hosts})
	}
	restart("")
	stopped("after restart")

	// The stored spec cannot run: the bootstrap no longer allows its target. The stops are in force and can still be
	// managed.
	restart("elsewhere.example.com")
	if a := p.get(shopHost, "/orders/1"); a.result != "refused" || a.reason != "not-ready" {
		t.Fatalf("got %s", a)
	}
	if out := p.ok("viewer", "suspensions"); strings.Count(out, `"id"`) != 2 {
		t.Fatal(out)
	}
	third := strings.TrimSpace(p.ok("operator", "pause", "--principal", "web", "--reason", "made while nothing loads"))
	restart("")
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
		"resume":  {"resume", "nothing"}, "rollback": {"rollback", "--to", "1", "--if-revision", "99"}, "validate": {"validate", "-f", spec},
		"revisions": {"revisions"}, "suspensions": {"suspensions"}, "spec": {"spec"},
	}
	may := map[string][]string{
		"viewer": {}, "operator": {"pause", "resume", "refresh"}, "deployer": {"plan", "validate", "apply", "rollback"}, "auditor": {"audit"}, "stranger": {},
	}
	for _, who := range []string{"viewer", "operator", "deployer"} {
		may[who] = append(may[who], "status", "explain", "revisions", "suspensions", "spec")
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
	for name, certs := range map[string][]tls.Certificate{"none": nil, "another CA's": {newAuthority("callers").issue(time.Hour, people+"deployer").pair()}} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: certs}}}
		if res, err := c.Get("https://localhost:" + port(p.manage) + "/v1/status"); err == nil {
			res.Body.Close()
			t.Errorf("with %s certificate: %d", name, res.StatusCode)
		}
	}
	if a := p.get("management.example.com", "/v1/status"); a.result != "refused" {
		t.Fatalf("got %s", a)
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

// refresh does at once what the interval would do later.
func TestRefreshNow(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	p := w.controller(options{secrets: "{refresh: 1h, maxStaleness: 2h}"})
	p.apply(w.shopSpec(10, ""), 0)
	last := func() string {
		p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
		got := v.requests()
		return got[len(got)-1].Header.Get("Authorization")
	}
	last()
	next := w.secret("shop", unique("key"))
	time.Sleep(300 * time.Millisecond)
	if last() == "Bearer "+next {
		t.Fatal("the key changed before the refresh")
	}
	p.ok("operator", "refresh", "shop")
	if last() != "Bearer "+next {
		t.Fatal("the old key is in use after the refresh")
	}
	p.fails("404", "operator", "refresh", "nothing")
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
