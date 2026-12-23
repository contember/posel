package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const orderHost = "orders.example.com"

// orderDesk is a vendor that trades a user name and a password for a token and serves orders to its bearer.
type orderDesk struct {
	*vendor
	w *world

	mu               sync.Mutex
	password, token  string
	login, operation http.HandlerFunc // instead of the usual answer
}

func (w *world) orderDesk() *orderDesk {
	d := &orderDesk{w: w}
	d.rotate()
	d.vendor = w.vendor(orderHost, func(rw http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		special := d.operation
		if r.URL.Path == "/login" {
			special = d.login
		}
		switch {
		case special != nil:
			special(rw, r)
		case r.URL.Path == "/login":
			var in map[string]string
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in) != 2 || in["username"] != "shop" || in["password"] != d.password {
				respond(rw, 401, `{"echo":"`+in["password"]+`"}`)
				return
			}
			d.token = unique("token")
			w.never(d.token)
			respond(rw, 200, `{"accessToken":"`+d.token+`","expiresIn":7200}`)
		case r.Header.Get("Authorization") != "Bearer "+d.token:
			respond(rw, 401, `{}`)
		default:
			respond(rw, 200, `{}`)
		}
	})
	return d
}

func (d *orderDesk) rotate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.password = unique("password")
	d.w.bundle("orders", map[string]string{"password": d.password})
	d.w.file("secrets/orders-user", "shop")
}

func (d *orderDesk) change(f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f()
}

// got counts the logins and the operations so far.
func (d *orderDesk) got() (logins, operations int) {
	for _, r := range d.requests() {
		if r.URI == "/login" {
			logins++
		} else {
			operations++
		}
	}
	return logins, operations
}

func (d *orderDesk) expect(t *testing.T, when string, logins, operations int) {
	t.Helper()
	if l, o := d.got(); l != logins || o != operations {
		t.Fatalf("%s: %d logins and %d operations, want %d and %d", when, l, o, logins, operations)
	}
}

func (w *world) orderSpec(login, daily string) string {
	return w.specHead() + `
upstreams:
  orders:
    origin: https://orders.example.com
    auth:
      - {module: json_login, url: "https://orders.example.com/login", username: "file://orders-user", password: "file://orders#password", tokenField: accessToken, expiresField: expiresIn` + login + `}
    body: {module: json}
    refusals: [400, 404, 422, 429]
grants:
  order: {principal: web, upstream: orders, method: GET, path: "/orders/{id}"}
  refund:
    principal: web
    upstream: orders
    method: POST
    path: "/orders/{id}/refunds"
    fields: {items: {}, totalPrice.amount: {min: 1, max: 1000}, totalPrice.currency: {in: [CZK, EUR]}}
` + daily
}

// One login serves all calls until the token ends, the vendor refuses it or the password changes.
func TestJSONLogin(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.controller(options{})
	p.apply(w.orderSpec("", ""), 0)
	get := func() answer { return p.get(orderHost, "/orders/1") }

	results := make(chan answer, 10)
	for range 10 {
		go func() { results <- get() }()
	}
	for range 10 {
		if a := <-results; a.status != 200 {
			t.Fatal(a)
		}
	}
	d.expect(t, "calls at once", 1, 10)
	p.apply(w.orderSpec("", "")+"  other: {principal: web, upstream: orders, method: GET, path: /other}\n", 1)
	get().want(t, 200, "answered", "")
	d.expect(t, "a new revision", 1, 11)

	// The vendor ends the token early. That call is not repeated, the next one logs in.
	d.change(func() { d.token = unique("token") })
	get().want(t, 401, "answered", "")
	d.expect(t, "a refused token", 1, 12)
	get().want(t, 200, "answered", "")
	d.expect(t, "after a refused token", 2, 13)

	d.rotate()
	p.ok("operator", "refresh", "orders")
	get().want(t, 200, "answered", "")
	d.expect(t, "a new password", 3, 14)

	// An answer that nobody can read still says that the token is refused.
	d.change(func() {
		d.operation = func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Encoding", "gzip")
			respond(rw, 401, `x`)
		}
	})
	get().want(t, 504, "maybe-sent", "answer-encoded")
	d.change(func() { d.operation = nil })
	get().want(t, 200, "answered", "")
	d.expect(t, "after a refused token in a compressed answer", 4, 16)

	// Without a daily limit nothing would hold back a second call of the same name.
	named := ask{method: "GET", host: orderHost, uri: "/orders/1", header: map[string]string{"X-Posel-Operation": "operation-1"}}
	p.call(named).want(t, 400, "refused", "operation-unused")
	d.expect(t, "a name that would not be used", 4, 16)
}

func TestLoginTokenEnds(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	answer := `{"accessToken":"` + unique("token") + `"%s}`
	stated := `,"expiresIn":2`
	d.login = func(rw http.ResponseWriter, r *http.Request) { respond(rw, 200, fmt.Sprintf(answer, stated)) }
	d.operation = ok
	p := w.start(options{spec: w.orderSpec(", lifetime: 1h", "")})
	get := func() { t.Helper(); p.get(orderHost, "/orders/1").want(t, 200, "answered", "") }
	get()
	get()
	d.expect(t, "a fresh token", 1, 2)
	d.change(func() { stated = "" })
	time.Sleep(1100 * time.Millisecond) // half of its life
	get()
	d.expect(t, "before the token ends", 2, 3)
	time.Sleep(1100 * time.Millisecond)
	get()
	d.expect(t, "a lifetime from the spec", 2, 4)
}

// Whatever goes wrong with the login, the operation was not sent and the caller learns that.
func TestLoginFails(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.controller(options{})
	p.apply(w.orderSpec("", ""), 0)
	reply := func(status int, body string) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) { respond(rw, status, body) }
	}
	for name, c := range map[string]struct {
		login  http.HandlerFunc
		reason string
	}{
		"refused, with an echo": {func(rw http.ResponseWriter, r *http.Request) {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			respond(rw, 403, in["password"])
		}, "login-refused"},
		"redirected":     {func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "https://"+orderHost+"/x", 307) }, "login-refused"},
		"failed":         {reply(503, ``), "login-unreachable"},
		"cut":            {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "login-unreachable"},
		"not JSON":       {reply(200, `<html>`), "login-answer"},
		"no token":       {reply(200, `{"expiresIn":60}`), "login-answer"},
		"no lifetime":    {reply(200, `{"accessToken":"x"}`), "login-answer"},
		"spent":          {reply(200, `{"accessToken":"x","expiresIn":0}`), "login-answer"},
		"odd lifetime":   {reply(200, `{"accessToken":"x","expiresIn":"60"}`), "login-answer"},
		"token of parts": {reply(200, `{"accessToken":"x\r\nX-Admin: 1","expiresIn":60}`), "login-answer"},
	} {
		d.change(func() { d.login = c.login })
		d.rotate() // a refused password is not tried again at once
		p.ok("operator", "refresh", "orders")
		if a := p.get(orderHost, "/orders/1"); a.result != "not-sent" || a.reason != c.reason {
			t.Errorf("%s: %s", name, a)
		}
	}
	if _, operations := d.got(); operations != 0 {
		t.Errorf("%d operations were sent without a token", operations)
	}
	d.change(func() { d.login = nil })
	d.rotate() // the last case may have been a refusal
	p.ok("operator", "refresh", "orders")
	p.get(orderHost, "/orders/1").want(t, 200, "answered", "")
}

// A vendor without a key for the operation: the application names it for Posel, and the vendor does not see the name.
func TestDailyLimitByOperationHeader(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.controller(options{})
	p.apply(w.orderSpec("", "    daily: {amount: totalPrice.amount, max: 1000, once: [X-Posel-Operation], by: [totalPrice.currency], timeZone: Europe/Prague}\n"), 0)
	refund := func(order, operation string, amount int) answer {
		header := map[string]string{"X-Posel-Operation": operation}
		if operation == "" {
			header = nil
		}
		return p.call(ask{method: "POST", host: orderHost, uri: "/orders/" + order + "/refunds", header: header,
			body: fmt.Sprintf(`{"items":[],"totalPrice":{"amount":%d,"currency":"CZK"}}`, amount)})
	}
	expect := func(when string, total int64, operations int) {
		t.Helper()
		if got := p.total(); got != total {
			t.Errorf("%s: the total is %d, want %d", when, got, total)
		}
		if _, got := d.got(); got != operations {
			t.Fatalf("%s: the vendor got %d operations, want %d", when, got, operations)
		}
	}

	refund("1", "", 100).want(t, 400, "refused", "operation-missing")
	refund("1", "short", 100).want(t, 400, "refused", "operation-missing")
	expect("without a name", 0, 0)
	refund("1", "operation-1", 100).want(t, 200, "answered", "")
	got := d.requests()
	last := got[len(got)-1]
	if last.Body != `{"items":[],"totalPrice":{"amount":100,"currency":"CZK"}}` {
		t.Fatalf("the vendor got %s", last.Body)
	}
	for name := range last.Header {
		if strings.HasPrefix(name, "X-Posel") {
			t.Errorf("the vendor got %s", name)
		}
	}
	refund("1", "operation-1", 100).want(t, 409, "maybe-sent", "already-sent")
	expect("the same operation again", 100, 1)
	refund("2", "operation-1", 100).want(t, 200, "answered", "")
	expect("the same name at another order", 200, 2)

	status := 422
	d.change(func() { d.operation = func(rw http.ResponseWriter, r *http.Request) { respond(rw, status, `{}`) } })
	refund("3", "operation-3", 500).want(t, 422, "answered", "")
	expect("a refusal the spec names", 200, 3)
	d.change(func() { status = 500 })
	refund("4", "operation-4", 500).want(t, 500, "answered", "")
	expect("an error that proves nothing", 700, 4)
	d.change(func() { status = 401 })
	refund("5", "operation-5", 100).want(t, 401, "answered", "")
	expect("a refused token the spec does not name", 800, 5)
	d.change(func() {
		d.operation, d.login = nil, func(rw http.ResponseWriter, r *http.Request) { respond(rw, 503, ``) }
	})
	refund("6", "operation-6", 100).want(t, 502, "not-sent", "login-unreachable")
	expect("a login that failed", 800, 5)
	d.change(func() { d.login = nil })
	refund("6", "operation-6", 201).want(t, 403, "refused", "daily-limit")
	refund("6", "operation-6", 200).want(t, 200, "answered", "")
	expect("up to the limit", 1000, 6)
}

// Two operations that return money take from one total, and whoever joins them does not make Posel forget what was sent.
func TestSharedDailyTotal(t *testing.T) {
	t.Run("in a file", func(t *testing.T) { sharedDailyTotal(t, options{}) })
	t.Run("in a table", func(t *testing.T) {
		state, env, _ := table(t)
		sharedDailyTotal(t, options{state: state, env: env})
	})
}

func sharedDailyTotal(t *testing.T, o options) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.controller(o)
	spec := func(total string) string {
		daily := "    daily: {amount: totalPrice.amount, max: 1000, once: [X-Posel-Operation], by: [totalPrice.currency], timeZone: Europe/Prague" + total + "}\n"
		return w.orderSpec("", daily) + `  return:
    principal: web
    upstream: orders
    method: POST
    path: "/orders/{id}/returns"
    fields: {items: {emptyArray: true}, totalPrice.amount: {min: 1, max: 1000}, totalPrice.currency: {in: [CZK, EUR]}}
` + daily
	}
	send := func(what, operation, items string, amount int, currency string) answer {
		return p.call(ask{method: "POST", host: orderHost, uri: "/orders/1/" + what, header: map[string]string{"X-Posel-Operation": operation},
			body: fmt.Sprintf(`{"items":%s,"totalPrice":{"amount":%d,"currency":"%s"}}`, items, amount, currency)})
	}
	p.apply(spec(""), 0)
	send("refunds", "operation-1", "[]", 700, "CZK").want(t, 200, "answered", "")
	send("returns", "operation-1", "[]", 700, "CZK").want(t, 200, "answered", "")

	shared := spec(", total: money-back")
	if plan := p.ok("deployer", "plan", "-f", w.file("shared.yaml", shared)); strings.Count(plan, "[counts in another total from now on]") != 2 {
		t.Errorf("the plan does not say it:\n%s", plan)
	}
	p.apply(shared, 1)
	send("refunds", "operation-1", "[]", 700, "CZK").want(t, 409, "maybe-sent", "already-sent")
	send("returns", "operation-1", "[]", 700, "CZK").want(t, 409, "maybe-sent", "already-sent")

	d.change(func() { d.operation = func(rw http.ResponseWriter, r *http.Request) { respond(rw, 422, `{}`) } })
	send("returns", "operation-2", "[]", 1000, "CZK").want(t, 422, "answered", "")
	d.change(func() { d.operation = nil })
	for _, items := range []string{`{}`, `null`, `""`, `0`, `[1]`, `[[]]`} {
		send("returns", "operation-3", items, 1, "CZK").want(t, 403, "refused", "field-refused")
	}
	results := make(chan answer, 40)
	for i := range 40 {
		go func() {
			results <- send([]string{"refunds", "returns"}[i%2], fmt.Sprintf("operation-1%02d", i), "[]", 100, "CZK")
		}()
	}
	passed := 0
	for range 40 {
		if r := <-results; r.result == "answered" {
			passed++
		} else if r.reason != "daily-limit" {
			t.Errorf("got %s", r)
		}
	}
	if passed != 10 {
		t.Errorf("%d operations of 100 passed a limit of 1000", passed)
	}
	send("refunds", "operation-4", "[]", 1000, "EUR").want(t, 200, "answered", "")
	send("returns", "operation-4", "[]", 1, "EUR").want(t, 403, "refused", "daily-limit")
	for _, g := range p.integrations().of(t, "orders").Grants[1:] {
		if g.Daily == nil || len(g.Daily.Totals) != 2 || g.Daily.Totals[0].Taken != 1000 || g.Daily.Totals[1].Taken != 1000 {
			t.Errorf("%s shows %+v", g.Name, g.Daily)
		}
	}
}

// A password the vendor refused is not tried by every call, which could lock the account. A new one is, at once.
func TestRefusedLoginIsRemembered(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.controller(options{})
	p.apply(w.orderSpec("", ""), 0)
	get := func() answer { return p.get(orderHost, "/orders/1") }
	d.change(func() { d.password = unique("password") })
	for range 5 {
		get().want(t, 502, "not-sent", "login-refused")
	}
	d.expect(t, "a changed password", 1, 0)
	d.rotate()
	p.ok("operator", "refresh", "orders")
	get().want(t, 200, "answered", "")
	d.change(func() {
		d.token = ""
		d.login = func(rw http.ResponseWriter, r *http.Request) { respond(rw, 503, `{}`) }
	})
	get().want(t, 401, "answered", "")
	for range 2 {
		get().want(t, 502, "not-sent", "login-unreachable")
	}
	d.expect(t, "a login that failed says nothing about the password", 4, 2)
	d.change(func() {
		d.login = func(rw http.ResponseWriter, r *http.Request) {
			d.token = unique("token")
			respond(rw, 201, `{"accessToken":"`+d.token+`","expiresIn":7200}`)
		}
	})
	get().want(t, 200, "answered", "")
}

// The vendor may repeat the token and the password in any answer to an operation.
func TestLoginEchoes(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	p := w.start(options{spec: w.orderSpec("", "")})
	escaped := func(s string) string {
		return strings.NewReplacer("+", `\u002B`, "/", `\u002f`, "=", `\u003D`).Replace(s)
	}
	for _, status := range []int{200, 302, 401, 500} {
		var token, password string
		d.change(func() {
			d.operation = func(rw http.ResponseWriter, r *http.Request) {
				token, password = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), d.password
				rw.Header().Set("Location", "https://"+orderHost+"/x?token="+url.QueryEscape(token))
				rw.Header().Set("X-Seen", token)
				respond(rw, status, `{"plain":["`+token+`","`+password+`"],"escaped":["Bearer `+escaped(token)+`","`+escaped(password)+`"]}`)
			}
		})
		a := p.get(orderHost, "/orders/1").want(t, status, "answered", "")
		var echo struct{ Plain, Escaped []string }
		if err := json.Unmarshal([]byte(a.body), &echo); err != nil || len(echo.Escaped) != 2 {
			t.Fatalf("%d: %v %s", status, err, a.body)
		}
		seen := strings.Join(append(echo.Plain, echo.Escaped...), " ")
		if token == "" || strings.Contains(seen, token) || strings.Contains(seen, password) || a.header.Get("Location")+a.header.Get("X-Seen") != "" {
			t.Errorf("%d: the application can read %s", status, seen)
		}
	}
}

// The mask reads UTF-8 only. A credential in another encoding must not pass, whatever the answer says about itself.
func TestLoginEchoesInAnotherEncoding(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	d.password += "á"
	w.bundle("orders", map[string]string{"password": d.password})
	p := w.start(options{spec: strings.Replace(w.orderSpec("", ""), "    body: {module: json}\n", "    body: {module: json}\n    answerTypes: [application/xml]\n", 1)})
	wide := func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") + "\x00" }
	latin := func(s string) string { return strings.ReplaceAll(s, "á", "\xe1") }
	const first = `{"note":"příliš","rest":"`
	for name, c := range map[string]struct {
		kind    string
		starts  string
		encoded func(token, password string) string
	}{
		"UTF-16 with a mark":     {"application/xml", "", func(token, _ string) string { return "\xff\xfe" + wide("<e>"+token+"</e>") }},
		"a declaration in XML":   {"application/xml", "", func(_, p string) string { return latin(`<?xml version="1.0" encoding="ISO-8859-1"?><e>` + p + `</e>`) }},
		"UTF-16 without a word":  {"application/json", "", func(token, _ string) string { return wide(`{"e":"` + token + `"}`) }},
		"a charset of one byte":  {"application/json; charset=iso-8859-1", "", func(_, p string) string { return `{"e":"` + p + `"}` }},
		"a charset with a star":  {"application/json; charset=utf-16; charset*=us-ascii''utf-8", "", func(_, p string) string { return `{"e":"` + p + `"}` }},
		"two charsets":           {"application/json; charset=utf-8; charset=utf-16", "", func(_, p string) string { return `{"e":"` + p + `"}` }},
		"UTF-16 after the start": {"application/json", first, func(token, _ string) string { return wide(token) + `"}` }},
		"one byte after it":      {"application/json", first, func(_, p string) string { return latin(p) + `"}` }},
		"a long number after it": {"application/json", first, func(token, _ string) string { return longNumber(token) + `"}` }},
	} {
		d.change(func() {
			d.operation = func(rw http.ResponseWriter, r *http.Request) {
				rw.Header().Set("Content-Type", c.kind)
				_, _ = io.WriteString(rw, c.starts)
				if c.starts != "" {
					_ = http.NewResponseController(rw).Flush()
					time.Sleep(50 * time.Millisecond)
				}
				_, _ = io.WriteString(rw, c.encoded(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), d.password))
			}
		})
		a := p.get(orderHost, "/orders/1")
		if c.starts == "" {
			a.want(t, 200, "answered", "answer-withheld")
		}
		if a.status != 200 || a.result != "answered" || (a.err != nil) != (c.starts != "") || a.body != c.starts {
			t.Errorf("%s: got %s", name, a)
		}
	}
	eventually(t, "the log tells of every broken answer", func() bool { return strings.Count(p.log.String(), `"reason":"answer-broken"`) == 3 })
}

// longNumber writes the first character as a number that HTML understands and the mask does not read to its end.
func longNumber(s string) string { return fmt.Sprintf("&#%050d;", s[0]) + s[1:] }

// A stop is confirmed only when no password is on its way either.
func TestStopEndsTheLogin(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	began, ended := make(chan struct{}), make(chan struct{})
	d.login = func(_ http.ResponseWriter, r *http.Request) {
		close(began)
		<-r.Context().Done()
		close(ended)
		panic(http.ErrAbortHandler)
	}
	p := w.controller(options{})
	p.apply(w.orderSpec("", ""), 0)
	waiting := make(chan answer, 2)
	for range 2 {
		go func() { waiting <- p.get(orderHost, "/orders/1") }()
	}
	<-began
	p.ok("operator", "pause", "--upstream", "orders", "--reason", "incident")
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Error("the login goes on after the stop")
	}
	for range 2 {
		(<-waiting).want(t, 502, "not-sent", "suspended")
	}
}

// What the login took must not cost an operation its outcome.
func TestSlowLoginSendsNoOperation(t *testing.T) {
	w := newWorld(t)
	d := w.orderDesk()
	d.login = func(rw http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		d.token = unique("token")
		respond(rw, 200, `{"accessToken":"`+d.token+`","expiresIn":7200}`)
	}
	p := w.start(options{spec: strings.Replace(w.orderSpec("", ""), "    body: {module: json}\n", "    body: {module: json}\n    answerTimeout: 2s\n", 1)})
	refund := func() answer {
		return p.post(orderHost, "/orders/1/refunds", `{"items":[],"totalPrice":{"amount":1,"currency":"CZK"}}`)
	}
	refund().want(t, 502, "not-sent", "timeout")
	d.expect(t, "too late for the refund", 1, 0)
	refund().want(t, 200, "answered", "")
	d.expect(t, "with the token from before", 1, 1)
}

func TestLoginSpec(t *testing.T) {
	w := newWorld(t)
	w.orderDesk()
	p := w.controller(options{})
	limited := func(daily string) string { return w.orderSpec("", "    daily: {"+daily+"}\n") }
	p.ok("deployer", "validate", "-f", w.file("limited.yaml", limited("amount: totalPrice.amount, max: 9, once: [X-Posel-Operation]")))
	for name, daily := range map[string]string{
		"a total for each name": "amount: totalPrice.amount, max: 9, once: [X-Posel-Operation], by: [X-Posel-Operation]",
		"a name as an amount":   "amount: X-Posel-Operation, max: 9, once: [X-Posel-Operation]",
	} {
		if out, err := p.ctl("deployer", "validate", "-f", w.file("limited.yaml", limited(daily))); err == nil || !strings.Contains(out, "once only") {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	good := w.orderSpec("", "")
	p.ok("deployer", "validate", "-f", w.file("good.yaml", good))
	for name, c := range map[string]struct{ from, to, want string }{
		"a failure as a refusal": {"429]", "500]", "does not prove"},
		"a timeout as a refusal": {"429]", "408]", "does not prove"},
		"a success as a refusal": {"429]", "200]", "does not prove"},
		"plain login address":    {"https://orders.example.com/login", "http://orders.example.com/login", "https"},
		"a foreign login":        {"https://orders.example.com/login", "https://login.example.org/login", "allows"},
		"a literal password":     {"file://orders#password", "hunter2", "reference"},
		"no user name":           {`username: "file://orders-user", `, "", "reference"},
		"a negative lifetime":    {"tokenField", "lifetime: -1s, tokenField", "lifetime"},
	} {
		if !strings.Contains(good, c.from) {
			t.Fatalf("%s: nothing to replace", name)
		}
		p.fails(c.want, "deployer", "validate", "-f", w.file("bad.yaml", strings.Replace(good, c.from, c.to, 1)))
	}
}
