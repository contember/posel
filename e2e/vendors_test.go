package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// example reads a file of examples/ as it is; only the keys that verify identities are local.
func (w *world) example(name string) string {
	raw := string(must(os.ReadFile("../examples/" + name + ".yaml")))
	out := strings.Replace(raw, "https://issuer.example.com/jwks.json", w.path("jwks.json"), 1)
	if out == raw {
		w.t.Fatal("the example has no keys to replace")
	}
	return out
}

func basic(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

func (a answer) refusedAny(t *testing.T, what string) {
	t.Helper()
	if a.err != nil || a.result != "refused" {
		t.Errorf("%s: %s", what, a)
	}
}

func ok(rw http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	respond(rw, 200, `{"ok":true}`)
}

func form(p *posel, host, uri, body string) answer {
	return p.call(ask{method: "POST", host: host, uri: uri, body: body, header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
}

func (p *posel) put(host, uri, body string) answer {
	return p.call(ask{method: "PUT", host: host, uri: uri, body: body})
}

func TestExampleTwoCredentials(t *testing.T) {
	w := newWorld(t)
	key, password := unique("key"), unique("password")
	w.bundle("shop", map[string]string{"key": key, "password": password})
	v := w.vendor("shop.example.com", ok)
	p := w.start(options{spec: w.example("two-credentials")})
	p.get("shop.example.com", "/api/orders?state=new&state=paid&page=2").want(t, 200, "answered", "")
	p.put("shop.example.com", "/api/orders/A-1/status", `{"status":"shipped"}`).want(t, 200, "answered", "")
	for _, r := range v.expect(t, 2) {
		if r.Header.Get("X-Api-Key") != key || r.Header.Get("Authorization") != basic("staging", password) {
			t.Fatalf("got %v", r.Header)
		}
	}
	p.put("shop.example.com", "/api/orders/A-1/status", `{"status":"cancelled"}`).refused(t, "field-refused")
	p.call(ask{method: "DELETE", host: "shop.example.com", uri: "/api/orders/A-1"}).refused(t, "no-grant")
	v.expect(t, 2)
}

func TestExampleRawAuthorization(t *testing.T) {
	w := newWorld(t)
	key := w.secret("tickets", unique("key"))
	v := w.vendor("tickets.example.com", ok)
	p := w.start(options{spec: w.example("raw-authorization")})
	p.get("tickets.example.com", "/v2/tickets/5").want(t, 200, "answered", "")
	p.call(ask{method: "PATCH", host: "tickets.example.com", uri: "/v2/tickets/5", body: `{"state":2}`}).want(t, 200, "answered", "")
	file := "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pdf\"\r\n\r\n%PDF\r\n--b--\r\n"
	p.call(ask{method: "POST", host: "tickets.example.com", uri: "/v2/files", body: file, header: map[string]string{"Content-Type": "multipart/form-data; boundary=b"}}).want(t, 200, "answered", "")
	got := v.expect(t, 3)
	if got[0].Header.Get("Authorization") != key || got[2].Body != file || got[2].Header.Get("Content-Type") != "multipart/form-data; boundary=b" {
		t.Fatalf("got %+v", got)
	}
	p.call(ask{method: "PATCH", host: "tickets.example.com", uri: "/v2/tickets/5", body: `{"refund_amount":100}`}).refused(t, "field-refused")
	v.expect(t, 3)
}

func TestExampleMailBearer(t *testing.T) {
	w := newWorld(t)
	key := w.secret("mail", unique("key"))
	v := w.vendor("mail.example.com", ok)
	p := w.start(options{spec: w.example("mail-bearer")})
	mail := func(to, file string) string {
		return fmt.Sprintf(`{"from":"Shop <info@example.com>","to":[%q],"subject":"s","html":"<p>","attachments":[{"filename":"a","content":%q}]}`, to, file)
	}
	large := strings.Repeat("QUJD", 500_000)
	p.call(ask{method: "POST", host: "mail.example.com", uri: "/emails", body: mail("a@example.com", large), header: map[string]string{"Idempotency-Key": "k"}}).want(t, 200, "answered", "")
	got := v.expect(t, 1)[0]
	if got.Header.Get("Authorization") != "Bearer "+key || got.Header.Get("Idempotency-Key") != "k" {
		t.Fatalf("got %v", got.Header)
	}
	p.post("mail.example.com", "/emails", mail("a@example.org", "")).refused(t, "field-refused")
	p.post("mail.example.com", "/emails", strings.Replace(mail("a@example.com", ""), `"subject"`, `"bcc":["x@example.org"],"subject"`, 1)).refused(t, "field-refused")
	v.expect(t, 1)
}

func TestExampleMailHeader(t *testing.T) {
	w := newWorld(t)
	key := w.secret("mail", unique("key"))
	v := w.vendor("mail.example.com", ok)
	p := w.start(options{spec: w.example("mail-header")})
	p.post("mail.example.com", "/email", `{"From":"info@example.com","To":"a@example.org","Subject":"s","HtmlBody":"b","MessageStream":"outbound"}`).want(t, 200, "answered", "")
	p.get("mail.example.com", "/message-streams/outbound/suppressions/dump").want(t, 200, "answered", "")
	if got := v.expect(t, 2)[0]; got.Header.Get("X-Server-Token") != key {
		t.Fatalf("got %v", got.Header)
	}
	p.post("mail.example.com", "/email", `{"From":"boss@example.com","To":"a@example.org","Subject":"s","HtmlBody":"b","MessageStream":"outbound"}`).refused(t, "field-refused")
}

func TestExampleServiceAccountSQL(t *testing.T) {
	w := newWorld(t)
	key := rsaKey()
	w.bundle("warehouse", map[string]string{"private_key": pkcs8(key)})
	var exchanges atomic.Int32
	access := unique("access")
	w.never(access)
	w.vendor("oauth2.googleapis.example.com", func(rw http.ResponseWriter, r *http.Request) {
		values := must(url.ParseQuery(body(r)))
		token, err := jwt.ParseSigned(values.Get("assertion"), []jose.SignatureAlgorithm{jose.RS256})
		var c map[string]any
		if err != nil || token.Claims(key.Public(), &c) != nil || values.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" ||
			c["iss"] != "reader@project.iam.gserviceaccount.example.com" || c["scope"] != "https://www.googleapis.com/auth/bigquery.readonly" || c["aud"] != "https://oauth2.googleapis.example.com/token" {
			respond(rw, 400, `{"error":"invalid_grant"}`)
			return
		}
		exchanges.Add(1)
		respond(rw, 200, `{"access_token":"`+access+`","expires_in":3599,"token_type":"Bearer"}`)
	})
	host := "bigquery.googleapis.example.com"
	v := w.vendor(host, ok)
	p := w.start(options{spec: w.example("service-account-sql")})
	sql := func(query string) string {
		return fmt.Sprintf(`{"query":%q,"useLegacySql":false,"maximumBytesBilled":"1000000000","queryParameters":[{"name":"since","parameterType":{"type":"DATE"},"parameterValue":{"value":"2026-01-01"}}]}`, query)
	}
	const known = "SELECT code FROM shop.coupons WHERE day >= @since"
	const uri = "/bigquery/v2/projects/shop-data/queries"
	p.post(host, uri, sql(known)).want(t, 200, "answered", "")
	p.get(host, uri+"/job_1?pageToken=abc").want(t, 200, "answered", "")
	if got := v.expect(t, 2)[0]; got.Header.Get("Authorization") != "Bearer "+access || exchanges.Load() != 1 {
		t.Fatalf("got %v, %d exchanges", got.Header, exchanges.Load())
	}
	for _, q := range []string{"SELECT * FROM shop.customers", known + "; DROP TABLE shop.coupons", strings.ToLower(known)} {
		p.post(host, uri, sql(q)).refused(t, "field-refused")
	}
	p.post(host, uri, strings.Replace(sql(known), "1000000000", "9000000000", 1)).refused(t, "field-refused")
	p.post(host, "/bigquery/v2/projects/other/queries", sql(known)).refused(t, "no-grant")
	v.expect(t, 2)
}

func TestExampleModelGateway(t *testing.T) {
	w := newWorld(t)
	key := w.secret("models", unique("key"))
	v := w.vendor("models.example.com", ok)
	p := w.start(options{spec: w.example("model-gateway")})
	ask := func(model string, tokens int) answer {
		return p.post("models.example.com", "/api/v1/chat/completions", fmt.Sprintf(`{"model":%q,"max_tokens":%d,"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`, model, tokens))
	}
	ask("vendor/small", 2000).want(t, 200, "answered", "")
	if got := v.expect(t, 1)[0]; got.Header.Get("Authorization") != "Bearer "+key {
		t.Fatalf("got %v", got.Header)
	}
	ask("vendor/large", 10).refused(t, "field-refused")
	ask("vendor/small", 2001).refused(t, "field-refused")
	p.post("models.example.com", "/api/v1/chat/completions", `{"model":"vendor/small","messages":[]}`).refused(t, "field-refused") // no limit given
}

func TestExampleTwilio(t *testing.T) {
	w := newWorld(t)
	key := w.secret("twilio", unique("key-secret-long-enough"))
	host := "api.twilio.example.com"
	v := w.vendor(host, ok)
	p := w.start(options{spec: w.example("twilio")})
	const uri = "/2010-04-01/Accounts/AC00000000000000000000000000000000/Calls/CA0123456789abcdef0123456789abcdef.json"
	form(p, host, uri, "Url=https%3A%2F%2Fapp.example.com%2Fvoice%2Ftransfer&Method=POST").want(t, 200, "answered", "")
	if got := v.expect(t, 1)[0]; got.Header.Get("Authorization") != basic("SK00000000000000000000000000000000", key) || !strings.HasPrefix(got.Body, "Url=") {
		t.Fatalf("got %+v", got)
	}
	for _, body := range []string{"Url=https%3A%2F%2Fevil.example.org%2F&Method=POST", "Url=https%3A%2F%2Fapp.example.com%2Fvoice%2Fa&Url=https%3A%2F%2Fevil.example.org&Method=POST", "Url=https%3A%2F%2Fapp.example.com%2Fvoice%2Fa&Method=POST&Twiml=x"} {
		form(p, host, uri, body).refusedAny(t, body)
	}
	v.expect(t, 1)

	const tokens = "voice-tokens.posel.example.com"
	a := p.post(tokens, "/", `{"identity":"agent-7","direction":"outgoing"}`).want(t, 200, "answered", "")
	var out struct{ Token, ExpiresAt string }
	if err := json.Unmarshal([]byte(a.body), &out); err != nil {
		t.Fatal(err)
	}
	parsed := must(jwt.ParseSigned(out.Token, []jose.SignatureAlgorithm{jose.HS256}))
	var c struct {
		Issuer  string `json:"iss"`
		Account string `json:"sub"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
		Grants  any    `json:"grants"`
	}
	if err := parsed.Claims([]byte(key), &c); err != nil {
		t.Fatal(err)
	}
	extra := parsed.Headers[0].ExtraHeaders
	grants := string(must(json.Marshal(c.Grants)))
	if c.Issuer != "SK00000000000000000000000000000000" || c.Account != "AC00000000000000000000000000000000" || c.Expires-c.Issued != 600 || extra["cty"] != "twilio-fpa;v=1" || extra["twr"] != "ie1" ||
		grants != `{"identity":"agent-7","voice":{"outgoing":{"application_sid":"AP00000000000000000000000000000000"}}}` {
		t.Fatalf("got %+v %v", c, extra)
	}
	p.post(tokens, "/", `{"identity":"admin","direction":"outgoing"}`).refused(t, "field-refused")
}

func TestExampleVoiceAgent(t *testing.T) {
	w := newWorld(t)
	key := w.secret("voice", unique("key"))
	v := w.vendor("voice.example.com", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(rw, `<Response><Connect/></Response>`)
	})
	p := w.start(options{spec: w.example("voice-agent")})
	a := p.post("voice.example.com", "/v1/convai/register-call", `{"agent_id":"agent-1","from_number":"+1","to_number":"+2","conversation_initiation_client_data":{"dynamic_variables":{"a":"b"}}}`).want(t, 200, "answered", "")
	if a.body != `<Response><Connect/></Response>` || v.expect(t, 1)[0].Header.Get("Xi-Api-Key") != key {
		t.Fatalf("got %s", a)
	}
	p.post("voice.example.com", "/v1/convai/register-call", `{"agent_id":"agent-2","from_number":"+1","to_number":"+2"}`).refused(t, "field-refused")
}

func hexHMAC(key, text string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(text))
	return hex.EncodeToString(m.Sum(nil))
}

func TestExampleMetaGraph(t *testing.T) {
	w := newWorld(t)
	system, secret, page := unique("system"), unique("app-secret"), unique("page")
	w.bundle("meta", map[string]string{"token": system, "appSecret": secret})
	w.never(page)
	host := "graph.facebook.example.com"
	types := map[string]string{"3001": "comment", "4001": "post"}
	v := w.vendor(host, func(rw http.ResponseWriter, r *http.Request) {
		use := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		q := r.URL.Query()
		if use == "1000|"+secret {
			respond(rw, 200, `{"data":[]}`)
			return
		}
		if (use != system && use != page) || q.Get("appsecret_proof") != hexHMAC(secret, use) {
			respond(rw, 400, `{"error":{"type":"OAuthException","code":190}}`)
			return
		}
		id := strings.Split(r.URL.Path, "/")[2]
		switch {
		case q.Get("fields") == "access_token":
			if id != "2001" || use != system {
				respond(rw, 400, `{"error":{"code":100}}`)
				return
			}
			respond(rw, 200, fmt.Sprintf(`{"access_token":%q,"id":"2001"}`, page))
		case q.Get("metadata") == "1":
			rw.Header().Set("X-Debug", use)
			rw.WriteHeader(http.StatusEarlyHints)
			rw.Header().Del("X-Debug")
			respond(rw, 200, fmt.Sprintf(`{"id":%q,"metadata":{"type":%q}}`, id, types[id]))
		case strings.HasSuffix(r.URL.Path, "/accounts"):
			respond(rw, 200, fmt.Sprintf(`{"data":[{"id":"2001","access_token":%q,"name":"Shop"}]}`, page))
		default:
			respond(rw, 200, fmt.Sprintf(`{"data":[{"id":"3001"}],"paging":{"cursors":{"after":"c"},"next":"https://%s%s?access_token=%s&after=c"}}`, host, r.URL.Path, url.QueryEscape(use)))
		}
	})
	p := w.start(options{spec: w.example("meta-graph")})
	as := func(subject, method, uri, body string) answer {
		return p.call(ask{method: method, host: host, uri: uri, body: body, header: map[string]string{"X-Posel-Subject": subject}})
	}
	last := func() received { got := v.requests(); return got[len(got)-1] }

	a := as("2001", "GET", "/v23.0/4001/comments?fields=id%2Cmessage%2Cfrom", "").want(t, 200, "answered", "")
	if !strings.Contains(a.body, "after=c") || strings.Contains(a.body, "access_token") || last().Header.Get("Authorization") != "Bearer "+page {
		t.Fatalf("got %s", a)
	}
	if a := p.get(host, "/v23.0/me/accounts?fields=id%2Cname%2Caccess_token"); a.reason != "query-refused" {
		t.Fatalf("got %s", a)
	}
	a = p.get(host, "/v23.0/me/accounts?fields=id%2Cname").want(t, 200, "answered", "")
	if !strings.Contains(a.body, "Shop") || strings.Contains(a.body, "access_token") {
		t.Fatalf("got %s", a)
	}

	as("2001", "DELETE", "/v23.0/3001", "").want(t, 200, "answered", "")
	as("2001", "POST", "/v23.0/3001", `{"is_hidden":true}`).want(t, 200, "answered", "")
	n := 0
	for _, r := range v.requests() {
		if r.Method == "DELETE" {
			n++
		}
	}
	as("2001", "DELETE", "/v23.0/4001", "").refused(t, "object-type-refused") // a post, not a comment
	as("2001", "POST", "/v23.0/3001/likes", "").refused(t, "object-type-undeclared")
	as("9999", "DELETE", "/v23.0/3001", "").refused(t, "subject-refused")
	as("2001", "GET", "/v23.0/4001/comments?fields=id%2Cmessage%2Cfrom&method=delete", "").refused(t, "query-refused")
	as("app", "GET", "/v23.0/1000/subscriptions", "").want(t, 200, "answered", "")
	for _, r := range v.requests() {
		if r.Method == "DELETE" {
			n--
		}
	}
	if n != 0 {
		t.Fatal("a refused delete reached Graph")
	}
}

func TestExampleMailboxes(t *testing.T) {
	w := newWorld(t)
	clientSecret := unique("client-secret")
	w.bundle("google", map[string]string{"secret": clientSecret})
	w.secret("seal", base64.StdEncoding.EncodeToString([]byte(unique("seal")[:32])))
	refresh, access := map[string]string{}, map[string]string{}
	for _, m := range []string{"info@example.com", "sales@example.com"} {
		refresh[m], access[m] = unique("refresh"), unique("access")
		w.never(refresh[m])
		w.never(access[m])
	}
	google := rsaKey()
	var exchanges, revoked atomic.Int32
	w.vendor("oauth2.googleapis.example.com", func(rw http.ResponseWriter, r *http.Request) {
		q := must(url.ParseQuery(body(r)))
		if r.URL.Path == "/revoke" {
			revoked.Add(1)
			respond(rw, 200, `{}`)
			return
		}
		if q.Get("client_secret") != clientSecret || q.Get("client_id") != "client-1" {
			respond(rw, 401, `{"error":"invalid_client"}`)
			return
		}
		if q.Get("grant_type") == "authorization_code" {
			mailbox := strings.TrimPrefix(q.Get("code"), "code-")
			signer := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: google}, nil))
			id := must(jwt.Signed(signer).Claims(claims{"aud": "client-1", "email": mailbox, "email_verified": true}).Serialize())
			respond(rw, 200, fmt.Sprintf(`{"access_token":"x","expires_in":3599,"refresh_token":%q,"scope":"mail","id_token":%q}`, refresh[mailbox], id))
			return
		}
		for m, token := range refresh {
			if q.Get("refresh_token") == token {
				exchanges.Add(1)
				respond(rw, 200, fmt.Sprintf(`{"access_token":%q,"expires_in":3599}`, access[m]))
				return
			}
		}
		respond(rw, 400, `{"error":"invalid_grant"}`)
	})
	gmail := w.vendor("gmail.googleapis.example.com", ok)
	reviews := w.vendor("mybusiness.googleapis.example.com", ok)
	p := w.start(options{spec: w.example("mailboxes")})
	const connectHost = "google-connect.posel.example.com"
	connect := func(asked, consented string) answer {
		return p.call(ask{method: "POST", host: connectHost, uri: "/", body: `{"code":"code-` + consented + `","redirectUri":"https://app.example.com/callback","codeVerifier":"v"}`, header: map[string]string{"X-Posel-Subject": asked}})
	}
	sealed := map[string]string{}
	for m := range refresh {
		var out struct{ Credential string }
		if err := json.Unmarshal([]byte(connect(m, m).want(t, 200, "answered", "").body), &out); err != nil || out.Credential == "" {
			t.Fatal("no credential")
		}
		sealed[m] = out.Credential
	}
	connect("info@example.com", "sales@example.com").want(t, 504, "maybe-sent", "subject-mismatch")
	connect("boss@example.com", "boss@example.com").refused(t, "subject-refused")

	as := func(subject, credential, method, host, uri, body string) answer {
		return p.call(ask{method: method, host: host, uri: uri, body: body, header: map[string]string{"X-Posel-Subject": subject, "X-Posel-Credential": credential}})
	}
	for m := range refresh {
		for range 2 {
			as(m, sealed[m], "GET", "gmail.googleapis.example.com", "/gmail/v1/users/me/messages/1", "").want(t, 200, "answered", "")
		}
		got := gmail.requests()
		if r := got[len(got)-1]; r.Header.Get("Authorization") != "Bearer "+access[m] || r.Header.Get("X-Posel-Credential") != "" {
			t.Fatalf("%s: %v", m, r.Header)
		}
	}
	if exchanges.Load() != 2 {
		t.Fatalf("%d exchanges for two mailboxes", exchanges.Load())
	}
	n := len(gmail.requests())
	as("info@example.com", sealed["sales@example.com"], "GET", "gmail.googleapis.example.com", "/gmail/v1/users/me/messages/1", "").refused(t, "credential-invalid")
	as("info@example.com", "", "GET", "gmail.googleapis.example.com", "/gmail/v1/users/me/messages/1", "").refused(t, "credential-invalid")
	as("sales@example.com", sealed["sales@example.com"], "POST", "gmail.googleapis.example.com", "/upload/gmail/v1/users/me/messages/send?uploadType=media", "x").refused(t, "subject-refused")
	gmail.expect(t, n)
	req := p.request(ask{method: "POST", host: "gmail.googleapis.example.com", uri: "/upload/gmail/v1/users/me/messages/send?uploadType=media", reader: io.LimitReader(zeros{}, 20<<20),
		header: map[string]string{"X-Posel-Subject": "info@example.com", "X-Posel-Credential": sealed["info@example.com"], "Content-Type": "message/rfc822"}})
	req.ContentLength = 20 << 20
	res := must(p.client(nil).Do(req))
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}

	reply := "/v4/accounts/11/locations/22/reviews/r1/reply"
	as("info@example.com", sealed["info@example.com"], "PUT", "mybusiness.googleapis.example.com", reply, `{"comment":"Thanks"}`).want(t, 200, "answered", "")
	as("info@example.com", sealed["info@example.com"], "PUT", "mybusiness.googleapis.example.com", strings.Replace(reply, "/22/", "/44/", 1), `{"comment":"Thanks"}`).refused(t, "no-grant")
	reviews.expect(t, 1)

	as("info@example.com", sealed["info@example.com"], "DELETE", connectHost, "/", "").want(t, 200, "answered", "")
	if revoked.Load() != 1 {
		t.Fatal("not revoked")
	}
}

func TestExampleKeyInQuery(t *testing.T) {
	w := newWorld(t)
	key := w.secret("exports", unique("key"))
	v := w.vendor("exports.example.com", func(rw http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(rw, "<reviews/>") })
	p := w.start(options{spec: w.example("key-in-query")})
	const uri = "/direct/dotaznik/export-review.php"
	p.get("exports.example.com", uri+"?from=2026-01-01%2000%3A00%3A00").want(t, 200, "answered", "")
	p.get("exports.example.com", uri).want(t, 200, "answered", "")
	for _, r := range v.expect(t, 2) {
		if u := must(url.Parse(r.URI)); u.Query().Get("key") != key {
			t.Fatalf("got %s", r.URI)
		}
	}
	p.get("exports.example.com", uri+"?key=mine").refused(t, "query-refused")
}

func TestExampleRefreshToken(t *testing.T) {
	w := newWorld(t)
	key, access := w.secret("market", unique("refresh")), unique("access")
	w.never(access)
	v := w.vendor("market.example.com", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/user/token" {
			if q := must(url.ParseQuery(body(r))); q.Get("grant_type") != "refresh_token" || q.Get("refresh_token") != key {
				respond(rw, 401, `{}`)
				return
			}
			respond(rw, 200, `{"access_token":"`+access+`","expires_in":3600}`)
			return
		}
		respond(rw, map[bool]int{true: 200, false: 401}[r.Header.Get("Authorization") == "Bearer "+access], `{}`)
	})
	p := w.start(options{spec: w.example("refresh-token")})
	p.get("market.example.com", "/v1/reviews?offset=10").want(t, 200, "answered", "")
	p.put("market.example.com", "/v1/reviews/5/reaction", `{"text":"Thanks"}`).want(t, 200, "answered", "")
	v.expect(t, 3)
	p.put("market.example.com", "/v1/reviews/5/reaction", `{"text":"Thanks","delete":true}`).refused(t, "field-refused")
	// The token endpoint itself is not reachable for the application, although it is on the same host.
	form(p, "market.example.com", "/v1/user/token", "grant_type=refresh_token").refused(t, "no-grant")
}

func TestExampleERP(t *testing.T) {
	w := newWorld(t)
	key := w.secret("erp", unique("token"))
	v := w.vendor("erp.example.com", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			respond(rw, 555, `{"error":"locked"}`)
			return
		}
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Header().Set("Content-Length", "1048576")
		_, _ = io.Copy(rw, io.LimitReader(zeros{}, 1<<20))
	})
	w.addresses["erp.example.com:8443"] = v.Listener.Addr().String()
	p := w.start(options{spec: w.example("erp")})
	const host = "erp.example.com:8443"
	if a := p.get(host, "/api/items?shop=7").want(t, 200, "answered", ""); len(a.body) != 1<<20 || a.header.Get("Content-Length") != "1048576" {
		t.Fatalf("%d bytes, length %q", len(a.body), a.header.Get("Content-Length"))
	}
	order := func(shop int) string {
		return fmt.Sprintf(`{"shop":%d,"lines":[{"sku":"a","quantity":2},{"sku":"b","quantity":1}]}`, shop)
	}
	p.post(host, "/api/orders", order(7)).want(t, 555, "answered", "")
	got := v.expect(t, 2)
	if got[0].Header.Get("Token") != key || got[0].Host != host {
		t.Fatalf("got %+v", got[0])
	}
	p.get(host, "/api/items?shop=8").refused(t, "query-refused")
	p.get(host, "/api/items").refused(t, "query-refused")
	p.post(host, "/api/orders", order(8)).refused(t, "field-refused")
	p.get(host, "/api/users?shop=7").refused(t, "no-grant")
}

func TestExampleGraphQL(t *testing.T) {
	w := newWorld(t)
	key := w.secret("tracker", unique("key"))
	v := w.vendor("tracker.example.com", ok)
	p := w.start(options{spec: w.example("graphql")})
	const create = "mutation Create($input: IssueCreateInput!) { issueCreate(input: $input) { success } }"
	run := func(query, team string) answer {
		return p.post("tracker.example.com", "/graphql", fmt.Sprintf(`{"query":%q,"variables":{"input":{"teamId":%q,"title":"t"}}}`, query, team))
	}
	run(create, "team-1").want(t, 200, "answered", "")
	if got := v.expect(t, 1)[0]; got.Header.Get("Authorization") != key {
		t.Fatalf("got %v", got.Header)
	}
	run("mutation { issueDelete(id: 1) { success } }", "team-1").refused(t, "field-refused")
	run(create, "team-2").refused(t, "field-refused")
	p.post("tracker.example.com", "/graphql", `[{"query":"x"}]`).refusedAny(t, "a batch")
}

func TestExampleSignIn(t *testing.T) {
	w := newWorld(t)
	secret := w.secret("sign-in", unique("secret"))
	v := w.vendor("login.example.com", func(rw http.ResponseWriter, r *http.Request) {
		respond(rw, 200, `{"access_token":"for-the-app","id_token":"for-the-app-too","token_type":"Bearer"}`)
	})
	p := w.start(options{spec: w.example("sign-in")})
	const good = "grant_type=authorization_code&code=c1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&code_verifier=v"
	if a := form(p, "login.example.com", "/oauth2/token", good).want(t, 200, "answered", ""); !strings.Contains(a.body, "for-the-app-too") {
		t.Fatalf("got %s", a)
	}
	if got := v.expect(t, 1)[0]; got.Header.Get("Authorization") != basic("client-7", secret) || got.Body != good {
		t.Fatalf("got %+v", got)
	}
	form(p, "login.example.com", "/oauth2/token", "grant_type=client_credentials").refused(t, "field-refused")
	form(p, "login.example.com", "/oauth2/token", strings.Replace(good, "app.example", "evil.example", 1)).refused(t, "field-refused")
}

func TestExamplePayments(t *testing.T) {
	w := newWorld(t)
	key := w.secret("pay", unique("key"))
	v := w.vendor("pay.example.com", ok)
	p := w.start(options{spec: w.example("payments")})
	p.call(ask{method: "POST", host: "pay.example.com", uri: "/payments/p1/refunds", body: `{"amount":100000}`, header: map[string]string{"Idempotency-Key": "r-1"}}).want(t, 200, "answered", "")
	if got := v.expect(t, 1)[0]; got.Header.Get("Authorization") != "Bearer "+key || got.Header.Get("Idempotency-Key") != "r-1" {
		t.Fatalf("got %v", got.Header)
	}
	p.post("pay.example.com", "/payments/p1/refunds", `{"amount":100001}`).refused(t, "field-refused")
	p.post("pay.example.com", "/payments", `{"amount":5,"currency":"EUR","reference":"x"}`).refused(t, "field-refused")
}
