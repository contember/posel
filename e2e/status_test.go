package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type seenIntegration struct {
	Upstream, Origin, State, Credentials string
	Suspensions                          []struct {
		Kind, Target, Reason, By string
		Stated                   *struct{ Operator struct{ Name string } }
	}
	Calls struct {
		Since                                               time.Time
		Answered, VendorErrors, Refused, NotSent, MaybeSent int
		LastAnswered                                        *time.Time
		LastFailure                                         *struct{ Result, Reason, Call string }
	}
	Grants []struct {
		Name, Principal string
		Suspended       bool
		Daily           *struct {
			Day    string
			Max    int64
			Totals []struct {
				By    map[string]string
				Taken int64
			}
			Unknown  int
			Previous struct {
				Day     string
				Unknown int
			}
		}
	}
}

type seen struct {
	Revision  int
	Instances []struct {
		Binary   string
		Revision int
		Seen     time.Time
	}
	Integrations []seenIntegration
}

func (p *posel) integrations() (out seen) {
	p.w.t.Helper()
	if err := json.Unmarshal([]byte(p.ok("viewer", "integrations")), &out); err != nil {
		p.w.t.Fatal(err)
	}
	return out
}

func (s seen) of(t *testing.T, upstream string) seenIntegration {
	t.Helper()
	for _, i := range s.Integrations {
		if i.Upstream == upstream {
			return i
		}
	}
	t.Fatalf("no %s in %+v", upstream, s)
	return seenIntegration{}
}

// The page of an application shows what really happened: calls, a stop, the day's total and a secret that is gone.
func TestIntegrations(t *testing.T) {
	w := newWorld(t)
	_, how := w.gateway()
	p := w.controller(options{secrets: "{refresh: 200ms, maxStaleness: 3s}"})
	p.apply(w.cardSpec(daily), 0)
	if i := p.integrations().of(t, "cards"); i.State != "open" || i.Credentials != "ok" || i.Calls.Answered != 0 || i.Calls.LastFailure != nil || i.Grants[1].Daily == nil || len(i.Grants[1].Daily.Totals) != 0 {
		t.Errorf("before the first call: %+v", i)
	}
	p.soap(refundXML(message(1), "300")).want(t, 200, "answered", "")
	how.Store("closed")
	broken := p.soap(refundXML(message(2), "50"))
	how.Store("ok")
	p.soap(refundXML(message(3), "9999")).refused(t, "daily-limit")
	var i seenIntegration
	// One reading of the day serves for 5 seconds.
	eventually(t, "the day is read again", func() bool {
		i = p.integrations().of(t, "cards")
		return i.Grants[1].Daily.Unknown == 1
	})
	if c := i.Calls; c.Answered != 1 || c.MaybeSent != 1 || c.Refused != 1 || c.NotSent != 0 || c.LastAnswered == nil || time.Since(c.Since) > time.Minute || broken.result != "maybe-sent" {
		t.Errorf("%+v after %s", c, broken)
	}
	if f := i.Calls.LastFailure; f == nil || f.Result != "refused" || f.Reason != "daily-limit" || len(f.Call) < 16 {
		t.Errorf("last failure %+v", f)
	}
	refund := i.Grants[1]
	if d := refund.Daily; refund.Name != "refund" || d.Max != 1000 || d.Previous.Unknown != 0 || d.Previous.Day >= d.Day || len(d.Totals) != 1 || d.Totals[0].Taken != 350 || d.Totals[0].By["merchantNumber"] != "MERCHANT-A" {
		t.Errorf("%s: %+v", refund.Name, d)
	}

	p.ok("operator", "pause", "--grant", "refund", "--reason", "incident")
	i = p.integrations().of(t, "cards")
	if i.State != "partly-suspended" || len(i.Suspensions) != 1 || i.Suspensions[0].By != people+"operator" || i.Grants[0].Suspended || !i.Grants[1].Suspended {
		t.Errorf("%+v", i)
	}
	w.outage("cards")
	eventually(t, "the secret is stale", func() bool { return p.integrations().of(t, "cards").Credentials == "stale" })
	eventually(t, "the secret is missing", func() bool { return p.integrations().of(t, "cards").Credentials == "missing" })
	w.outageEnds("cards")
	eventually(t, "the secret is back", func() bool { return p.integrations().of(t, "cards").Credentials == "ok" })
}

const (
	manageAudience = "posel-manage"
	rolePage       = "arn:aws:iam::123456789012:role/app-page"
)

// manageWith asks the management port as an application does.
func (p *posel) manageWith(method, path, token, body string, cert *tls.Certificate) (int, string) {
	pool := x509.NewCertPool()
	pool.AddCert(p.w.servers.cert)
	config := &tls.Config{RootCAs: pool, ServerName: "localhost"}
	if cert != nil {
		// Go would leave out one that the server does not ask for.
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	}
	req := must(http.NewRequest(method, "https://"+p.manage+path, strings.NewReader(body)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	answer := string(must(io.ReadAll(res.Body)))
	p.w.saw(answer)
	return res.StatusCode, answer
}

// An application reads the state with a token made for this port. It changes nothing, and a token for calls or of
// somebody else opens nothing.
func TestManagementByToken(t *testing.T) {
	w := newWorld(t)
	w.shop()
	page := "identity: {module: token, issuer: " + issuer + ", audience: " + manageAudience + ", keys: " + w.path("jwks.json") + "}\ncallers: {'" + rolePage + "': [viewer]}\n"
	p := w.controller(options{more: page})
	p.apply(w.shopSpec(10, ""), 0)
	ask := func(method, path, token string, cert *tls.Certificate) (int, string) {
		return p.manageWith(method, path, token, "{}", cert)
	}
	good := w.identityToken(claims{"aud": manageAudience, "sub": rolePage})
	viewer := w.admins.issue(time.Hour, people+"viewer").pair()
	stranger := newAuthority("others").issue(time.Hour, people+"viewer").pair()
	const read = "/v1/integrations"
	for name, c := range map[string]struct {
		method, path, token string
		cert                *tls.Certificate
		want                int
	}{
		"the page":                    {"GET", read, good, nil, 200},
		"a person":                    {"GET", read, "", &viewer, 200},
		"nobody":                      {"GET", read, "", nil, 401},
		"both":                        {"GET", read, good, &viewer, 401},
		"a token for calls":           {"GET", read, w.identityToken(claims{"sub": rolePage}), nil, 401},
		"somebody else":               {"GET", read, w.identityToken(claims{"aud": manageAudience}), nil, 401},
		"expired":                     {"GET", read, w.identityToken(claims{"aud": manageAudience, "sub": rolePage, "exp": time.Now().Add(-time.Minute).Unix()}), nil, 401},
		"a certificate of another CA": {"GET", read, good, &stranger, 0},
		"a stop":                      {"POST", "/v1/suspensions", good, nil, 403},
		"a stop as a suspender":       {"POST", "/v1/integrations/shop/suspend", good, nil, 403},
		"a new spec":                  {"POST", "/v1/apply", good, nil, 403},
		"the audit":                   {"GET", "/v1/audit", good, nil, 403},
	} {
		if status, body := ask(c.method, c.path, c.token, c.cert); status != c.want || c.want == 200 && !strings.Contains(body, `"upstream":"shop"`) {
			t.Errorf("%s: %d %s, want %d", name, status, body, c.want)
		}
	}
	if audit := p.ok("auditor", "audit"); strings.Count(audit, rolePage) != 4 || strings.Contains(audit, roleWeb) {
		t.Errorf("the audit:\n%s", audit)
	}
	p.stop()

	for want, bad := range map[string]string{
		"only be a viewer":  strings.Replace(page, "[viewer]", "[viewer, operator]", 1),
		"empty subject":     strings.Replace(page, "'"+rolePage+"'", "''", 1),
		"belong together":   strings.SplitAfter(page, "\n")[0],
		"identity.tokenn":   strings.Replace(page, "module: token", "module: tokenn", 1),
		"audience and keys": strings.Replace(page, "audience: "+manageAudience+", ", "", 1),
	} {
		o := options{name: "bad", addr: "127.0.0.1:0", more: bad}
		w.managed(&o)
		if out, err := exec.Command(program, "check", "--config", w.bootstrap(&o)).CombinedOutput(); err == nil || !strings.Contains(string(out), want) {
			t.Errorf("want %q: %v %s", want, err, out)
		}
	}
	// Without the setting a token is not even heard: the connection needs a certificate.
	p = w.controller(options{name: "plain", state: "{file: '" + w.path("plain.db") + "'}"})
	if status, body := ask("GET", read, good, nil); status != 0 {
		t.Errorf("%d %s", status, body)
	}
}
