package e2e

import (
	"encoding/json"
	"strings"
	"testing"
)

const stated = `"stated": {"operation": "op-17", "operator": {"id": "u-1", "name": "Alice Example"}}`

// An application with the role stops a whole upstream for a person it names, and ends that stop alone. The audit keeps
// what is proven apart from what is stated, and each change is in the log for an alarm.
func TestSuspensionByApplication(t *testing.T) {
	w := newWorld(t)
	v := w.shop()
	callers := "identity: {module: token, issuer: " + issuer + ", audience: " + manageAudience + ", keys: " + w.path("jwks.json") + "}\ncallers: {'" + rolePage + "': [viewer, suspender]}\n"
	p := w.controller(options{more: callers})
	p.apply(w.shopSpec(10, ""), 0)
	token := w.identityToken(claims{"aud": manageAudience, "sub": rolePage})
	ask := func(want int, path, body string) string {
		t.Helper()
		status, answer := p.manageWith("POST", path, token, body, nil)
		if status != want {
			t.Fatalf("%s %s: %d %s, want %d", path, body, status, answer, want)
		}
		return answer
	}
	var made struct{ ID string }
	if err := json.Unmarshal([]byte(ask(200, "/v1/integrations/shop/suspend", `{"reason": "vendor outage", "for": "1h", `+stated+`}`)), &made); err != nil || made.ID == "" {
		t.Fatal(made, err)
	}
	p.get(shopHost, "/orders/1").refused(t, "suspended")
	if i := p.integrations().of(t, "shop"); i.State != "suspended" || len(i.Suspensions) != 1 || i.Suspensions[0].By != rolePage || i.Suspensions[0].Stated == nil || i.Suspensions[0].Stated.Operator.Name != "Alice Example" {
		t.Errorf("%+v", i)
	}

	// A person's stop holds against the application. A person can end the application's.
	person := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident"))
	ask(403, "/v1/suspensions/"+person+"/resume", "{"+stated+"}")
	ask(200, "/v1/suspensions/"+made.ID+"/resume", "{"+stated+"}")
	ask(404, "/v1/suspensions/"+made.ID+"/resume", "{"+stated+"}")
	p.get(shopHost, "/orders/1").refused(t, "suspended")
	if i := p.integrations().of(t, "shop"); len(i.Suspensions) != 1 || i.Suspensions[0].Stated != nil {
		t.Errorf("%+v", i)
	}
	p.ok("operator", "resume", person)
	p.get(shopHost, "/orders/1").want(t, 200, "answered", "")
	v.expect(t, 1)

	// The role opens nothing else.
	for _, path := range []string{"/v1/suspensions", "/v1/refresh", "/v1/apply"} {
		ask(403, path, "{}")
	}
	if status, answer := p.manageWith("DELETE", "/v1/suspensions/"+made.ID, token, "", nil); status != 403 {
		t.Errorf("%d %s", status, answer)
	}

	audit := p.ok("auditor", "audit")
	if strings.Count(audit, `"name": "Alice Example"`) != 3 || strings.Count(audit, `"operation": "op-17"`) != 3 {
		t.Errorf("the audit:\n%s", audit)
	}
	changes := func() (out []string) {
		for line := range strings.SplitSeq(p.log.String(), "\n") {
			if strings.Contains(line, `"msg":"an application changed a suspension"`) {
				out = append(out, line)
			}
		}
		return out
	}
	eventually(t, "both changes are in the log", func() bool { return len(changes()) == 2 })
	for n, action := range []string{"suspend", "resume"} {
		line := changes()[n]
		if !strings.Contains(line, `"action":"`+action+`"`) || !strings.Contains(line, `"suspension":"`+made.ID+`"`) || !strings.Contains(line, `"actor":"`+rolePage+`"`) || strings.Contains(line, "Alice") || strings.Contains(line, "outage") {
			t.Error(line)
		}
	}

	// It holds over a restart, also when the application may no longer change it.
	ask(200, "/v1/integrations/shop/suspend", `{"reason": "vendor outage", "for": "1h", `+stated+`}`)
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage, more: strings.Replace(callers, ", suspender", "", 1)})
	p.get(shopHost, "/orders/1").refused(t, "suspended")
}
