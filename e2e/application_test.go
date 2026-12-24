package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func stated(operation, operator string) string {
	return `"stated": {"operation": "` + operation + `", "operator": {"id": "u-` + operation + `", "name": "` + operator + `"}}`
}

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
	if err := json.Unmarshal([]byte(ask(200, "/v1/integrations/shop/suspend", `{"reason": "vendor outage", "for": "1h", `+stated("op-1", "Alice Example")+`}`)), &made); err != nil || made.ID == "" {
		t.Fatal(made, err)
	}
	p.get(shopHost, "/orders/1").refused(t, "suspended")
	if i := p.integrations().of(t, "shop"); i.State != "suspended" || len(i.Suspensions) != 1 || i.Suspensions[0].By != rolePage || i.Suspensions[0].Stated == nil || i.Suspensions[0].Stated.Operator.Name != "Alice Example" {
		t.Errorf("%+v", i)
	}

	// A person's stop holds against the application. A person can end the application's.
	person := strings.TrimSpace(p.ok("operator", "pause", "--upstream", "shop", "--reason", "incident"))
	ask(403, "/v1/suspensions/"+person+"/resume", "{"+stated("op-2", "Bob Example")+"}")
	ask(200, "/v1/suspensions/"+made.ID+"/resume", "{"+stated("op-3", "Carol Example")+"}")
	ask(404, "/v1/suspensions/"+made.ID+"/resume", "{"+stated("op-4", "Dan Example")+"}")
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

	var audit []struct {
		Actor, Action, Result string
		Stated                *struct {
			Operation string
			Operator  struct{ Name string }
		}
	}
	if err := json.Unmarshal([]byte(p.ok("auditor", "audit")), &audit); err != nil {
		t.Fatal(err)
	}
	var told []string
	for _, r := range audit {
		if r.Stated != nil {
			told = append(told, strings.Join([]string{r.Actor, r.Action, r.Result, r.Stated.Operation, r.Stated.Operator.Name}, "|"))
		}
	}
	if want := []string{rolePage + "|resume|ok|op-3|Carol Example", rolePage + "|resume|forbidden|op-2|Bob Example", rolePage + "|suspend|ok|op-1|Alice Example"}; !slices.Equal(told, want) {
		t.Errorf("the audit:\n%s", strings.Join(told, "\n"))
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
		if !strings.Contains(line, `"action":"`+action+`"`) || !strings.Contains(line, `"suspension":"`+made.ID+`"`) || !strings.Contains(line, `"actor":"`+rolePage+`"`) || !strings.Contains(line, `"expires":"20`) || strings.Contains(line, "Alice") || strings.Contains(line, "outage") {
			t.Error(line)
		}
	}

	// It holds over a restart, also when the application may no longer change it.
	ask(200, "/v1/integrations/shop/suspend", `{"reason": "vendor outage", "for": "1h", `+stated("op-5", "Alice Example")+`}`)
	p.stop()
	p = w.controller(options{addr: p.addr, manage: p.manage, more: strings.Replace(callers, ", suspender", "", 1)})
	p.get(shopHost, "/orders/1").refused(t, "suspended")
	p.stop()

	// Without its warnings nobody would learn of the changes.
	o := options{name: "silent", addr: "127.0.0.1:0", more: callers}
	w.managed(&o)
	path := w.bootstrap(&o)
	quiet := strings.Replace(string(must(os.ReadFile(path))), "logLevel: DEBUG", "logLevel: ERROR", 1)
	if err := os.WriteFile(path, []byte(quiet), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(program, "check", "--config", path).CombinedOutput(); err == nil || !strings.Contains(string(out), "logLevel must let warnings through") {
		t.Errorf("%v %s", err, out)
	}
}
