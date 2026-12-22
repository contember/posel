package manage

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

const twoShops = `
apiVersion: posel/v1
trust: {platform: {module: token, issuer: https://issuer.example.com, audience: posel, keys: /none}}
principals:
  web: {identities: [{trust: platform, subject: role-web}]}
  jobs: {identities: [{trust: platform, subject: role-jobs}]}
upstreams:
  idle: {origin: https://idle.example.com}
  shop: {origin: https://shop.example.com, body: {module: json}}
grants:
  read: {principal: web, upstream: shop, method: GET, path: "/orders/{id}"}
  refund:
    principal: jobs
    upstream: shop
    method: POST
    path: "/orders/{id}/refunds"
    fields: {key: {}, merchant: {}, amount: {}}
    daily: {amount: amount, max: 1000, once: [key], by: [merchant]}
`

func (i *instance) view(t *testing.T) *overview {
	t.Helper()
	o, err := i.integrations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// What a stop stops is said for each grant, whatever kind it is, and the whole is suspended only when nothing passes.
func TestIntegrationStates(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	if o := i.view(t); o.Revision != 0 || len(o.Integrations) != 0 || len(o.Instances) != 1 {
		t.Errorf("before the first spec: %+v", o)
	}
	s, err := core.ParseSpec([]byte(twoShops))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(t.Context(), s, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stops []string
		want  string
	}{
		{nil, "idle open, shop open"},
		{[]string{"grant/read"}, "idle open, shop partly-suspended read"},
		{[]string{"principal/jobs"}, "idle open, shop partly-suspended refund"},
		{[]string{"principal/jobs", "grant/read"}, "idle open, shop suspended read refund"},
		{[]string{"upstream/shop", "grant/read"}, "idle open, shop suspended read refund"},
		{[]string{"upstream/idle"}, "idle suspended, shop open"},
	} {
		var ids []string
		for _, stop := range c.stops {
			kind, target, _ := strings.Cut(stop, "/")
			x, err := i.suspend(t.Context(), suspendRequest{Kind: kind, Target: target, Reason: "incident"}, "olga")
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, x.ID)
		}
		var got []string
		stops := 0
		for _, x := range i.view(t).Integrations {
			line := x.Upstream + " " + x.State
			for _, g := range x.Grants {
				if g.Suspended {
					line += " " + g.Name
				}
			}
			got = append(got, line)
			for _, s := range x.Suspensions {
				if stops++; s.By != "olga" || s.Reason != "incident" || s.At.IsZero() {
					t.Errorf("%+v", s)
				}
			}
		}
		if strings.Join(got, ", ") != c.want || stops != len(c.stops) {
			t.Errorf("%v: %s with %d stops, want %s", c.stops, strings.Join(got, ", "), stops, c.want)
		}
		for _, id := range ids {
			if err := i.resume(t.Context(), id, "olga"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An operation is unresolved when its outcome is unknown, or when nobody will write one any more.
func TestUnresolved(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		held  bool
		o     core.Outcome
		until time.Time
		want  bool
	}{
		"unknown":              {true, core.Unknown, now, true},
		"done":                 {true, core.Done, now.Add(-time.Hour), false},
		"runs":                 {true, "", now.Add(time.Second), false},
		"its process has died": {true, "", now.Add(-time.Second), true},
		"released":             {false, core.Unknown, now, false},
	} {
		if got := unresolved(state.Reservation{Reservation: core.Reservation{Until: c.until}, Held: c.held, Outcome: c.o}, now); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Two instances count alone and are one integration to whoever looks.
func TestCallsOfTwoInstances(t *testing.T) {
	const shop = "https://shop.example.com"
	early, late := time.Unix(100, 0), time.Unix(200, 0)
	sum := callsOf(shop, []state.Report{
		{Since: late, Calls: map[string]core.Traffic{shop: {Answered: 1}}},
		{Since: early, Calls: map[string]core.Traffic{shop: {Answered: 2, Refused: 1}, "https://other.example.com": {Answered: 9}}},
	})
	if sum.Answered != 3 || sum.Refused != 1 || !sum.Since.Equal(early) {
		t.Errorf("%+v", sum)
	}
	raw, _ := json.Marshal(sum)
	if want := fmt.Sprintf(`"since":%q`, early.Format(time.RFC3339)); !strings.Contains(string(raw), want) || !strings.Contains(string(raw), `"lastFailure":null`) {
		t.Errorf("%s", raw)
	}
}
