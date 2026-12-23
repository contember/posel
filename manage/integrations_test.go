package manage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// Two instances count alone and are one integration to whoever looks. All have counted only since the later start.
func TestCallsOfTwoInstances(t *testing.T) {
	const shop = "https://shop.example.com"
	early, late := time.Unix(100, 0), time.Unix(200, 0)
	sum := callsOf(shop, []state.Report{
		{Since: late, Calls: map[string]core.Traffic{shop: {Answered: 1}}},
		{Since: early, Calls: map[string]core.Traffic{shop: {Answered: 2, Refused: 1}, "https://other.example.com": {Answered: 9}}},
	})
	if sum.Answered != 3 || sum.Refused != 1 || !sum.Since.Equal(late) {
		t.Errorf("%+v", sum)
	}
	raw, _ := json.Marshal(sum)
	if want := fmt.Sprintf(`"since":%q`, late.Format(time.RFC3339)); !strings.Contains(string(raw), want) || !strings.Contains(string(raw), `"lastFailure":null`) {
		t.Errorf("%s", raw)
	}
}

// An operation of yesterday that somebody must look up does not go away at midnight.
func TestUnknownOfYesterday(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	s, err := core.ParseSpec([]byte(twoShops))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(t.Context(), s, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	about := map[string]string{"merchant": "A"}
	// As the core writes it into the state.
	sum := sha256.Sum256([]byte(`["https://shop.example.com","POST","/orders/{}/refunds","","amount","merchant","A"]`))
	counter := hex.EncodeToString(sum[:16])
	for id, day := range map[string]time.Time{"today": now, "yesterday": now.AddDate(0, 0, -1), "yesterday too": now.AddDate(0, 0, -1), "older": now.AddDate(0, 0, -2)} {
		r := core.Reservation{ID: id, Attempt: "1", Counter: counter, Day: day.Format(time.DateOnly), Amount: 100, About: about}
		if err := errors.Join(i.store.Reserve(t.Context(), r, 1000, 0), i.store.Settle(t.Context(), id, "1", core.Unknown)); err != nil {
			t.Fatal(err)
		}
	}
	d := i.view(t).Integrations[1].Grants[1].Daily
	if d.Unknown != 1 || d.Previous.Unknown != 2 || d.Previous.Day != now.AddDate(0, 0, -1).Format(time.DateOnly) {
		t.Errorf("%+v", d)
	}
}

// slowDays is a store whose readings of a day can be counted and take long.
type slowDays struct {
	state.Store
	readings atomic.Int32
	err      error
}

func (s *slowDays) Limits(ctx context.Context, day string) (*state.Limits, error) {
	s.readings.Add(1)
	time.Sleep(50 * time.Millisecond)
	return &state.Limits{}, errors.Join(s.err, ctx.Err())
}

// Many who look at once cost the table one reading, also when the first of them leaves and when it fails.
func TestReadingOfADayIsShared(t *testing.T) {
	for name, fails := range map[string]error{"it works": nil, "it fails": errors.New("no table")} {
		store, d := &slowDays{err: fails}, &days{shared: time.Minute}
		var all sync.WaitGroup
		for range 20 {
			all.Go(func() {
				ctx, leave := context.WithTimeout(t.Context(), 10*time.Millisecond)
				defer leave()
				if _, err := d.read(ctx, store, "2026-03-01"); !errors.Is(err, fails) {
					t.Errorf("%s: %v", name, err)
				}
			})
		}
		all.Wait()
		if n := store.readings.Load(); n != 1 {
			t.Errorf("%s: %d readings", name, n)
		}
		_, _ = d.read(t.Context(), store, "2026-03-02")
		r := d.known["2026-03-01"]
		r.at = r.at.Add(-d.shared)
		d.known["2026-03-01"] = r
		_, _ = d.read(t.Context(), store, "2026-03-01")
		if n := store.readings.Load(); n != 3 {
			t.Errorf("%s: %d readings of another day and of an old one", name, n)
		}
	}
}

// Reading a day takes longer than a reading is shared. One request still reads each day once, whatever the number of
// grants, and the next one gets new numbers.
func TestSlowReadingServesAllGrants(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	const limit = "daily: {amount: amount, max: 1000, once: [key], by: [merchant]}\n"
	grants := twoShops
	for _, name := range []string{"cancel", "return"} {
		grants += "  " + name + ": {principal: jobs, upstream: shop, method: POST, path: /" + name + ", fields: {key: {}, merchant: {}, amount: {}}, " + strings.TrimSpace(limit) + "}\n"
	}
	s, err := core.ParseSpec([]byte(grants))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.apply(t.Context(), s, 0, "ann", 0); err != nil {
		t.Fatal(err)
	}
	store := &slowDays{Store: i.store}
	i.store, i.days.shared = store, 20*time.Millisecond
	for n := range int32(2) {
		time.Sleep(2 * i.days.shared)
		limited := 0
		for _, g := range i.view(t).Integrations[1].Grants {
			if g.Daily != nil {
				limited++
			}
		}
		if got := store.readings.Load(); limited != 3 || got != 2*(n+1) {
			t.Errorf("request %d: %d readings for %d grants", n+1, got, limited)
		}
	}
}

type noProof struct{ core.IdentitySource }

func (noProof) Identify(*http.Request) (string, error) { return "", nil }

// A source that finds no proof returns an empty subject. That must never be a caller, whatever the bootstrap says.
func TestNobodyIsNoCaller(t *testing.T) {
	i := newInstance(t, filepath.Join(t.TempDir(), "state.db"))
	if err := i.Admit(noProof{}, map[string][]string{"": {Viewer}}); err == nil {
		t.Error("an empty subject was accepted")
	}
	i.identity, i.callers = noProof{}, map[string][]string{"": {Viewer}}
	w := httptest.NewRecorder()
	i.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/spec", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("nobody got %d %s", w.Code, w.Body)
	}
}
