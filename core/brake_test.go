package core

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func call(upstream string) *Decision { return &Decision{Upstream: upstream} }

func (b *brake) begin(t *testing.T, d *Decision) (context.Context, func()) {
	t.Helper()
	ctx, c, done := b.enter(context.Background())
	if d != nil {
		if f := b.decide(c, d); f != nil {
			t.Fatal(f)
		}
	}
	return ctx, done
}

// A stop reaches the running calls it covers and no others.
func TestBrakeCutsWhatItCovers(t *testing.T) {
	b := newBrake()
	shop, bank := call("shop"), call("bank")
	stopped, done := b.begin(t, shop)
	context.AfterFunc(stopped, done)
	running, done := b.begin(t, bank)
	defer done()
	arriving, done := b.begin(t, nil)
	defer done()
	b.set([]Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}}}, 1)
	if stopped.Err() == nil || CutReason(stopped) != "suspended" || b.check(shop) == nil {
		t.Error("the stopped upstream runs")
	}
	if running.Err() != nil || arriving.Err() != nil || b.check(bank) != nil {
		t.Error("a stop of one upstream reached another")
	}
	b.set(nil, 1)
	if b.check(shop) != nil {
		t.Error("a lifted stop holds")
	}
	b.stop()
	b.set(nil, 1)
	if CutReason(running) != "stopping" || CutReason(arriving) != "stopping" || b.check(shop) == nil {
		t.Error("the end of the process did not end the calls")
	}
	late, _, done := b.enter(context.Background())
	defer done()
	if CutReason(late) != "stopping" {
		t.Error("a call began after the end")
	}
}

// A stop that comes between the first look and the moment the call gets its decision still holds.
func TestStopBeforeTheDecision(t *testing.T) {
	b := newBrake()
	d := call("shop")
	_, c, done := b.enter(context.Background())
	defer done()
	if b.check(d) != nil {
		t.Fatal("stopped too early")
	}
	b.set([]Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}}}, 1)
	if f := b.decide(c, d); f == nil || f.Reason != "suspended" {
		t.Fatalf("got %v", f)
	}
}

// A stop is confirmed only when the calls it cut are quiet: until then one of them could begin to write its request.
func TestStopWaitsForItsCalls(t *testing.T) {
	b := newBrake()
	ctx, done := b.begin(t, call("shop"))
	over := make(chan struct{})
	context.AfterFunc(ctx, func() {
		time.Sleep(100 * time.Millisecond)
		close(over)
		done()
	})
	stop := []Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}}}
	if left := b.set(stop, 1); left != 0 {
		t.Fatalf("%d calls left", left)
	}
	select {
	case <-over:
	default:
		t.Fatal("confirmed while the call was running")
	}
	b.set(nil, 1)
	_, done = b.begin(t, call("shop"))
	defer done()
	if left := b.set(stop, 1); left != 1 {
		t.Fatalf("%d calls left, want the one that hangs", left)
	}
}

const twoOfEach = `
apiVersion: posel/v1
trust: {platform: {module: token}}
principals:
  web: {identities: [{trust: platform, subject: role-web}]}
  job: {identities: [{trust: platform, subject: role-job}]}
upstreams:
  shop: {origin: https://shop.example.com}
  bank: {origin: https://bank.example.com}
grants:
  read: {principal: web, upstream: shop, method: GET, path: "/orders/{id}"}
  other: {principal: job, upstream: bank, method: GET, path: /accounts}
`

// Whatever order the edits come in, the stopped thing stays stopped, and nothing else is.
func TestStopFollowsSeparateEdits(t *testing.T) {
	type edit [2]string
	for name, c := range map[string]struct {
		kind, target string
		edits        []edit
		last         string // what the target is called in the end
	}{
		"upstream, origin first": {"upstream", "shop", []edit{{"https://shop.", "https://api."}, {"shop", "store"}}, "store"},
		"upstream, name first":   {"upstream", "shop", []edit{{"  shop:", "  store:"}, {"upstream: shop", "upstream: store"}, {"https://shop.", "https://api."}}, "store"},
		"principal, role first":  {"principal", "web", []edit{{"role-web", "role-front"}, {"web", "front"}}, "front"},
		"principal, name first":  {"principal", "web", []edit{{"  web:", "  front:"}, {"principal: web", "principal: front"}, {"role-web", "role-front"}}, "front"},
		"grant, path first":      {"grant", "read", []edit{{"/orders/", "/v2/orders/"}, {"  read:", "  view:"}}, "view"},
		"grant, name first":      {"grant", "read", []edit{{"  read:", "  view:"}, {"/orders/", "/v2/orders/"}}, "view"},
		"grant, its upstream":    {"grant", "read", []edit{{"https://shop.", "https://api."}, {"  read:", "  view:"}}, "view"},
		"grant, its caller":      {"grant", "read", []edit{{"role-web", "role-front"}, {"  read:", "  view:"}}, "view"},
	} {
		doc := twoOfEach
		stop := Suspension{Kind: c.kind, Target: c.target}
		follow := func() *Spec {
			spec, err := ParseSpec([]byte(doc))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !stop.Follow(spec) {
				t.Fatalf("%s: the target is lost in\n%s", name, doc)
			}
			// As the store keeps it.
			var kept Suspension
			raw, err := json.Marshal(stop)
			if err == nil {
				err = json.Unmarshal(raw, &kept)
			}
			if err != nil {
				t.Fatal(err)
			}
			stop = kept
			return spec
		}
		follow()
		for _, e := range c.edits {
			if !strings.Contains(doc, e[0]) {
				t.Fatalf("%s: nothing to change for %v", name, e)
			}
			doc = strings.ReplaceAll(doc, e[0], e[1])
			// A name used in two places changes in both at once.
			if strings.HasPrefix(e[0], "  shop:") || strings.HasPrefix(e[0], "  web:") {
				continue
			}
			follow()
		}
		spec := follow()
		for _, f := range spec.forms(c.kind) {
			if got, want := stop.matches(f), f.Name == c.last; got != want {
				t.Errorf("%s: %s stopped: %v", name, f.Name, got)
			}
		}
		original, err := ParseSpec([]byte(twoOfEach))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range original.forms(c.kind) {
			if got, want := stop.matches(f), f.Name == c.target; got != want {
				t.Errorf("%s, rolled back: %s stopped: %v", name, f.Name, got)
			}
		}
	}
}

func TestExpiredStopHoldsNothing(t *testing.T) {
	b := newBrake()
	past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	b.set([]Suspension{{Kind: "upstream", Forms: []Form{{Name: "shop"}}, Expires: &past}, {Kind: "upstream", Forms: []Form{{Name: "bank"}}, Expires: &future}}, 1)
	if b.check(call("shop")) != nil || b.check(call("bank")) == nil {
		t.Fatal("the end of a stop does not count")
	}
}
