package core

import (
	"context"
	"testing"
	"time"
)

// Two generations of the app overlap during a reload. What either was told holds until it is gone, and no longer.
func TestBrakeKeepsEveryGenerationsOrders(t *testing.T) {
	b := newBrake()
	before, after := &App{brake: b}, &App{brake: b}
	call := &Decision{}
	call.Upstream = "shop"
	expect := func(when, want string) {
		t.Helper()
		got := ""
		if f := b.check(call); f != nil {
			got = f.Reason
		}
		if got != want {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	soon := time.Now().Add(time.Hour)
	b.join(before)
	before.SetSuspensions([]Suspension{{Kind: "upstream", Target: "shop"}}, &soon)
	b.join(after)
	after.SetSuspensions(nil, nil)
	expect("a new generation starts", "suspended")
	b.leave(after)
	expect("it failed", "suspended")
	b.join(after)
	b.leave(before)
	expect("the old one is gone", "")
	past := time.Now().Add(-time.Second)
	before.SetSuspensions(nil, &past)
	expect("late news of the old one", "")
	ctx, done := b.track(context.Background(), call)
	defer done()
	near := time.Now().Add(50 * time.Millisecond)
	after.SetSuspensions(nil, &near)
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Error("a call outlived the deadline of the news")
	}
	expect("no news", "management-stale")
}
