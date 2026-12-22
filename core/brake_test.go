package core

import (
	"context"
	"testing"
)

func call(upstream string) *Decision { return &Decision{Upstream: upstream} }

// A stop reaches the running calls it covers and no others.
func TestBrakeCutsWhatItCovers(t *testing.T) {
	b := newBrake()
	shop, bank := call("shop"), call("bank")
	stopped, done := b.track(context.Background(), shop)
	defer done()
	running, done := b.track(context.Background(), bank)
	defer done()
	b.set([]Suspension{{Kind: "upstream", Target: "shop"}})
	if stopped.Err() == nil || CutReason(stopped) != "suspended" || b.check(shop) == nil {
		t.Error("the stopped upstream runs")
	}
	if running.Err() != nil || b.check(bank) != nil {
		t.Error("a stop of one upstream reached another")
	}
	b.set(nil)
	if b.check(shop) != nil {
		t.Error("a lifted stop holds")
	}
	b.stop()
	b.set(nil)
	if CutReason(running) != "stopping" || b.check(shop) == nil {
		t.Error("the end of the process did not end the calls")
	}
}
