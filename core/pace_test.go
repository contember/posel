package core

import (
	"testing"
	"time"
)

func TestPace(t *testing.T) {
	const origin = "https://shop.example.com"
	start := time.Now()
	p := newPace()
	try := func(when string, c *Calls, at time.Duration, want string) func(refused bool) {
		t.Helper()
		leave, f := p.enter(origin, c, start.Add(at))
		got := ""
		if f != nil {
			got = f.Reason
		}
		if got != want {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
		return leave
	}

	two := &Calls{AtOnce: new(2)}
	first := try("first", two, 0, "")
	try("second", two, 0, "")
	try("third", two, 0, "calls-at-once")
	for range 2 {
		if _, f := p.enter("https://other.example.com", two, start); f != nil {
			t.Error("another upstream has its own count")
		}
	}
	first(false)
	last := try("after one has ended", two, 0, "")
	last(false)

	p = newPace()
	minute := &Calls{PerMinute: new(2)}
	try("first", minute, 0, "")
	try("second", minute, 40*time.Second, "")
	try("third", minute, 59*time.Second, "calls-per-minute")
	try("the first is a minute old", minute, 60*time.Second, "")
	try("no burst at the turn of a minute", minute, 61*time.Second, "calls-per-minute")
	try("a lowered limit", &Calls{PerMinute: new(1)}, 101*time.Second, "calls-per-minute")
	try("the refused ones took nothing", minute, 101*time.Second, "")

	// A call refused by one limit does not use up the other.
	p = newPace()
	both := &Calls{AtOnce: new(1), PerMinute: new(2)}
	leave := try("first", both, 0, "")
	try("second", both, 0, "calls-at-once")
	leave(false)
	try("third", both, 0, "")

	// A limit that comes while calls run knows them.
	p = newPace()
	running := try("without a limit", nil, 0, "")
	try("it still runs", &Calls{AtOnce: new(1)}, 0, "calls-at-once")
	running(false)
	try("it has ended", &Calls{AtOnce: new(1)}, 0, "")

	// Only a call that was refused after all gives its own place back.
	p = newPace()
	try("first", minute, 0, "")
	try("second", minute, 10*time.Second, "")(true)
	try("third", minute, 20*time.Second, "")(false)
	try("fourth", minute, 59*time.Second, "calls-per-minute")
	try("the first is a minute old", minute, 60*time.Second, "")
}
