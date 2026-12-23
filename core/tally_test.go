package core

import (
	"testing"
	"time"
)

// The counts are those of the last hour. The last answer and the last failure stay after it.
func TestTally(t *testing.T) {
	const shop = "https://shop.example.com"
	start := time.Date(2026, 3, 1, 10, 2, 0, 0, time.UTC)
	y := newTally(start)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	y.count(shop, Answered, "", 200, "a", at(0))
	y.count(shop, Answered, "", 401, "b", at(1))
	y.count(shop, MaybeSent, "timeout", 504, "c", at(2))
	y.count(shop, NotSent, "connection", 502, "d", at(30))
	y.count(shop, Refused, "no-grant", 403, "e", at(29))
	y.count("", Refused, "unknown-host", 421, "f", at(30))
	// A stranger is counted and does not become the last failure.
	y.count(shop, Refused, "identity-invalid", 401, "stranger", at(31))

	since, all := y.read(at(31))
	got := all[shop]
	if len(all) != 1 || got.Answered != 2 || got.VendorErrors != 1 || got.MaybeSent != 1 || got.NotSent != 1 || got.Refused != 2 || got.LastFailure.Call != "e" {
		t.Errorf("%+v", all)
	}
	if !since.Equal(start) {
		t.Errorf("counted since %s, the process has run since %s", since, start)
	}
	if !got.LastAnswered.Equal(at(1)) {
		t.Errorf("last answered at %s", got.LastAnswered)
	}

	// 10:02 is more than an hour before 11:05, 10:31 is not.
	since, all = y.read(at(63))
	if got = all[shop]; got.Answered != 0 || got.VendorErrors != 0 || got.MaybeSent != 0 || got.NotSent != 1 || got.Refused != 2 {
		t.Errorf("after an hour: %+v", got)
	}
	if want := time.Date(2026, 3, 1, 10, 10, 0, 0, time.UTC); !since.Equal(want) {
		t.Errorf("counted since %s, want %s", since, want)
	}

	y.count(shop, Refused, "identity-unavailable", 503, "keys", at(64))
	if _, all = y.read(at(64)); all[shop].LastFailure.Call != "keys" {
		t.Errorf("the issuer's keys are away: %+v", all[shop].LastFailure)
	}

	// The same place in the ring, a day later.
	y.count(shop, Answered, "", 200, "g", at(24*60))
	_, all = y.read(at(24 * 60))
	if got = all[shop]; got.Answered != 1 || got.NotSent != 0 || got.LastFailure == nil || got.LastFailure.Call != "keys" {
		t.Errorf("a day later: %+v", got)
	}
}

func TestTrafficOfTwo(t *testing.T) {
	early, late := time.Unix(100, 0), time.Unix(200, 0)
	a := Traffic{Answered: 1, Refused: 2, LastAnswered: &late, LastFailure: &LastFailure{At: early, Call: "a"}}
	b := Traffic{Answered: 10, NotSent: 3, MaybeSent: 4, VendorErrors: 5, LastAnswered: &early, LastFailure: &LastFailure{At: late, Call: "b"}}
	for _, sum := range []Traffic{a.Add(b), b.Add(a)} {
		if sum.Answered != 11 || sum.Refused != 2 || sum.NotSent != 3 || sum.MaybeSent != 4 || sum.VendorErrors != 5 || sum.LastAnswered != &late || sum.LastFailure.Call != "b" {
			t.Errorf("%+v", sum)
		}
	}
	if sum := (Traffic{}).Add(a); sum.LastAnswered != &late || sum.LastFailure.Call != "a" {
		t.Errorf("%+v", sum)
	}
}
