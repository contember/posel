package core

import (
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Calls bounds how much one instance sends to an upstream, so a fault in one application does not use up what the
// vendor allows all of them.
type Calls struct {
	// AtOnce is how many may run together. A stream counts until it ends.
	AtOnce *int `json:"atOnce,omitempty"`
	// PerMinute holds for any 60 seconds, not for a minute of the clock.
	PerMinute *int `json:"perMinute,omitempty"`
}

// maxPerMinute bounds the memory for the times of the calls.
const maxPerMinute = 100_000

func (c *Calls) check() error {
	if c.AtOnce == nil && c.PerMinute == nil {
		return errors.New("calls: name atOnce, perMinute or both")
	}
	if c.AtOnce != nil && *c.AtOnce < 1 || c.PerMinute != nil && (*c.PerMinute < 1 || *c.PerMinute > maxPerMinute) {
		return errors.New("calls: atOnce must be above zero and perMinute from 1 to 100000")
	}
	return nil
}

// pace counts by origin, so neither a new revision nor a new name starts the counts anew.
type pace struct {
	mu      sync.Mutex
	running map[string]int
	times   map[string][]time.Time
}

func newPace() *pace { return &pace{running: map[string]int{}, times: map[string][]time.Time{}} }

// enter counts one call or refuses it. A refused call takes nothing, so one that is refused later gives its place in the
// minute back.
func (p *pace) enter(origin string, c *Calls, now time.Time) (leave func(refused bool), _ *Failure) {
	if c == nil {
		// Counted all the same: a limit that comes while calls run must know them.
		c = &Calls{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.AtOnce != nil && p.running[origin] >= *c.AtOnce {
		return nil, RefuseStatus("calls-at-once", http.StatusTooManyRequests)
	}
	if c.PerMinute != nil {
		times := p.times[origin]
		for len(times) > 0 && now.Sub(times[0]) >= time.Minute {
			times = times[1:]
		}
		if len(times) >= *c.PerMinute {
			p.times[origin] = times
			return nil, RefuseStatus("calls-per-minute", http.StatusTooManyRequests)
		}
		p.times[origin] = append(times, now)
	}
	p.running[origin]++
	return func(refused bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.running[origin]--
		// Each entry stands for one call, and equal ones are the same.
		if i := slices.Index(p.times[origin], now); refused && c.PerMinute != nil && i >= 0 {
			p.times[origin] = slices.Delete(p.times[origin], i, i+1)
		}
	}, nil
}
