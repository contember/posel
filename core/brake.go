package core

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Suspension stops an upstream, a principal or a grant. It is kept apart from the spec, so no apply can lift it.
type Suspension struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	By     string `json:"by"`
	// What the target was when it was suspended. The same thing under a new ID stays suspended.
	Place      string     `json:"place,omitempty"`
	Identities []Identity `json:"identities,omitempty"`
	Method     string     `json:"method,omitempty"`
	Path       string     `json:"path,omitempty"`
	At         time.Time  `json:"at"`
	Expires    *time.Time `json:"expires,omitempty"`
}

// Describe remembers what the target is in this spec.
func (s *Suspension) Describe(spec *Spec) {
	switch s.Kind {
	case "upstream":
		if u := spec.Upstreams[s.Target]; u != nil {
			s.Place = u.place()
		}
	case "principal":
		if p := spec.Principals[s.Target]; p != nil {
			s.Identities = p.Identities
		}
	case "grant":
		if g := spec.Grants[s.Target]; g != nil {
			s.Place, s.Identities, s.Method, s.Path = spec.Upstreams[g.Upstream].place(), spec.Principals[g.Principal].Identities, g.Method, g.Path
		}
	}
}

func (s *Suspension) covers(d *Decision) bool {
	if s.Expires != nil && time.Now().After(*s.Expires) {
		return false
	}
	here := s.Place != "" && s.Place == d.place
	// By the subject alone: a trust is only a name in the spec and can be renamed too.
	caller := slices.ContainsFunc(s.Identities, func(i Identity) bool {
		return slices.ContainsFunc(d.identities, func(j Identity) bool { return i.Subject == j.Subject })
	})
	switch s.Kind {
	case "upstream":
		return s.Target == d.Upstream || here
	case "principal":
		return s.Target == d.Principal || caller
	case "grant":
		return s.Target == d.Grant || here && caller && s.Method == d.Method && samePattern(s.Path, d.pattern)
	}
	return true
}

// samePattern compares two paths of grants whatever their parameters are called.
func samePattern(a, b string) bool {
	return anyParam.ReplaceAllString(a, "{}") == anyParam.ReplaceAllString(b, "{}")
}

var anyParam = regexp.MustCompile(`\{[^/]*\}`)

// brake holds the operators' decisions and the calls in progress. One is shared by all generations of the app in a
// process, because a call that started before a reload of Caddy must be stopped by a suspension made after it.
type brake struct {
	mu sync.Mutex
	// orders are kept per generation and all of them apply: a new one that fails to start must not lift the old one's.
	orders map[*App]*orders
	calls  map[*Decision]context.CancelCauseFunc
}

type orders struct {
	list  []Suspension
	until *time.Time
	stale *time.Timer
}

func newBrake() *brake {
	return &brake{orders: map[*App]*orders{}, calls: map[*Decision]context.CancelCauseFunc{}}
}

func (*brake) Destruct() error { return nil }

func (b *brake) join(a *App) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.orders[a] = &orders{}
}

func (b *brake) leave(a *App) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if o := b.orders[a]; o != nil && o.stale != nil {
		o.stale.Stop()
	}
	delete(b.orders, a)
}

func (b *brake) set(a *App, list []Suspension, until *time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o := b.orders[a]
	if o == nil {
		return // news that came after its app was gone
	}
	o.list, o.until = slices.Clone(list), until
	if o.stale != nil {
		o.stale.Stop()
		o.stale = nil
	}
	if until != nil {
		o.stale = time.AfterFunc(time.Until(*until)+time.Millisecond, func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.cut()
		})
	}
	b.cut()
}

func (b *brake) cut() {
	for d, cancel := range b.calls {
		if f := b.covering(d); f != nil {
			cancel(f)
		}
	}
}

func (b *brake) covering(d *Decision) *Failure {
	var stale *Failure
	for _, o := range b.orders {
		if slices.ContainsFunc(o.list, func(s Suspension) bool { return s.covers(d) }) {
			return Refuse("suspended")
		}
		if o.until != nil && time.Now().After(*o.until) {
			stale = RefuseStatus("management-stale", http.StatusServiceUnavailable)
		}
	}
	return stale
}

func (b *brake) check(d *Decision) *Failure {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.covering(d)
}

// track registers a call. The caller checks after it: a suspension made in between is seen by one or the other.
func (b *brake) track(ctx context.Context, d *Decision) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls[d] = cancel
	return ctx, func() {
		b.mu.Lock()
		delete(b.calls, d)
		b.mu.Unlock()
		cancel(nil)
	}
}

// CutReason says why a call's context ended: an operator's stop, or the caller who went away.
func CutReason(ctx context.Context) string {
	var f *Failure
	if errors.As(context.Cause(ctx), &f) {
		return f.Reason
	}
	return "caller-gone"
}

// SetSuspensions replaces the operators' decisions and cuts the running calls they cover. validUntil bounds how long
// they may be trusted without news; past it every running call is cut too, since one may have been suspended unseen.
func (a *App) SetSuspensions(list []Suspension, validUntil *time.Time) {
	a.brake.set(a, list, validUntil)
}
