package core

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Kinds are what a suspension can stop.
var Kinds = []string{"upstream", "principal", "grant"}

// Suspension stops an upstream, a principal or a grant. It is kept apart from the spec, so no apply can lift it.
type Suspension struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	By     string `json:"by"`
	// Forms are all names and shapes the target has had since it was stopped.
	Forms   []Form     `json:"forms"`
	At      time.Time  `json:"at"`
	Expires *time.Time `json:"expires,omitempty"`
	// Stated is there when an application made the suspension.
	Stated *Stated `json:"stated,omitempty"`
}

// Stated is what an application says about a change it makes for a person. Nothing proves it.
type Stated struct {
	// Operation is the application's own number of the change, by which its records can be compared with the audit.
	Operation string         `json:"operation"`
	Operator  StatedOperator `json:"operator"`
}

type StatedOperator struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Form is one name of a stopped thing and what it was: an origin, callers, or a grant's operation.
type Form struct {
	Name       string     `json:"name"`
	Place      string     `json:"place,omitempty"`
	Identities []Identity `json:"identities,omitempty"`
	Method     string     `json:"method,omitempty"`
	Path       string     `json:"path,omitempty"`
	Operation  string     `json:"operation,omitempty"`
}

func (s *Spec) forms(kind string) (out []Form) {
	switch kind {
	case "upstream":
		for name, u := range s.Upstreams {
			out = append(out, Form{Name: name, Place: u.Origin})
		}
	case "principal":
		for name, p := range s.Principals {
			out = append(out, Form{Name: name, Identities: p.Identities})
		}
	case "grant":
		for name, g := range s.Grants {
			out = append(out, Form{name, s.Upstreams[g.Upstream].Origin, s.Principals[g.Principal].Identities, g.Method, g.Path, g.Operation})
		}
	}
	return out
}

func (d *Decision) form(kind string) Form {
	switch kind {
	case "upstream":
		return Form{Name: d.Upstream, Place: d.origin}
	case "principal":
		return Form{Name: d.Principal, Identities: d.identities}
	}
	return Form{d.Grant, d.origin, d.identities, d.Method, d.pattern, d.operation}
}

// decision describes a call by the grant as the brake sees it.
func (s *Spec) decision(grant string) *Decision {
	g := s.Grants[grant]
	return &Decision{
		Principal: g.Principal, Upstream: g.Upstream, Method: g.Method, Grant: grant,
		origin: s.Upstreams[g.Upstream].Origin, identities: s.Principals[g.Principal].Identities, pattern: g.Path, operation: g.Operation,
	}
}

// Follow adds what the target is called and what it is in this spec. Without that, one edit could change the name and
// a later one the rest, and the stop would lose its target. It says whether the spec knows the target.
func (s *Suspension) Follow(spec *Spec) (known bool) {
	if len(s.Forms) == 0 {
		s.Forms = []Form{{Name: s.Target}}
	}
	forms := spec.forms(s.Kind)
	for grew := true; grew; {
		grew = false
		for _, f := range forms {
			if !s.matches(f) {
				continue
			}
			known = true
			if !slices.ContainsFunc(s.Forms, func(have Form) bool { return reflect.DeepEqual(have, f) }) {
				s.Forms, grew = append(slices.Clip(s.Forms), f), true
			}
		}
	}
	return known
}

func (s *Suspension) matches(f Form) bool {
	return slices.ContainsFunc(s.Forms, func(have Form) bool {
		if f.Name != "" && have.Name == f.Name {
			return true
		}
		place := have.Place != "" && have.Place == f.Place
		// By the subject alone: a trust is only a name in the spec and can be renamed too.
		caller := slices.ContainsFunc(have.Identities, func(i Identity) bool {
			return slices.ContainsFunc(f.Identities, func(j Identity) bool { return i.Subject == j.Subject })
		})
		switch s.Kind {
		case "upstream":
			return place
		case "principal":
			return caller
		}
		return place && caller && have.Method == f.Method && have.Operation == f.Operation && samePattern(have.Path, f.Path)
	})
}

// Stops says whether a call by this grant would be stopped.
func (s *Suspension) Stops(spec *Spec, grant string) bool { return s.covers(spec.decision(grant)) }

// StopsUpstream says whether the stop is one of the whole upstream.
func (s *Suspension) StopsUpstream(spec *Spec, name string) bool {
	return s.Kind == "upstream" && s.covers(&Decision{Upstream: name, origin: spec.Upstreams[name].Origin})
}

func (s *Suspension) covers(d *Decision) bool { return !s.Expired() && s.matches(d.form(s.Kind)) }

// Expired says whether the stop has lifted itself.
func (s *Suspension) Expired() bool { return s.Expires != nil && time.Now().After(*s.Expires) }

// samePattern compares two paths of grants whatever their parameters are called.
func samePattern(a, b string) bool {
	return anyParam.ReplaceAllString(a, "{}") == anyParam.ReplaceAllString(b, "{}")
}

var anyParam = regexp.MustCompile(`\{[^/]*\}`)

// brake holds the operators' decisions and the calls in progress.
type brake struct {
	mu      sync.Mutex
	list    []Suspension
	version int64
	stopped bool
	calls   map[*running]bool
}

// running is a call from its first byte to its last. The decision is there once the call is allowed. Until then known
// has what the call is known by so far.
type running struct {
	decision *Decision
	known    Decision
	cancel   context.CancelCauseFunc
	// quiet is closed when the call has nothing more to write to the vendor.
	quiet chan struct{}
	hush  func()
}

func newBrake() *brake { return &brake{calls: map[*running]bool{}} }

// cutTimeout bounds how long a stop waits for the calls it cut.
const cutTimeout = 2 * time.Second

// set puts the stops in force and waits until no call they cut can write to a vendor: a cancelled one may still be
// about to. It returns how many it did not wait for. A caller that is slow to take the end of its answer does not count.
func (b *brake) set(list []Suspension, version int64) (left int) {
	b.mu.Lock()
	b.list, b.version = slices.Clone(list), version
	cut := b.cut()
	b.mu.Unlock()
	limit, cancel := context.WithTimeout(context.Background(), cutTimeout)
	defer cancel()
	for _, c := range cut {
		select {
		case <-c.quiet:
		case <-limit.Done():
			left++
		}
	}
	return left
}

// stop is for the end of the process: whatever still runs ends with an outcome instead of a broken connection.
func (b *brake) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = true
	b.cut()
}

func (b *brake) cut() (out []*running) {
	for c := range b.calls {
		if f := b.covering(c.decision); f != nil {
			c.cancel(f)
			out = append(out, c)
		}
	}
	return out
}

func (b *brake) covering(d *Decision) *Failure {
	if b.stopped {
		return &Failure{Result: NotSent, Reason: "stopping", Status: http.StatusServiceUnavailable}
	}
	if d != nil && slices.ContainsFunc(b.list, func(s Suspension) bool { return s.covers(d) }) {
		return Refuse("suspended")
	}
	return nil
}

func (b *brake) check(d *Decision) *Failure {
	b.mu.Lock()
	defer b.mu.Unlock()
	d.suspensions = b.version
	return b.covering(d)
}

// enter registers a call before anything about it is known, so the end of the process reaches it in any phase.
func (b *brake) enter(ctx context.Context) (context.Context, *running, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	quiet := make(chan struct{})
	c := &running{cancel: cancel, quiet: quiet, hush: sync.OnceFunc(func() { close(quiet) })}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls[c] = true
	if b.stopped {
		b.cut()
	}
	return ctx, c, func() {
		b.mu.Lock()
		delete(b.calls, c)
		b.mu.Unlock()
		cancel(nil)
		c.hush()
	}
}

// note remembers what is known of a call that has no decision yet, so that a stop finds it by name.
func (b *brake) note(c *running, d *Decision) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c.known = Decision{Upstream: d.Upstream, Principal: d.Principal, origin: d.origin, identities: d.identities}
}

// decide gives a registered call its decision and judges it in one step, so no stop can fall between the two.
func (b *brake) decide(c *running, d *Decision) *Failure {
	b.mu.Lock()
	defer b.mu.Unlock()
	c.decision = d
	return b.covering(d)
}

// cutBefore is the failure of a call that a stop of our own ended before it was sent, nil when none did.
func cutBefore(ctx context.Context) *Failure {
	var f *Failure
	if errors.As(context.Cause(ctx), &f) {
		return FailBeforeSend(f.Reason)
	}
	return nil
}

// running lists what the running calls know a thing by. It may have left the spec while they go on.
func (b *brake) running(kind, name string) (out []Form) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.calls {
		if f := cmp.Or(c.decision, &c.known).form(kind); f.Name == name && !slices.ContainsFunc(out, func(have Form) bool { return reflect.DeepEqual(have, f) }) {
			out = append(out, f)
		}
	}
	return out
}

// CutReason says why a call's context ended: an operator's stop, a time limit, or the caller who went away.
func CutReason(ctx context.Context) string {
	var f *Failure
	if errors.As(context.Cause(ctx), &f) {
		return f.Reason
	}
	return "caller-gone"
}

// Running lists the names and shapes of a thing as the calls in progress know it.
func (a *App) Running(kind, name string) []Form { return a.brake.running(kind, name) }

// SetSuspensions replaces the operators' decisions and ends the running calls they cover. It returns how many of
// those may still write to their vendor. The version is the store's.
func (a *App) SetSuspensions(list []Suspension, version int64) int {
	return a.brake.set(list, version)
}

// onEnd runs f when ctx ends. After the returned function f does not run and is not running.
func onEnd(ctx context.Context, f func()) (release func()) {
	ran := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(ran); f() })
	return sync.OnceFunc(func() {
		if !stop() {
			<-ran
		}
	})
}
