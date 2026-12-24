// Package manage keeps the state of an instance (revisions of the spec, suspensions, the audit), serves the management
// API over it and is the API's client.
package manage

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

// The roles of the management API. A person can have several; none contains another.
const (
	Viewer   = "viewer"
	Operator = "operator"
	Deployer = "deployer"
	Auditor  = "auditor"
	// Suspender is for applications alone. It stops whole upstreams and ends only the stops the same application made.
	Suspender = "suspender"
)

// Controller changes the state and brings each change into effect.
type Controller struct {
	app   *core.App
	store state.Store
	roles map[string][]string
	log   *slog.Logger
	// identity proves an application that reads the state. Its callers have roles of their own; nil lets none in.
	identity core.IdentitySource
	callers  map[string][]string

	// changes makes check, store and activation of one change a single step.
	changes sync.Mutex
	// acting lets one application at a time wait for changes, so they do not stand in line before a person's stop.
	acting sync.Mutex
	// broken is the last revision that did not run here.
	broken int
	// patience bounds how long one change or one look at the store may keep the others waiting, remind is how often an
	// outage of the store is logged again.
	patience, remind time.Duration
	// days are the last readings of single days, for requests that come close together.
	days days
	// fixed means that the spec comes from a file, so the API does not change it.
	fixed bool
}

// NewController takes the roles as a map from the URI SAN of a client certificate to what its holder may do.
func NewController(app *core.App, store state.Store, roles map[string][]string, log *slog.Logger) (*Controller, error) {
	for who, list := range roles {
		for _, r := range list {
			if !slices.Contains([]string{Viewer, Operator, Deployer, Auditor}, r) {
				return nil, fmt.Errorf("%s: unknown role %q", who, r)
			}
		}
	}
	return &Controller{app: app, store: store, roles: roles, log: log, days: days{shared: 5 * time.Second}, patience: 10 * time.Second, remind: time.Minute}, nil
}

// Admit lets in applications that prove themselves by a token instead of a certificate. The callers are a map from the
// token's subject to its roles.
func (c *Controller) Admit(source core.IdentitySource, callers map[string][]string) error {
	for who, list := range callers {
		// A token that proves nothing has an empty subject.
		if who == "" {
			return errors.New("a caller has an empty subject")
		}
		// A token names a program and not the person it acts for, so only what a suspender does may go without a proof of one.
		if len(list) == 0 || slices.ContainsFunc(list, func(r string) bool { return r != Viewer && r != Suspender }) {
			return fmt.Errorf("%s: an application can only be a viewer and a suspender", who)
		}
	}
	c.identity, c.callers = source, callers
	return nil
}

// Restore takes over the stored state. Suspensions come first and do not depend on the spec, so they hold even when
// this binary cannot run the stored revision.
func (c *Controller) Restore(ctx context.Context) error {
	c.store.Share(c.report)
	if err := c.sync(ctx); err != nil {
		return err
	}
	if running, _ := c.app.Active(); running == 0 && c.broken == 0 {
		c.log.Warn("the state holds no revision, so no traffic is accepted; if this is not the first start, its totals, sent operations and suspensions are lost too")
	}
	return nil
}

// sync brings into force what the store has and this instance does not.
func (c *Controller) sync(ctx context.Context) error {
	// The stops come first: nothing that is slow or broken about the revision may hold them up.
	if err := c.publish(ctx); err != nil {
		return err
	}
	active, spec, unreadable := c.current(ctx)
	if unreadable != nil && !errors.Is(unreadable, errUnreadable) {
		return unreadable
	}
	if running, _ := c.app.Active(); active == running || active == c.broken {
		return nil
	}
	// Again, as only the stops read after a revision know its names, whoever stored it.
	if err := c.publish(ctx); err != nil {
		return err
	}
	err := unreadable
	if err == nil {
		var next *core.Snapshot
		if next, err = c.app.Prepare(spec); err == nil {
			c.app.Publish(next, active)
			return nil
		}
	}
	// Another instance, maybe a newer binary, stored what this one cannot run. Until it is replaced it goes on with the
	// last revision it could: to stop all calls would make every such upgrade an outage. A fresh start has none.
	c.broken = active
	running, _ := c.app.Active()
	c.log.Error("the stored revision does not run here", "revision", active, "running", running, "error", err)
	return nil
}

// Follow keeps this instance in step with what others store, until the context ends. While the store does not answer,
// the last known rules and stops hold: nobody can store newer ones either.
func (c *Controller) Follow(ctx context.Context, every time.Duration) {
	ticks := time.NewTicker(every)
	defer ticks.Stop()
	// good is when the state was last read, told when its absence was last logged.
	good, told := time.Now(), time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
		}
		err := c.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err == nil && !told.IsZero():
			c.log.Info("the state can be read again", "after", time.Since(good).Round(time.Second).String())
			fallthrough
		case err == nil:
			good, told = time.Now(), time.Time{}
		case time.Since(told) >= c.remind:
			c.log.Error("the state cannot be read; the last known one holds", "age", time.Since(good).Round(time.Second).String(), "error", err)
			told = time.Now()
		}
	}
}

func (c *Controller) follow(ctx context.Context) error {
	c.changes.Lock()
	defer c.changes.Unlock()
	ctx, cancel := context.WithTimeout(ctx, c.patience)
	defer cancel()
	return c.sync(ctx)
}

// begin makes a change the only one. Its time runs while it waits, so many that hang end together.
func (c *Controller) begin(ctx context.Context) (_ context.Context, end func()) {
	ctx, cancel := context.WithTimeout(ctx, c.patience)
	c.changes.Lock()
	return ctx, func() { c.changes.Unlock(); cancel() }
}

// Fix applies the spec of the operator's file unless it is the active one, and closes the other ways to change it.
func (c *Controller) Fix(ctx context.Context, spec *core.Spec) error {
	c.fixed = true
	for {
		r, err := c.store.Active(ctx)
		if err != nil {
			return err
		}
		expected := 0
		if r != nil {
			expected = r.ID
		}
		_, err = c.apply(ctx, spec, expected, "bootstrap", 0)
		var p *problem
		if errors.As(err, &p) && p.status == http.StatusConflict && ctx.Err() == nil {
			continue // another instance starts with the same file
		}
		return err
	}
}

// publish brings the stored suspensions into force and waits for the calls they cut. It takes them whatever their version
// is: a restored state counts up again to numbers that this instance has seen with another content.
func (c *Controller) publish(ctx context.Context) error {
	list, version, err := c.store.Suspensions(ctx)
	if err != nil {
		return err
	}
	if left := c.app.SetSuspensions(list, version); left > 0 {
		c.log.Error("some calls may still reach their vendor after a stop", "calls", left)
	}
	return nil
}

// reject records why a change was not made and returns the answer for its author. The change has not happened, so a
// failing audit is reported and does not replace the answer.
func (c *Controller) reject(ctx context.Context, r state.AuditRecord, status int, text string) error {
	if err := c.store.Audit(ctx, r); err != nil {
		c.log.Error("a refusal is not in the audit", "actor", r.Actor, "action", r.Action, "result", r.Result, "error", err)
	}
	return &problem{status, text}
}

// release believes a person about one attempt. What they looked up before says nothing about a later one.
func (c *Controller) release(ctx context.Context, id, attempt, by, reason string) error {
	err := state.ErrRunning
	if !c.app.Holds(attempt) {
		err = c.store.Release(ctx, id, attempt, by, reason)
	}
	refused := func(result string, status int, text string) error {
		return c.reject(ctx, state.AuditRecord{Actor: by, Action: "release", Target: state.ReleaseTarget(id, attempt), Result: result, Reason: reason}, status, text)
	}
	switch {
	case errors.Is(err, state.ErrNotFound):
		return refused("unknown", http.StatusNotFound, "no such reservation")
	case errors.Is(err, state.ErrOtherAttempt), errors.Is(err, state.ErrDone), errors.Is(err, state.ErrRunning):
		return refused("conflict", http.StatusConflict, err.Error()+"; nothing was released")
	}
	return err
}

// errUnreadable: the revision is there, but this binary does not accept its spec.
var errUnreadable = errors.New("the stored spec is not valid here")

func readRevision(r *state.Revision) (*core.Spec, error) {
	spec, err := core.ReadStored(r.Spec)
	if err != nil {
		return nil, fmt.Errorf("%w: revision %d: %w", errUnreadable, r.ID, err)
	}
	return spec, nil
}

// current is the stored revision, 0 with an empty spec before the first one.
func (c *Controller) current(ctx context.Context) (int, *core.Spec, error) {
	r, err := c.store.Active(ctx)
	if err != nil {
		return 0, nil, err
	}
	if r == nil {
		return 0, &core.Spec{APIVersion: core.APIVersion}, nil
	}
	spec, err := readRevision(r)
	return r.ID, spec, err
}

// problem is an error of the API.
type problem struct {
	status int
	text   string
}

func (p *problem) Error() string { return p.text }

type applied struct {
	Revision  int      `json:"revision"`
	Unchanged bool     `json:"unchanged,omitempty"`
	Changes   []string `json:"changes"`
}

// changesTo describes the way from the stored spec, `current`, to the next one. A stored spec this binary cannot read
// must not keep its replacement out.
func (c *Controller) changesTo(ctx context.Context, next *core.Spec) (revision int, current *core.Spec, unchanged bool, lines []string, err error) {
	revision, current, err = c.current(ctx)
	if errors.Is(err, errUnreadable) {
		return revision, nil, false, []string{fmt.Sprintf("! revision %d cannot be read here, so there is no comparison", revision)}, nil
	}
	if err != nil {
		return 0, nil, false, nil, err
	}
	running, _ := c.app.Active()
	if unchanged = revision > 0 && current.Hash() == next.Hash(); unchanged && running != revision {
		return revision, current, true, []string{fmt.Sprintf("! revision %d is stored and does not run", revision)}, nil
	}
	return revision, current, unchanged, Diff(current, next), nil
}

func (c *Controller) apply(ctx context.Context, document *core.Spec, expected int, by string, rollbackOf int) (*applied, error) {
	ctx, end := c.begin(ctx)
	defer end()
	record := state.AuditRecord{Actor: by, Action: state.ActionOf(rollbackOf), Revision: expected}
	reject := func(result string, status int, text string) error {
		record.Result = result
		return c.reject(ctx, record, status, text)
	}
	// What runs is what a restart would read.
	spec, err := core.ReadStored(document.Canonical())
	if err != nil {
		return nil, reject("invalid", http.StatusUnprocessableEntity, err.Error())
	}
	active, current, unchanged, changes, err := c.changesTo(ctx, spec)
	if err != nil {
		return nil, err
	}
	if active != expected {
		return nil, reject("conflict", http.StatusConflict, fmt.Sprintf("revision %d is active, not %d", active, expected))
	}
	if running, _ := c.app.Active(); unchanged && running == active {
		return &applied{Revision: active, Unchanged: true, Changes: []string{}}, nil
	}
	next, err := c.app.Prepare(spec)
	if err != nil {
		return nil, reject("invalid", http.StatusUnprocessableEntity, err.Error())
	}
	if unchanged {
		// The same revision, which did not run until now.
		record.Result = "activated"
		if err := c.store.Audit(ctx, record); err != nil {
			next.Close()
			return nil, err
		}
		if err := c.start(ctx, next, active); err != nil {
			return nil, err
		}
		return &applied{Revision: active, Unchanged: true, Changes: append(changes, fmt.Sprintf("  revision %d runs now", active))}, nil
	}
	r, err := c.put(ctx, current, state.Change{Spec: spec, Expected: expected, By: by, RollbackOf: rollbackOf})
	if err != nil {
		next.Close()
		if errors.Is(err, state.ErrConflict) {
			return nil, reject("conflict", http.StatusConflict, fmt.Sprintf("another instance has just replaced revision %d", expected))
		}
		return nil, err
	}
	if err := c.start(ctx, next, r.ID); err != nil {
		return nil, err
	}
	return &applied{Revision: r.ID, Changes: changes}, nil
}

// start runs a stored revision. The stops know its names before the first call can use them.
func (c *Controller) start(ctx context.Context, next *core.Snapshot, revision int) error {
	if err := c.publish(ctx); err != nil {
		next.Close()
		return err
	}
	c.app.Publish(next, revision)
	return nil
}

// put stores the change with the stops that follow it, anew when another instance has changed the stops meanwhile.
func (c *Controller) put(ctx context.Context, current *core.Spec, change state.Change) (*state.Revision, error) {
	for {
		list, version, err := c.store.Suspensions(ctx)
		if err != nil {
			return nil, err
		}
		change.Version, change.Suspensions = version, nil
		for _, x := range list {
			had := len(x.Forms)
			// The one that is being replaced too: a stop made while it could not be read knows only a name.
			if current != nil {
				x.Follow(current)
			}
			if x.Follow(change.Spec); len(x.Forms) > had {
				change.Suspensions = append(change.Suspensions, x)
			}
		}
		r, err := c.store.Put(ctx, change)
		if !errors.Is(err, core.ErrSuspensionsChanged) || ctx.Err() != nil {
			return r, err
		}
	}
}

// maxReason keeps what a person writes small beside the record it goes into.
const maxReason = 1000

var errLongReason = &problem{http.StatusBadRequest, fmt.Sprintf("reason may have %d bytes", maxReason)}

type suspendRequest struct {
	Kind    string        `json:"kind"`
	Target  string        `json:"target"`
	Reason  string        `json:"reason"`
	Expires core.Duration `json:"for,omitempty"`
}

type suspended struct {
	core.Suspension
	Warning string `json:"warning,omitempty"`
}

func newStop(q suspendRequest, by string, stated *core.Stated) (*suspended, error) {
	if q.Reason == "" || !slices.Contains(core.Kinds, q.Kind) || q.Target == "" || q.Expires < 0 {
		return nil, &problem{http.StatusBadRequest, "kind (upstream, principal or grant), target and reason are required"}
	}
	if len(q.Reason) > maxReason {
		return nil, errLongReason
	}
	x := &suspended{Suspension: core.Suspension{ID: strings.ToLower(rand.Text()[:12]), Kind: q.Kind, Target: q.Target, Reason: q.Reason, By: by, At: time.Now().UTC(), Stated: stated}}
	if q.Expires > 0 {
		t := x.At.Add(time.Duration(q.Expires))
		x.Expires = &t
	}
	return x, nil
}

func (c *Controller) suspend(ctx context.Context, q suspendRequest, by string) (*suspended, error) {
	x, err := newStop(q, by, nil)
	if err != nil {
		return nil, err
	}
	ctx, end := c.begin(ctx)
	defer end()
	if _, err := c.storeStop(ctx, x); err != nil {
		return nil, err
	}
	return x, c.publish(ctx)
}

// stopRecord is about a stop that was not made.
func stopRecord(x *suspended, result string) state.AuditRecord {
	return state.AuditRecord{Actor: x.By, Action: "suspend", Target: x.Kind + "/" + x.Target, Result: result, Reason: x.Reason, Stated: x.Stated}
}

// storeStop does it anew when another instance has replaced the revision whose names the stop had learned. When it fails
// and `uncertain` is true, the state may hold the stop nevertheless.
func (c *Controller) storeStop(ctx context.Context, x *suspended) (uncertain bool, err error) {
	for {
		revision, err := c.learn(ctx, x)
		if err != nil {
			return false, err
		}
		err = c.store.Suspend(ctx, x.Suspension, revision)
		if conflict := errors.Is(err, state.ErrConflict); !conflict || ctx.Err() != nil {
			return !conflict && !errors.Is(err, state.ErrFull), err
		}
	}
}

// learn gives the stop every name and shape its target has in the stored spec.
func (c *Controller) learn(ctx context.Context, x *suspended) (int, error) {
	revision, spec, err := c.current(ctx)
	switch {
	case errors.Is(err, errUnreadable):
		// A stop must work even when the stored spec cannot be read.
		c.log.Error("suspending without the spec", "error", err)
		x.Follow(&core.Spec{})
		x.Warning = "the stored spec cannot be read, so this stops the name alone: a repaired spec with another name escapes it"
	case err != nil:
		return 0, err
	case !x.Follow(spec) && !c.followRunning(x, spec):
		// In an incident a mistyped name must not look like a stop.
		return 0, c.reject(ctx, stopRecord(x, "unknown"),
			http.StatusNotFound, fmt.Sprintf("there is no %s %q; nothing was stopped", x.Kind, x.Target))
	}
	return revision, nil
}

// followRunning is for a target that has left the spec and still has calls in progress.
func (c *Controller) followRunning(x *suspended, spec *core.Spec) bool {
	forms := c.app.Running(x.Kind, x.Target)
	x.Forms = append(x.Forms, forms...)
	x.Follow(spec)
	return len(forms) > 0
}

func (c *Controller) resume(ctx context.Context, id, by string) error {
	ctx, end := c.begin(ctx)
	defer end()
	if err := c.endStop(ctx, id, by, nil); err != nil {
		return err
	}
	return c.publish(ctx)
}

var errNoSuspension = &problem{http.StatusNotFound, "no such suspension"}

func (c *Controller) endStop(ctx context.Context, id, by string, stated *core.Stated) error {
	err := c.store.Resume(ctx, id, by, stated)
	if errors.Is(err, state.ErrNotFound) {
		return errNoSuspension
	}
	return err
}

type status struct {
	Desired int                 `json:"desiredRevision"`
	Active  int                 `json:"activeRevision"`
	Binary  string              `json:"binary"`
	Modules []string            `json:"modules"`
	Secrets []core.SecretStatus `json:"secrets"`
	// Unwritten is how many calls with a daily limit have ended without the state knowing it yet.
	Unwritten int `json:"unwrittenOutcomes"`
}

func (c *Controller) status(ctx context.Context) (*status, error) {
	r, err := c.store.Active(ctx)
	if err != nil {
		return nil, err
	}
	desired := 0
	if r != nil {
		desired = r.ID
	}
	active, _ := c.app.Active()
	return &status{Desired: desired, Active: active, Binary: core.Binary(), Modules: core.Modules(), Secrets: c.app.Secrets.Status(), Unwritten: c.app.Unwritten()}, nil
}
