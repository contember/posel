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
)

// Controller changes the state and brings each change into effect.
type Controller struct {
	app   *core.App
	store state.Store
	roles map[string][]string
	log   *slog.Logger

	// changes makes check, store and activation of one change a single step.
	changes sync.Mutex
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
	return &Controller{app: app, store: store, roles: roles, log: log}, nil
}

// Restore takes over the stored state. Suspensions come first and do not depend on the spec, so they hold even when
// this binary cannot run the stored revision.
func (c *Controller) Restore(ctx context.Context) error {
	c.changes.Lock()
	defer c.changes.Unlock()
	if err := c.publish(ctx); err != nil {
		return err
	}
	active, spec, err := c.current(ctx)
	if err == nil && active == 0 {
		c.log.Warn("the state holds no revision, so no traffic is accepted; if this is not the first start, its totals, sent operations and suspensions are lost too")
		return nil
	}
	if err != nil && !errors.Is(err, errUnreadable) {
		return err
	}
	var next *core.Snapshot
	if err == nil {
		next, err = c.app.Prepare(spec)
	}
	if err == nil {
		c.app.Publish(next, active)
	} else {
		c.log.Error("the stored revision does not run here; no traffic is accepted", "revision", active, "error", err)
	}
	return nil
}

// publish brings the stored suspensions into force and waits for the calls they cut.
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
	c.changes.Lock()
	defer c.changes.Unlock()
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
		c.app.Publish(next, active)
		return &applied{Revision: active, Unchanged: true, Changes: append(changes, fmt.Sprintf("  revision %d runs now", active))}, nil
	}
	suspensions, _, err := c.store.Suspensions(ctx)
	if err != nil {
		next.Close()
		return nil, err
	}
	var changed []core.Suspension
	for _, x := range suspensions {
		had := len(x.Forms)
		// The one that is being replaced too: a stop made while it could not be read knows only a name.
		if current != nil {
			x.Follow(current)
		}
		if x.Follow(spec); len(x.Forms) > had {
			changed = append(changed, x)
		}
	}
	r, err := c.store.Put(ctx, spec, changed, expected, by, rollbackOf)
	if err != nil {
		next.Close()
		return nil, err
	}
	// The stops know the new names before the first call can use them.
	if err := c.publish(ctx); err != nil {
		next.Close()
		return nil, err
	}
	c.app.Publish(next, r.ID)
	return &applied{Revision: r.ID, Changes: changes}, nil
}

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

func (c *Controller) suspend(ctx context.Context, q suspendRequest, by string) (*suspended, error) {
	if q.Reason == "" || !slices.Contains(core.Kinds, q.Kind) || q.Target == "" || q.Expires < 0 {
		return nil, &problem{http.StatusBadRequest, "kind (upstream, principal or grant), target and reason are required"}
	}
	c.changes.Lock()
	defer c.changes.Unlock()
	x := &suspended{Suspension: core.Suspension{ID: strings.ToLower(rand.Text()[:12]), Kind: q.Kind, Target: q.Target, Reason: q.Reason, By: by, At: time.Now().UTC()}}
	if q.Expires > 0 {
		t := x.At.Add(time.Duration(q.Expires))
		x.Expires = &t
	}
	if _, spec, err := c.current(ctx); err != nil {
		// A stop must work even when the stored spec cannot be read.
		c.log.Error("suspending without the spec", "error", err)
		x.Follow(&core.Spec{})
		x.Warning = "the stored spec cannot be read, so this stops the name alone: a repaired spec with another name escapes it"
	} else if !x.Follow(spec) && !c.followRunning(x, spec) {
		// In an incident a mistyped name must not look like a stop.
		return nil, c.reject(ctx, state.AuditRecord{Actor: by, Action: "suspend", Target: q.Kind + "/" + q.Target, Result: "unknown", Reason: q.Reason},
			http.StatusNotFound, fmt.Sprintf("there is no %s %q; nothing was stopped", q.Kind, q.Target))
	}
	if err := c.store.Suspend(ctx, x.Suspension); err != nil {
		return nil, err
	}
	return x, c.publish(ctx)
}

// followRunning is for a target that has left the spec and still has calls in progress.
func (c *Controller) followRunning(x *suspended, spec *core.Spec) bool {
	forms := c.app.Running(x.Kind, x.Target)
	x.Forms = append(x.Forms, forms...)
	x.Follow(spec)
	return len(forms) > 0
}

func (c *Controller) resume(ctx context.Context, id, by string) error {
	c.changes.Lock()
	defer c.changes.Unlock()
	if err := c.store.Resume(ctx, id, by); errors.Is(err, state.ErrNotFound) {
		return &problem{http.StatusNotFound, "no such suspension"}
	} else if err != nil {
		return err
	}
	return c.publish(ctx)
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
