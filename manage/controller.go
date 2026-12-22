// Package manage keeps the state of an instance (revisions of the spec, suspensions, the audit), serves the management
// API over it and is the API's client.
package manage

import (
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
	store *Store
	roles map[string][]string
	log   *slog.Logger

	// changes makes check, store and activation of one change a single step.
	changes sync.Mutex
}

// NewController takes the roles as a map from the URI SAN of a client certificate to what its holder may do.
func NewController(app *core.App, store *Store, roles map[string][]string, log *slog.Logger) (*Controller, error) {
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
func (c *Controller) Restore() error {
	c.changes.Lock()
	defer c.changes.Unlock()
	if err := c.publish(); err != nil {
		return err
	}
	active, err := c.store.Active()
	if err != nil || active == 0 {
		return err
	}
	spec, err := c.store.SpecOf(active)
	if err == nil {
		err = c.app.Activate(spec, active)
	}
	if err != nil {
		c.log.Error("the stored revision does not run here; no traffic is accepted", "revision", active, "error", err)
	}
	return nil
}

func (c *Controller) publish() error {
	list, err := c.store.Suspensions()
	if err == nil {
		c.app.SetSuspensions(list)
	}
	return err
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

func (c *Controller) apply(spec *core.Spec, expected int, by string, rollbackOf int) (*applied, error) {
	c.changes.Lock()
	defer c.changes.Unlock()
	active, current, err := c.store.Current()
	if err != nil {
		return nil, err
	}
	if active != expected {
		err := c.store.Audit(AuditRecord{Actor: by, Action: "apply", Revision: expected, Result: "conflict"})
		return nil, errors.Join(err, &problem{http.StatusConflict, fmt.Sprintf("revision %d is active, not %d", active, expected)})
	}
	if active > 0 && current.Hash() == spec.Hash() {
		return &applied{Revision: active, Unchanged: true, Changes: []string{}}, nil
	}
	if err := c.app.Check(spec); err != nil {
		audited := c.store.Audit(AuditRecord{Actor: by, Action: "apply", Result: "invalid"})
		return nil, errors.Join(audited, &problem{http.StatusUnprocessableEntity, err.Error()})
	}
	r, err := c.store.Put(spec, expected, by, rollbackOf)
	if err != nil {
		return nil, err
	}
	if err := c.app.Activate(spec, r.ID); err != nil {
		return nil, &problem{http.StatusInternalServerError, "stored, but not active: " + err.Error()}
	}
	return &applied{Revision: r.ID, Changes: Diff(current, spec)}, nil
}

type suspendRequest struct {
	Kind    string        `json:"kind"`
	Target  string        `json:"target"`
	Reason  string        `json:"reason"`
	Expires core.Duration `json:"for,omitempty"`
}

func (c *Controller) suspend(q suspendRequest, by string) (*core.Suspension, error) {
	if q.Reason == "" || !slices.Contains([]string{"upstream", "principal", "grant"}, q.Kind) || q.Target == "" || q.Expires < 0 {
		return nil, &problem{http.StatusBadRequest, "kind (upstream, principal or grant), target and reason are required"}
	}
	c.changes.Lock()
	defer c.changes.Unlock()
	x := core.Suspension{ID: strings.ToLower(rand.Text()[:12]), Kind: q.Kind, Target: q.Target, Reason: q.Reason, By: by, At: time.Now().UTC()}
	if q.Expires > 0 {
		t := x.At.Add(time.Duration(q.Expires))
		x.Expires = &t
	}
	if _, spec, err := c.store.Current(); err != nil {
		// A stop must work even when the stored spec cannot be read.
		c.log.Error("suspending without the spec", "error", err)
	} else {
		x.Describe(spec)
	}
	if err := c.store.Suspend(x); err != nil {
		return nil, err
	}
	return &x, c.publish()
}

func (c *Controller) resume(id, by string) error {
	c.changes.Lock()
	defer c.changes.Unlock()
	if err := c.store.Resume(id, by); errors.Is(err, errNoSuspension) {
		return &problem{http.StatusNotFound, err.Error()}
	} else if err != nil {
		return err
	}
	return c.publish()
}

type status struct {
	Desired int                 `json:"desiredRevision"`
	Active  int                 `json:"activeRevision"`
	Binary  string              `json:"binary"`
	Modules []string            `json:"modules"`
	Secrets []core.SecretStatus `json:"secrets"`
}

func (c *Controller) status() (*status, error) {
	desired, err := c.store.Active()
	if err != nil {
		return nil, err
	}
	active, _ := c.app.Active()
	return &status{Desired: desired, Active: active, Binary: core.Binary(), Modules: core.Modules(), Secrets: c.app.Secrets.Status()}, nil
}
