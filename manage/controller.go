package manage

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/contember/posel/core"
	"github.com/contember/posel/modules/identity"
)

func init() {
	caddy.RegisterModule(new(Controller))
	caddy.RegisterModule(API{})
}

// The roles of the management API. A person can have several; none contains another.
const (
	Viewer      = "viewer"
	Operator    = "operator"
	Deployer    = "deployer"
	Auditor     = "auditor"
	ReplicaRole = "replica"
)

// Controller owns the state. It may serve traffic itself, distribute the state to replicas, or both.
type Controller struct {
	State string `json:"state"`
	// Roles maps the URI SAN of a client certificate to what its holder may do.
	Roles map[string][]string `json:"roles"`

	app   *core.App
	store *Store
	log   *zap.Logger

	mu       sync.Mutex
	replicas map[string]*ReplicaStatus
	// refreshes counts operators' requests per upstream, so each replica repeats every request once.
	refreshes map[string]int
}

// stores keeps the file open across a reload of Caddy's configuration, when the old and the new app overlap.
var stores = caddy.NewUsagePool()

func (*Controller) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.management.controller", New: func() caddy.Module { return new(Controller) }}
}

func (c *Controller) Provision(ctx caddy.Context) error {
	c.log, c.replicas = ctx.Logger(), map[string]*ReplicaStatus{}
	c.refreshes = map[string]int{}
	if c.State == "" {
		return errors.New("state is required")
	}
	var err error
	if c.State, err = filepath.Abs(c.State); err != nil {
		return err
	}
	for who, roles := range c.Roles {
		if strings.HasSuffix(who, "/*") && !slices.Equal(roles, []string{ReplicaRole}) {
			return fmt.Errorf("%s: only replicas may be named by a pattern", who)
		}
		for _, r := range roles {
			if !slices.Contains([]string{Viewer, Operator, Deployer, Auditor, ReplicaRole}, r) {
				return fmt.Errorf("%s: unknown role %q", who, r)
			}
		}
	}
	s, _, err := stores.LoadOrNew(c.State, func() (caddy.Destructor, error) { return OpenStore(c.State) })
	if err != nil {
		return err
	}
	c.store = s.(*Store)
	return nil
}

func (c *Controller) Cleanup() error {
	if c.store == nil {
		return nil
	}
	_, err := stores.Delete(c.State)
	return err
}

// Run takes over the stored state. Suspensions come first and do not depend on the spec, so they hold even when this
// binary cannot run the stored revision.
func (c *Controller) Run(app *core.App) error {
	c.app = app
	c.store.changes.Lock()
	defer c.store.changes.Unlock()
	c.store.live[app] = true
	if err := c.publish(); err != nil {
		delete(c.store.live, app)
		return err
	}
	active := c.store.Active()
	if active == 0 {
		return nil
	}
	spec, err := c.store.SpecOf(active)
	if err == nil {
		err = app.Activate(spec, active)
	}
	if err != nil {
		c.log.Error("the stored revision does not run here; no traffic is accepted", zap.Int("revision", active), zap.Error(err))
	}
	return nil
}

func (c *Controller) Stop() {
	c.store.changes.Lock()
	defer c.store.changes.Unlock()
	delete(c.store.live, c.app)
}

// has checks a role. Replicas come and go, so theirs may be given to `…/*`, one part of a path.
func (c *Controller) has(who, role string) bool {
	return slices.Contains(c.Roles[who], role) || slices.Contains(c.Roles[who[:strings.LastIndex(who, "/")+1]+"*"], role)
}

func (c *Controller) publish() error {
	list, _, err := c.store.Suspensions()
	if err == nil {
		for app := range c.store.live {
			app.SetSuspensions(list, nil)
		}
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
	c.store.changes.Lock()
	defer c.store.changes.Unlock()
	active := c.store.Active()
	current, err := c.store.SpecOf(active)
	if err != nil {
		return nil, err
	}
	if active != expected {
		_ = c.store.Audit(AuditRecord{Actor: by, Action: "apply", Revision: expected, Result: "conflict"})
		return nil, &problem{http.StatusConflict, fmt.Sprintf("revision %d is active, not %d", active, expected)}
	}
	if active > 0 && current.Hash() == spec.Hash() {
		return &applied{Revision: active, Unchanged: true, Changes: []string{}}, nil
	}
	// This request may have started before a reload that has replaced its app.
	if len(c.store.live) == 0 {
		return nil, &problem{http.StatusServiceUnavailable, "this controller has been replaced"}
	}
	for app := range c.store.live {
		if err := app.Check(spec); err != nil {
			_ = c.store.Audit(AuditRecord{Actor: by, Action: "apply", Result: "invalid"})
			return nil, &problem{http.StatusUnprocessableEntity, err.Error()}
		}
	}
	r, err := c.store.Put(spec, expected, by, rollbackOf)
	if errors.Is(err, errConflict) {
		return nil, &problem{http.StatusConflict, err.Error()}
	}
	if err != nil {
		return nil, err
	}
	for app := range c.store.live {
		if err := app.Activate(spec, r.ID); err != nil {
			return nil, &problem{http.StatusInternalServerError, "stored, but not active here: " + err.Error()}
		}
	}
	return &applied{Revision: r.ID, Changes: Diff(current, spec)}, nil
}

type suspendRequest struct {
	Kind    string         `json:"kind"`
	Target  string         `json:"target"`
	Reason  string         `json:"reason"`
	Expires caddy.Duration `json:"for,omitempty"`
}

func (c *Controller) suspend(q suspendRequest, by string) (*core.Suspension, error) {
	if q.Reason == "" || !slices.Contains([]string{"upstream", "principal", "grant"}, q.Kind) || q.Target == "" || q.Expires < 0 {
		return nil, &problem{http.StatusBadRequest, "kind (upstream, principal or grant), target and reason are required"}
	}
	c.store.changes.Lock()
	defer c.store.changes.Unlock()
	x := core.Suspension{ID: strings.ToLower(rand.Text()[:12]), Kind: q.Kind, Target: q.Target, Reason: q.Reason, By: by, At: time.Now().UTC()}
	if q.Expires > 0 {
		t := x.At.Add(time.Duration(q.Expires))
		x.Expires = &t
	}
	spec, err := c.store.SpecOf(c.store.Active())
	if err != nil {
		// A stop must work even when the stored spec cannot be read.
		c.log.Error("suspending without the spec", zap.Error(err))
	} else {
		x.Describe(spec)
	}
	if err := c.store.Suspend(x); err != nil {
		return nil, err
	}
	return &x, c.publish()
}

func (c *Controller) resume(id, by string) error {
	c.store.changes.Lock()
	defer c.store.changes.Unlock()
	if err := c.store.Resume(id, by); errors.Is(err, errNoSuspension) {
		return &problem{http.StatusNotFound, err.Error()}
	} else if err != nil {
		return err
	}
	return c.publish()
}

// Report is what a replica says about itself with every question for news.
type Report struct {
	Instance string   `json:"instance"`
	Binary   string   `json:"binary"`
	Modules  []string `json:"modules"`
	Active   int      `json:"active"`
	// Rejected is the last revision the replica could not run, and why.
	Rejected    int    `json:"rejected,omitempty"`
	RejectedFor string `json:"rejectedFor,omitempty"`
	Suspensions int    `json:"suspensionsRevision"`
}

// ReplicaStatus is a report with the time it came.
type ReplicaStatus struct {
	Report
	LastSync time.Time `json:"lastSync"`
	// Confirmed means that the replica runs the wanted revision and has told so recently.
	Confirmed bool `json:"confirmed"`
}

// Desired is the state a replica should have. Spec is left out when the replica has the revision already.
type Desired struct {
	Revision            int               `json:"revision"`
	Spec                json.RawMessage   `json:"spec,omitempty"`
	Suspensions         []core.Suspension `json:"suspensions"`
	SuspensionsRevision int               `json:"suspensionsRevision"`
	Refreshes           map[string]int    `json:"refreshes"`
}

const replicaFresh = 10 * time.Second

func (c *Controller) sync(r Report) (*Desired, error) {
	c.mu.Lock()
	c.replicas[r.Instance] = &ReplicaStatus{Report: r, LastSync: time.Now().UTC()}
	d := &Desired{Revision: c.store.Active(), Refreshes: maps.Clone(c.refreshes)}
	c.mu.Unlock()
	var err error
	if d.Suspensions, d.SuspensionsRevision, err = c.store.Suspensions(); err != nil {
		return nil, err
	}
	if d.Revision != r.Active && d.Revision > 0 {
		rev, err := c.store.Revision(d.Revision)
		if err != nil {
			return nil, err
		}
		d.Spec = rev.Spec
	}
	return d, nil
}

type status struct {
	Desired     int                 `json:"desiredRevision"`
	Active      int                 `json:"activeRevision"`
	Binary      string              `json:"binary"`
	Modules     []string            `json:"modules"`
	Suspensions int                 `json:"suspensionsRevision"`
	Secrets     []core.SecretStatus `json:"secrets"`
	Replicas    []ReplicaStatus     `json:"replicas"`
}

func (c *Controller) status() (*status, error) {
	active, _ := c.app.Active()
	s := &status{Desired: c.store.Active(), Active: active, Binary: core.Binary(), Modules: core.Modules(), Secrets: c.app.Secrets.Status(), Replicas: []ReplicaStatus{}}
	var err error
	if _, s.Suspensions, err = c.store.Suspensions(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, name := range core.SortedKeys(c.replicas) {
		r := *c.replicas[name]
		r.Confirmed = r.Active == s.Desired && r.Report.Suspensions == s.Suspensions && time.Since(r.LastSync) < replicaFresh
		s.Replicas = append(s.Replicas, r)
	}
	return s, nil
}

// API is the management API as a handler of Caddy's HTTP server. It stands on a listener of its own that requires a
// client certificate; Caddy's admin API stays off.
type API struct{ c *Controller }

func (API) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.posel_management", New: func() caddy.Module { return new(API) }}
}

func (a *API) Provision(ctx caddy.Context) error {
	app, err := core.FromContext(ctx)
	if err != nil {
		return err
	}
	c, ok := app.Management().(*Controller)
	if !ok {
		return errors.New("the management API needs a controller")
	}
	a.c = c
	return nil
}

type planRequest struct {
	Spec string `json:"spec"`
}

type applyRequest struct {
	Spec       string `json:"spec"`
	IfRevision *int   `json:"ifRevision"`
}

type rollbackRequest struct {
	To         int  `json:"to"`
	IfRevision *int `json:"ifRevision"`
}

type refreshRequest struct {
	Upstream string `json:"upstream"`
}

// ExplainRequest describes a call to judge.
type ExplainRequest struct {
	Principal   string  `json:"principal"`
	Upstream    string  `json:"upstream"`
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	Subject     string  `json:"subject,omitempty"`
	ContentType string  `json:"contentType,omitempty"`
	Body        *string `json:"body,omitempty"`
}

type explained struct {
	Allowed bool `json:"allowed"`
	core.Verdict
}

type route struct {
	role string
	run  func(a *API, r *http.Request, by string) (any, error)
}

var routes = map[string]route{
	"GET /v1/spec": {Viewer, func(a *API, _ *http.Request, _ string) (any, error) {
		r, err := a.c.store.Revision(a.c.store.Active())
		if r == nil && err == nil {
			return nil, &problem{http.StatusNotFound, "nothing applied yet"}
		}
		return r, err
	}},
	"GET /v1/status":    {Viewer, func(a *API, _ *http.Request, _ string) (any, error) { return a.c.status() }},
	"GET /v1/revisions": {Viewer, func(a *API, _ *http.Request, _ string) (any, error) { return a.c.store.Revisions() }},
	"GET /v1/suspensions": {Viewer, func(a *API, _ *http.Request, _ string) (any, error) {
		list, _, err := a.c.store.Suspensions()
		return list, err
	}},
	"POST /v1/explain": {Viewer, func(a *API, r *http.Request, _ string) (any, error) {
		var q ExplainRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		target, f := core.ParseTarget(q.Path)
		if f != nil {
			return explained{false, core.Verdict{Reason: f.Reason}}, nil
		}
		var body []byte
		if q.Body != nil {
			body = []byte(*q.Body)
		}
		v, err := a.c.app.Explain(&core.Request{Principal: q.Principal, Upstream: q.Upstream, Method: q.Method, Subject: q.Subject, Target: target}, q.ContentType, body)
		if err != nil {
			return nil, &problem{http.StatusServiceUnavailable, err.Error()}
		}
		return explained{v.Reason == "", v}, nil
	}},
	"POST /v1/validate": {Deployer, func(a *API, r *http.Request, _ string) (any, error) {
		_, err := a.readSpec(r)
		return map[string]bool{"valid": err == nil}, err
	}},
	"POST /v1/plan": {Deployer, func(a *API, r *http.Request, _ string) (any, error) {
		spec, err := a.readSpec(r)
		if err != nil {
			return nil, err
		}
		active := a.c.store.Active()
		current, err := a.c.store.SpecOf(active)
		if err != nil {
			return nil, err
		}
		changes := Diff(current, spec)
		missing, err := a.c.app.Unreadable(r.Context(), spec)
		if err != nil {
			return nil, err
		}
		out := applied{Revision: active, Unchanged: len(changes) == 0, Changes: append(changes, a.c.incapable(spec)...)}
		for _, ref := range missing {
			out.Changes = append(out.Changes, "! secret "+ref+" cannot be read")
		}
		return out, nil
	}},
	"POST /v1/apply": {Deployer, func(a *API, r *http.Request, by string) (any, error) {
		var q applyRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil {
			return nil, &problem{http.StatusBadRequest, "ifRevision is required"}
		}
		spec, err := core.ParseSpec([]byte(q.Spec))
		if err != nil {
			return nil, &problem{http.StatusUnprocessableEntity, err.Error()}
		}
		return a.c.apply(spec, *q.IfRevision, by, 0)
	}},
	"POST /v1/rollback": {Deployer, func(a *API, r *http.Request, by string) (any, error) {
		var q rollbackRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil || q.To < 1 {
			return nil, &problem{http.StatusBadRequest, "to and ifRevision are required"}
		}
		spec, err := a.c.store.SpecOf(q.To)
		if err != nil {
			return nil, &problem{http.StatusNotFound, err.Error()}
		}
		return a.c.apply(spec, *q.IfRevision, by, q.To)
	}},
	"POST /v1/suspensions": {Operator, func(a *API, r *http.Request, by string) (any, error) {
		var q suspendRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		return a.c.suspend(q, by)
	}},
	"DELETE /v1/suspensions/{id}": {Operator, func(a *API, r *http.Request, by string) (any, error) {
		return map[string]bool{"resumed": true}, a.c.resume(r.PathValue("id"), by)
	}},
	"POST /v1/refresh": {Operator, func(a *API, r *http.Request, by string) (any, error) {
		var q refreshRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		out, err := a.c.app.RefreshUpstream(r.Context(), q.Upstream)
		if err != nil {
			return nil, &problem{http.StatusNotFound, err.Error()}
		}
		a.c.mu.Lock()
		a.c.refreshes[q.Upstream]++
		a.c.mu.Unlock()
		return out, a.c.store.Audit(AuditRecord{Actor: by, Action: "refresh", Target: "upstream/" + q.Upstream, Result: "ok"})
	}},
	"GET /v1/audit": {Auditor, func(a *API, _ *http.Request, _ string) (any, error) { return a.c.store.AuditLog() }},
	"POST /v1/sync": {ReplicaRole, func(a *API, r *http.Request, by string) (any, error) {
		var q Report
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if by[strings.LastIndex(by, "/")+1:] != q.Instance || q.Instance == "" {
			return nil, &problem{http.StatusForbidden, "a replica reports under the last part of its certificate's URI only"}
		}
		return a.c.sync(q)
	}},
}

func (a *API) readSpec(r *http.Request) (*core.Spec, error) {
	var q planRequest
	if err := readJSON(r, &q); err != nil {
		return nil, err
	}
	spec, err := core.ParseSpec([]byte(q.Spec))
	if err == nil {
		err = a.c.app.Check(spec)
	}
	if err != nil {
		return nil, &problem{http.StatusUnprocessableEntity, err.Error()}
	}
	return spec, nil
}

// incapable warns about replicas that would refuse the spec for want of a module.
func (c *Controller) incapable(spec *core.Spec) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, name := range core.SortedKeys(c.replicas) {
		for _, m := range spec.Modules() {
			if !slices.Contains(c.replicas[name].Modules, m) {
				out = append(out, fmt.Sprintf("! replica %s has no module %s and will refuse this revision", name, m))
			}
		}
	}
	return out
}

func readJSON(r *http.Request, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err == nil {
		err = caddy.StrictUnmarshalJSON(raw, v)
	}
	if err != nil {
		return &problem{http.StatusBadRequest, err.Error()}
	}
	return nil
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request, _ caddyhttp.Handler) error {
	by, err := identity.CertificateSubject(r)
	if err != nil || by == "" {
		reply(w, http.StatusUnauthorized, map[string]string{"error": "a client certificate with one URI SAN is required"})
		return nil
	}
	mux := http.NewServeMux()
	for pattern, rt := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !a.c.has(by, rt.role) {
				_ = a.c.store.Audit(AuditRecord{Actor: by, Action: pattern, Result: "forbidden"})
				reply(w, http.StatusForbidden, map[string]string{"error": "the role " + rt.role + " is required"})
				return
			}
			out, err := rt.run(a, r, by)
			var p *problem
			switch {
			case errors.As(err, &p):
				reply(w, p.status, map[string]string{"error": p.text})
			case err != nil:
				a.c.log.Error("management request failed", zap.String("route", pattern), zap.Error(err))
				reply(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			default:
				reply(w, http.StatusOK, out)
			}
		})
	}
	mux.ServeHTTP(w, r)
	return nil
}

func reply(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		code, raw = http.StatusInternalServerError, []byte(`{"error":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

var (
	_ core.Management             = (*Controller)(nil)
	_ caddyhttp.MiddlewareHandler = (*API)(nil)
)
