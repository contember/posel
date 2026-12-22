package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

func init() { caddy.RegisterModule(new(App)) }

// App is Caddy's `posel` app. It owns the secrets, the active snapshot and the suspensions.
type App struct {
	Providers map[string]json.RawMessage `json:"providers,omitempty"`
	Refresh   caddy.Duration             `json:"refresh,omitempty"`
	MaxStale  caddy.Duration             `json:"maxStaleness,omitempty"`
	Network   *Network                   `json:"network,omitempty"`
	// Spec is the active document of a standalone instance; a managed one gets it from its management.
	Spec          *Spec           `json:"spec,omitempty"`
	ManagementRaw json.RawMessage `json:"management,omitempty" caddy:"namespace=posel.management inline_key=mode"`

	Secrets *Secrets `json:"-"`
	Tokens  *Tokens  `json:"-"`

	ctx        caddy.Context
	log        *zap.Logger
	access     *zap.Logger
	sharedKey  string
	management Management
	// exchange opens a new connection every time, so a login is never repeated behind our back.
	exchange *http.Transport

	mu     sync.RWMutex
	active *Snapshot

	brake *brake
}

// Management brings the spec and the suspensions from a store or from another instance.
type Management interface {
	Run(app *App) error
	Stop()
}

// shared outlives a reload of Caddy's configuration: a new App with the same providers takes over the secrets and the
// vendors' tokens instead of asking for all of them again.
type shared struct {
	secrets *Secrets
	tokens  *Tokens
}

func (*shared) Destruct() error { return nil }

var sharedState = caddy.NewUsagePool()

const brakeKey = "brake"

// quietStandardLog withholds what libraries print through Go's global logger. net/http prints there the bytes a server
// sends on an idle connection, and those may repeat a credential.
func quietStandardLog() { log.SetOutput(withheld{}) }

type withheld struct{}

func (withheld) Write(p []byte) (int, error) {
	caddy.Log().Named("posel").Warn("a library's message was withheld, it may quote a vendor", zap.Int("length", len(p)))
	return len(p), nil
}

func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel", New: func() caddy.Module { return new(App) }}
}

// FromContext gives a module the app it runs in.
func FromContext(ctx caddy.Context) (*App, error) {
	a, err := ctx.App("posel")
	if err != nil {
		return nil, err
	}
	return a.(*App), nil
}

func (a *App) Provision(ctx caddy.Context) error {
	a.ctx, a.log = ctx, ctx.Logger()
	a.access = a.log.Named("access")
	if a.Refresh <= 0 {
		a.Refresh = caddy.Duration(time.Minute)
	}
	if a.MaxStale <= 0 {
		a.MaxStale = caddy.Duration(15 * time.Minute)
	}
	if a.Network == nil {
		a.Network = &Network{}
	}
	if err := a.Network.provision(); err != nil {
		return fmt.Errorf("network: %w", err)
	}
	a.exchange = a.Network.newTransport(&tls.Config{MinVersion: tls.VersionTLS12}, false, tokenTimeout)
	config, err := json.Marshal([]any{a.Providers, a.Refresh, a.MaxStale})
	if err != nil {
		return err
	}
	a.sharedKey = fmt.Sprintf("%x", sha256.Sum256(config))
	providers := map[string]SecretProvider{}
	for scheme, raw := range a.Providers {
		if providers[scheme], err = loadInline[SecretProvider](ctx, "posel.secrets", raw); err != nil {
			return fmt.Errorf("provider %s: %w", scheme, err)
		}
	}
	state, _, err := sharedState.LoadOrNew(a.sharedKey, func() (caddy.Destructor, error) {
		return &shared{NewSecrets(providers, time.Duration(a.Refresh), time.Duration(a.MaxStale), caddy.Log().Named("posel.secrets")), NewTokens()}, nil
	})
	if err != nil {
		return err
	}
	a.Secrets, a.Tokens = state.(*shared).secrets, state.(*shared).tokens
	stop, _, err := sharedState.LoadOrNew(brakeKey, func() (caddy.Destructor, error) {
		return &brake{calls: map[*Decision]context.CancelCauseFunc{}}, nil
	})
	if err != nil {
		return err
	}
	a.brake = stop.(*brake)
	quietStandardLog()
	if a.ManagementRaw != nil {
		if a.Spec != nil {
			return errors.New("a managed instance takes no spec in the bootstrap")
		}
		m, err := ctx.LoadModule(a, "ManagementRaw")
		if err != nil {
			return err
		}
		a.management = m.(Management)
		return nil
	}
	if a.Spec != nil {
		if err := a.Spec.check(); err != nil {
			return err
		}
		a.active, err = a.build(a.Spec, 0)
	}
	return err
}

func (a *App) Start() error {
	if a.management != nil {
		return a.management.Run(a)
	}
	// Without management there is nobody to suspend or to resume.
	a.SetSuspensions(nil, nil)
	return nil
}

func (a *App) Stop() error {
	if a.management != nil {
		a.management.Stop()
	}
	return nil
}

func (a *App) Cleanup() error {
	a.swap(nil)
	// Caddy gives the standard logger back when it drops a configuration, after a reload the one still running.
	quietStandardLog()
	if a.brake != nil {
		if _, err := sharedState.Delete(brakeKey); err != nil {
			return err
		}
	}
	if a.sharedKey != "" {
		_, err := sharedState.Delete(a.sharedKey)
		return err
	}
	return nil
}

// Check builds the spec and throws the result away: the same check as Activate, without the effect.
func (a *App) Check(spec *Spec) error {
	s, err := a.build(spec, 0)
	if err == nil {
		s.cancel()
	}
	return err
}

// Activate builds the spec beside the running one and switches new requests to it. On an error nothing changes.
func (a *App) Activate(spec *Spec, revision int) error {
	s, err := a.build(spec, revision)
	if err != nil {
		return err
	}
	a.swap(s)
	a.log.Info("revision active", zap.Int("revision", revision))
	return nil
}

func (a *App) swap(next *Snapshot) {
	a.mu.Lock()
	old := a.active
	a.active = next
	a.mu.Unlock()
	if old != nil {
		go func() {
			old.inUse.Wait()
			old.cancel()
		}()
	}
}

func (a *App) acquire() (*Snapshot, *Failure) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.active == nil {
		return nil, RefuseStatus("not-ready", http.StatusServiceUnavailable)
	}
	a.active.inUse.Add(1)
	return a.active, nil
}

// Active is the revision and spec that requests see now.
func (a *App) Active() (int, *Spec) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.active == nil {
		return 0, nil
	}
	return a.active.Revision, a.active.Spec
}

// Explain judges a call without sending it. Without a body it says which grants would need to see one.
func (a *App) Explain(q *Request, contentType string, body []byte) (Verdict, error) {
	s, f := a.acquire()
	if f != nil {
		return Verdict{}, f
	}
	defer s.inUse.Done()
	u := s.upstreams[q.Upstream]
	if u == nil {
		return Verdict{Reason: "unknown-upstream"}, nil
	}
	q.HasBody = body != nil
	names, v := s.candidates(q)
	if v.Reason == "body-missing" {
		v.Reason = "needs-body"
		v.Detail = "the decision depends on: " + strings.Join(SortedKeys(s.Spec.Grants[v.Grant].Fields), ", ")
	}
	if len(names) == 0 {
		return v, nil
	}
	v = Verdict{Grant: names[0]}
	if body != nil && s.Spec.Grants[v.Grant].judgesBody() {
		doc, err := u.format.Read(contentType, body)
		if err != nil {
			return Verdict{Grant: v.Grant, Reason: "body-unreadable"}, nil
		}
		if v = s.judgeBody(names, doc); !v.Allowed() {
			return v, nil
		}
	}
	if f := a.brake.check(s.decided(q, v.Grant)); f != nil {
		return Verdict{Grant: v.Grant, Reason: f.Reason}, nil
	}
	return v, nil
}

// withoutValues keeps the cancellation of a context and drops the rest. reverse_proxy leaves a trace in it that would
// forward the headers of an interim answer to the caller, unmasked.
func withoutValues(ctx context.Context) (context.Context, func()) {
	bare, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, cancel)
	return bare, func() { stop(); cancel() }
}

// Do sends a request for an auth module, such as a login, under the same rules as any call: fixed HTTPS target,
// checked address, no redirect, one attempt.
func (a *App) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if err := a.Network.CheckOrigin("https://" + req.URL.Host); err != nil || req.URL.Scheme != "https" {
		return nil, errors.New("target not allowed")
	}
	bare, done := withoutValues(ctx)
	res, err := a.exchange.RoundTrip(req.WithContext(bare))
	if err != nil {
		done()
		return nil, err
	}
	res.Body = &closeHook{ReadCloser: res.Body, after: done}
	return res, nil
}

// Management gives the management API its other half.
func (a *App) Management() Management { return a.management }

// RefreshUpstream re-reads every secret an upstream refers to.
func (a *App) RefreshUpstream(ctx context.Context, name string) (map[string]string, error) {
	_, spec := a.Active()
	if spec == nil || spec.Upstreams[name] == nil {
		return nil, fmt.Errorf("no active upstream %q", name)
	}
	refs, err := a.references(spec.Upstreams[name])
	if err != nil {
		return nil, err
	}
	var sources []string
	for _, ref := range refs {
		if !slices.Contains(sources, ref.source()) {
			sources = append(sources, ref.source())
		}
	}
	return a.Secrets.Refresh(ctx, sources), nil
}

// Unreadable names the references of a spec that give no value now. It warns and does not refuse: one vendor's
// missing secret must not keep a revision for the others, or a rollback, from being applied.
func (a *App) Unreadable(ctx context.Context, spec *Spec) ([]string, error) {
	refs, err := a.references(spec)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ref := range refs {
		h, err := a.Secrets.Open(ref.String())
		if err != nil {
			return nil, err
		}
		if _, _, err := h.Get(ctx); err != nil {
			out = append(out, ref.String())
		}
		h.Close()
	}
	return out, nil
}

// references finds the secret references anywhere in a part of a spec, modules' configuration included.
func (a *App) references(part any) ([]Ref, error) {
	raw, err := json.Marshal(part)
	if err != nil {
		return nil, err
	}
	fields, err := FlattenJSON(raw)
	if err != nil {
		return nil, err
	}
	var out []Ref
	for _, f := range fields {
		if ref, err := ParseRef(f.Value); err == nil && a.Providers[ref.Scheme] != nil && !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// Modules lists what this binary can do, for the comparison with other instances.
func Modules() []string {
	var out []string
	for _, ns := range []string{"posel.auth", "posel.body", "posel.endpoint", "posel.identity", "posel.secrets"} {
		for _, m := range caddy.GetModules(ns) {
			out = append(out, string(m.ID))
		}
	}
	slices.Sort(out)
	return out
}

// Binary identifies the build.
func Binary() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	return strings.TrimSpace(info.Path + " " + settings["vcs.revision"])
}
