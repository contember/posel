// Package core judges calls by a spec, adds the credentials and sends each allowed call once.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

// Config is the operator's part: where secrets come from and the bounds no spec can cross.
type Config struct {
	Providers map[string]json.RawMessage
	// Refresh is how often a secret is read again, MaxStale how long one may be used that can no longer be read.
	Refresh, MaxStale time.Duration
	Network           *Network
}

// App owns the secrets, the active snapshot and the suspensions.
type App struct {
	Secrets *Secrets
	Network *Network

	schemes []string
	log     *slog.Logger
	context *Context
	// exchange opens a new connection every time, so a module's own request is never repeated behind our back.
	exchange *http.Transport
	brake    *brake

	mu     sync.RWMutex
	active *Snapshot
}

const exchangeTimeout = 10 * time.Second

// New prepares an app without a spec: every call is refused until Activate.
func New(config Config, logger *slog.Logger) (*App, error) {
	a := &App{log: logger, Network: config.Network, brake: newBrake()}
	if a.Network == nil {
		a.Network = &Network{}
	}
	if err := a.Network.provision(); err != nil {
		return nil, fmt.Errorf("network: %w", err)
	}
	a.exchange = a.Network.newTransport(false, exchangeTimeout)
	if config.Refresh <= 0 {
		config.Refresh = time.Minute
	}
	if config.MaxStale <= 0 {
		config.MaxStale = 15 * time.Minute
	}
	a.context = &Context{App: a, Log: logger}
	providers := map[string]SecretProvider{}
	for _, scheme := range SortedKeys(config.Providers) {
		p, err := load[SecretProvider](a.context, "secrets", config.Providers[scheme])
		if err != nil {
			a.context.close()
			return nil, fmt.Errorf("provider %s: %w", scheme, err)
		}
		providers[scheme] = p
	}
	a.schemes = SortedKeys(providers)
	a.Secrets = NewSecrets(providers, config.Refresh, config.MaxStale, logger)
	log.SetFlags(0)
	log.SetOutput(withheld{logger})
	return a, nil
}

// LibraryLog is for libraries that take a logger of their own.
func (a *App) LibraryLog() *log.Logger { return log.New(withheld{a.log}, "", 0) }

// Close releases everything. No call may be running.
func (a *App) Close() {
	a.swap(nil)
	a.context.close()
}

// Stop refuses new calls and ends the running ones, so their callers still learn whether the vendor may have them.
func (a *App) Stop() { a.brake.stop() }

// Check builds the spec and throws the result away: the same check as Activate, without the effect.
func (a *App) Check(spec *Spec) error {
	s, err := a.build(spec, 0)
	if err == nil {
		s.close()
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
	a.log.Info("revision active", "revision", revision)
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
			old.close()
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
	if body != nil {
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

// Do sends a module's own request, such as one for an issuer's keys, under the same rules as any call: fixed HTTPS
// target, checked address, no redirect, one attempt.
func (a *App) Do(req *http.Request) (*http.Response, error) {
	if err := a.Network.CheckOrigin("https://" + req.URL.Host); err != nil || req.URL.Scheme != "https" {
		return nil, errors.New("target not allowed")
	}
	return a.exchange.RoundTrip(req)
}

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
	refs, err := a.references(spec.Upstreams)
	if err != nil {
		return nil, err
	}
	// All are opened first, so they load at the same time.
	var opened []*Secret
	defer func() {
		for _, h := range opened {
			h.Close()
		}
	}()
	for _, ref := range refs {
		h, err := a.Secrets.Open(ref.String())
		if err != nil {
			return nil, err
		}
		opened = append(opened, h)
	}
	var out []string
	for _, h := range opened {
		if _, _, err := h.Get(ctx); err != nil {
			out = append(out, h.Ref.String())
		}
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
		if ref, err := ParseRef(f.Value); err == nil && slices.Contains(a.schemes, ref.Scheme) && !slices.Contains(out, ref) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// Binary identifies the build.
func Binary() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return info.Main.Version
}
