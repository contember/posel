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
	// CallerTimeout is how long a caller may take to accept a part of the answer.
	CallerTimeout time.Duration
	Network       *Network
	// Ledger keeps daily limits. Without one, a spec that has any is refused.
	Ledger Ledger
}

// App owns the secrets, the active snapshot and the suspensions.
type App struct {
	Secrets *Secrets
	Network *Network
	Tokens  *Tokens

	log           *slog.Logger
	context       *Context
	callerTimeout time.Duration
	// exchange opens a new connection every time, so a module's own request is never repeated behind our back.
	exchange *http.Transport
	brake    *brake
	pace     *pace
	ledger   Ledger
	settler  *settler
	tally    *tally

	mu     sync.RWMutex
	active *Snapshot
}

const (
	exchangeTimeout = 10 * time.Second
	// DefaultCallerTimeout bounds a caller that is slow to send a request or to take an answer.
	DefaultCallerTimeout = 30 * time.Second
)

// New prepares an app without a spec: every call is refused until Activate.
func New(config Config, logger *slog.Logger) (*App, error) {
	a := &App{log: logger, Network: config.Network, Tokens: NewTokens(), brake: newBrake(), pace: newPace(), callerTimeout: config.CallerTimeout, ledger: config.Ledger, settler: newSettler(config.Ledger, logger), tally: newTally(time.Now())}
	if a.Network == nil {
		a.Network = &Network{}
	}
	if err := a.Network.provision(); err != nil {
		return nil, fmt.Errorf("network: %w", err)
	}
	a.exchange = a.Network.newTransport(false)
	a.exchange.ResponseHeaderTimeout = exchangeTimeout
	if config.Refresh <= 0 {
		config.Refresh = time.Minute
	}
	if config.MaxStale <= 0 {
		config.MaxStale = 15 * time.Minute
	}
	if a.callerTimeout <= 0 {
		a.callerTimeout = DefaultCallerTimeout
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
	a.Secrets = NewSecrets(providers, config.Refresh, config.MaxStale, logger)
	log.SetFlags(0)
	log.SetOutput(withheld{logger})
	return a, nil
}

// LibraryLog is for libraries that take a logger of their own.
func (a *App) LibraryLog() *log.Logger { return log.New(withheld{a.log}, "", 0) }

// Close releases everything. No call may be running.
func (a *App) Close() {
	a.Publish(nil, 0)
	a.settler.close()
	a.context.close()
}

// Stop refuses new calls and ends the running ones, so their callers still learn whether the vendor may have them.
func (a *App) Stop() { a.brake.stop() }

// Check says whether the spec can run and lists the secrets it needs, without reading any.
func (a *App) Check(spec *Spec) ([]Ref, error) {
	s, err := a.build(spec, true)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var refs []Ref
	for _, h := range s.context.secrets {
		if !slices.Contains(refs, h.Ref) {
			refs = append(refs, h.Ref)
		}
	}
	return refs, nil
}

// Prepare builds the spec beside the running one, ready for Publish. What is not published must be closed.
func (a *App) Prepare(spec *Spec) (*Snapshot, error) { return a.build(spec, false) }

// Publish switches new requests to the snapshot. It cannot fail.
func (a *App) Publish(next *Snapshot, revision int) {
	if next != nil {
		next.Revision = revision
		a.log.Info("revision active", "revision", revision)
	}
	a.mu.Lock()
	old := a.active
	a.active = next
	a.mu.Unlock()
	if old != nil {
		go func() {
			old.inUse.Wait()
			old.Close()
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
		if v, _ = s.judgeBody(names, u, contentType, body, q.Target); !v.Allowed() {
			return v, nil
		}
	}
	if f := a.brake.check(s.Spec.decision(v.Grant)); f != nil {
		return Verdict{Grant: v.Grant, Reason: f.Reason}, nil
	}
	return v, nil
}

// Credentials says of each upstream in the running spec, which it returns too, whether its secrets are there: `ok`, `stale` when the last value
// still holds and cannot be read again, or `missing`, which stops the calls.
func (a *App) Credentials(ctx context.Context) (revision int, spec *Spec, byUpstream map[string]string) {
	s, f := a.acquire()
	if f != nil {
		return 0, nil, nil
	}
	// The snapshot keeps the secrets in use until the end.
	defer s.inUse.Done()
	out := map[string]string{}
	for name, u := range s.upstreams {
		out[name] = "ok"
		for _, h := range u.secrets {
			if _, _, err := h.Get(ctx); err != nil {
				out[name] = "missing"
				break
			}
			if h.stale() {
				out[name] = "stale"
			}
		}
	}
	return s.Revision, s.Spec, out
}

// Do sends a module's own request, such as one for an issuer's keys, under the same rules as any call: fixed HTTPS
// target, checked address, no redirect, one attempt.
func (a *App) Do(req *http.Request) (*http.Response, error) {
	if err := a.Network.CheckOrigin("https://" + req.URL.Host); err != nil || req.URL.Scheme != "https" {
		return nil, errors.New("target not allowed")
	}
	return a.exchange.RoundTrip(req)
}

// RefreshUpstream re-reads every secret of an upstream and says of each source how it went.
func (a *App) RefreshUpstream(ctx context.Context, name string) (outcome map[string]string, err error) {
	s, f := a.acquire()
	if f != nil {
		return nil, f
	}
	// The snapshot keeps the secrets in use until the end.
	defer s.inUse.Done()
	u := s.upstreams[name]
	if u == nil {
		return nil, nil
	}
	outcome = map[string]string{}
	for _, h := range u.secrets {
		if source := h.Ref.source(); outcome[source] == "" {
			outcome[source] = "ok"
			if h.reload(ctx) != nil {
				outcome[source] = "failed"
			}
		}
	}
	return outcome, nil
}

// Unreadable names the references that give no value now. It warns and does not refuse: one vendor's missing secret
// must not keep a revision for the others, or a rollback, from being applied.
func (a *App) Unreadable(ctx context.Context, refs []Ref) ([]string, error) {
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

// revision is set by a build without the repository, such as that of the image.
var revision string

// Binary identifies the build.
func Binary() string {
	if revision != "" {
		return revision
	}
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
