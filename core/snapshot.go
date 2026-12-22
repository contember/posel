package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// IdentitySource proves who calls. Modules live in the namespace `posel.identity`.
type IdentitySource interface {
	// Identify returns the proven subject, or "" when the request carries no proof of this kind. An error means that
	// there is a proof and it is wrong.
	Identify(r *http.Request) (string, error)
}

// Endpoint answers a call inside Posel, for operations that are not a forwarded request: minting a short-lived token,
// receiving a new credential. Modules live in the namespace `posel.endpoint`.
type Endpoint interface {
	Serve(w http.ResponseWriter, r *http.Request, d *Decision) error
}

// Snapshot is one revision of the spec, built and ready. Requests hold on to the snapshot they started with.
type Snapshot struct {
	Revision int
	Spec     *Spec

	upstreams map[string]*builtUpstream
	hosts     map[string]string
	trusts    map[string]IdentitySource
	owners    map[Identity]string
	cancel    context.CancelFunc
	inUse     sync.WaitGroup
}

type builtUpstream struct {
	*Upstream
	format   BodyFormat
	endpoint Endpoint
	proxy    caddyhttp.MiddlewareHandler
}

// build loads every module of the spec in a context of its own, so a snapshot can come and go without a reload of
// Caddy's configuration.
func (a *App) build(spec *Spec, revision int) (*Snapshot, error) {
	ctx, cancel := caddy.NewContext(a.ctx)
	s := &Snapshot{
		Revision: revision, Spec: spec, cancel: cancel,
		upstreams: map[string]*builtUpstream{}, hosts: map[string]string{}, trusts: map[string]IdentitySource{}, owners: map[Identity]string{},
	}
	if err := s.load(ctx); err != nil {
		cancel()
		return nil, err
	}
	return s, nil
}

func (s *Snapshot) load(ctx caddy.Context) error {
	var errs []error
	for _, name := range SortedKeys(s.Spec.Trust) {
		source, err := loadInline[IdentitySource](ctx, "posel.identity", s.Spec.Trust[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("trust %s: %w", name, err))
			continue
		}
		s.trusts[name] = source
	}
	for name, p := range s.Spec.Principals {
		for _, identity := range p.Identities {
			s.owners[identity] = name
		}
	}
	for _, name := range SortedKeys(s.Spec.Upstreams) {
		u := s.Spec.Upstreams[name]
		b := &builtUpstream{Upstream: u}
		if err := b.load(ctx, name); err != nil {
			errs = append(errs, fmt.Errorf("upstream %s: %w", name, err))
			continue
		}
		s.upstreams[name] = b
		for _, h := range u.hosts() {
			s.hosts[h] = name
		}
	}
	return errors.Join(errs...)
}

func (b *builtUpstream) load(ctx caddy.Context, name string) error {
	var err error
	if b.Body != nil {
		if b.format, err = loadInline[BodyFormat](ctx, "posel.body", b.Body); err != nil {
			return err
		}
	}
	if b.Upstream.Endpoint != nil {
		b.endpoint, err = loadInline[Endpoint](ctx, "posel.endpoint", b.Upstream.Endpoint)
		return err
	}
	transport, err := json.Marshal(struct {
		Protocol string `json:"protocol"`
		ID       string `json:"upstream"`
		*Upstream
	}{"posel", name, b.Upstream})
	if err != nil {
		return err
	}
	origin, err := ParseOrigin(b.Origin)
	if err != nil {
		return err
	}
	dial := origin.Host
	if origin.Port() == "" {
		dial += ":443"
	}
	config, err := json.Marshal(map[string]any{
		"transport": json.RawMessage(transport),
		// The transport takes the address from its own origin; reverse_proxy insists on having one.
		"upstreams": []map[string]string{{"dial": dial}},
	})
	if err != nil {
		return err
	}
	mod, err := ctx.LoadModuleByID("http.handlers.reverse_proxy", config)
	if err != nil {
		return err
	}
	b.proxy = mod.(caddyhttp.MiddlewareHandler)
	return nil
}

// loadInline loads `{module: name, …}` from a namespace.
func loadInline[T any](ctx caddy.Context, namespace string, raw json.RawMessage) (T, error) {
	var zero T
	var config map[string]json.RawMessage
	if err := json.Unmarshal(raw, &config); err != nil {
		return zero, err
	}
	var name string
	if err := json.Unmarshal(config["module"], &name); err != nil || name == "" {
		return zero, errors.New("`module` must name the module")
	}
	delete(config, "module")
	rest, err := json.Marshal(config)
	if err != nil {
		return zero, err
	}
	mod, err := ctx.LoadModuleByID(namespace+"."+name, rest)
	if err != nil {
		return zero, err
	}
	typed, ok := mod.(T)
	if !ok {
		return zero, fmt.Errorf("module %s.%s has the wrong type", namespace, name)
	}
	return typed, nil
}

// identify maps the proofs of a request to one principal. Two proofs of different principals are refused.
func (s *Snapshot) identify(r *http.Request) (string, []Identity, *Failure) {
	principal := ""
	var proven []Identity
	for _, name := range SortedKeys(s.trusts) {
		subject, err := s.trusts[name].Identify(r)
		if err != nil {
			return "", nil, RefuseStatus("identity-invalid", http.StatusUnauthorized)
		}
		if subject == "" {
			continue
		}
		who := Identity{Trust: name, Subject: subject}
		owner, ok := s.owners[who]
		if !ok {
			return "", nil, RefuseStatus("identity-unknown", http.StatusUnauthorized)
		}
		if principal != "" && principal != owner {
			return "", nil, RefuseStatus("identity-ambiguous", http.StatusUnauthorized)
		}
		principal, proven = owner, append(proven, who)
	}
	if principal == "" {
		return "", nil, RefuseStatus("identity-missing", http.StatusUnauthorized)
	}
	return principal, proven, nil
}

// decided describes a judged request to the brake, for explain.
func (s *Snapshot) decided(q *Request, grant string) *Decision {
	g := s.Spec.Grants[grant]
	return &Decision{
		Principal: q.Principal, Upstream: q.Upstream, Method: q.Method, Grant: grant,
		place: s.Spec.Upstreams[q.Upstream].place(), identities: s.Spec.Principals[g.Principal].Identities, pattern: g.Path,
	}
}

// Request is what the rules judge.
type Request struct {
	Principal, Upstream, Method, Subject string
	Target                               *Target
	// HasBody is known before the body is read; Document only after.
	HasBody  bool
	Document *Document
}

// Verdict of one grant. Detail names the field at fault and is only for explain: it may be the caller's text.
type Verdict struct {
	Grant  string `json:"grant,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Allowed is decided by the reason alone: a refusal names its grant too.
func (v Verdict) Allowed() bool { return v.Reason == "" }

// candidates are the grants that match everything known without the body, or the closest reason why there is none.
func (s *Snapshot) candidates(q *Request) ([]string, Verdict) {
	var out []string
	miss := Verdict{Reason: "no-grant"}
	for _, name := range SortedKeys(s.Spec.Grants) {
		g := s.Spec.Grants[name]
		if g.Principal != q.Principal || g.Upstream != q.Upstream || g.Method != q.Method || !g.matchPath(q.Target) {
			continue
		}
		if field := g.Query.check(paramFields(q.Target.Query)); field != "" {
			miss = Verdict{name, "query-refused", field}
			continue
		}
		if q.Subject != "" && !slices.Contains(g.Subjects, q.Subject) || q.Subject == "" && len(g.Subjects) > 0 {
			miss = Verdict{name, "subject-refused", q.Subject}
			continue
		}
		if q.HasBody && !g.UncheckedBody && !g.judgesBody() {
			miss = Verdict{name, "body-refused", ""}
			continue
		}
		if !q.HasBody && g.judgesBody() {
			miss = Verdict{name, "body-missing", ""}
			continue
		}
		out = append(out, name)
	}
	return out, miss
}

func (g *Grant) judgesBody() bool { return g.Operation != "" || g.Fields != nil }

// judgeBody picks the grant among the candidates once the body is read.
func (s *Snapshot) judgeBody(names []string, doc *Document) Verdict {
	miss := Verdict{Reason: "no-grant"}
	for _, name := range names {
		g := s.Spec.Grants[name]
		if g.Operation != doc.Operation {
			miss = Verdict{name, "operation-refused", doc.Operation}
			continue
		}
		if field := g.Fields.check(doc.Fields); field != "" {
			miss = Verdict{name, "field-refused", field}
			continue
		}
		return Verdict{Grant: name}
	}
	return miss
}
