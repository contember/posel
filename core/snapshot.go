package core

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
)

// IdentitySource proves who calls. Its modules are of the kind `identity`.
type IdentitySource interface {
	// Identify returns the proven subject, or "" when the request carries no proof for this source. An error means
	// that there is a proof and it is wrong, or ErrIdentityUnavailable that it cannot be judged now.
	Identify(r *http.Request) (string, error)
}

// ErrIdentityUnavailable says that the caller did nothing wrong and may try again.
var ErrIdentityUnavailable = errors.New("identity cannot be checked now")

// Snapshot is one revision of the spec, built and ready. Requests hold on to the snapshot they started with.
type Snapshot struct {
	Revision int
	Spec     *Spec

	context   *Context
	upstreams map[string]*builtUpstream
	// formats and transports are of the grants that have their own.
	formats    map[string]BodyFormat
	transports map[string]*transport
	hosts      map[string]string
	trusts     map[string]IdentitySource
	owners     map[Identity]string
	inUse      sync.WaitGroup
}

type builtUpstream struct {
	*Upstream
	format    BodyFormat
	transport *transport
	secrets   []*Secret
}

// build loads every module of the spec in a context of its own, so one snapshot can replace another while calls run.
func (a *App) build(spec *Spec, checking bool) (*Snapshot, error) {
	s := &Snapshot{
		Spec: spec, context: &Context{App: a, Log: a.log, checking: checking},
		upstreams: map[string]*builtUpstream{}, formats: map[string]BodyFormat{}, transports: map[string]*transport{}, hosts: map[string]string{}, trusts: map[string]IdentitySource{}, owners: map[Identity]string{},
	}
	if err := s.load(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close releases a snapshot that was never published.
func (s *Snapshot) Close() {
	for _, u := range s.upstreams {
		u.transport.close()
	}
	for _, t := range s.transports {
		t.close()
	}
	s.context.close()
}

func (s *Snapshot) load() error {
	var errs []error
	for _, name := range SortedKeys(s.Spec.Trust) {
		source, err := load[IdentitySource](s.context, "identity", s.Spec.Trust[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("trust %s: %w", name, err))
			continue
		}
		s.trusts[name] = source
	}
	for _, name := range SortedKeys(s.Spec.Grants) {
		if s.Spec.Grants[name].Daily != nil && s.context.App.ledger == nil {
			errs = append(errs, fmt.Errorf("grant %s: a daily limit needs an instance with management, which keeps the totals", name))
		}
	}
	for name, p := range s.Spec.Principals {
		for _, identity := range p.Identities {
			s.owners[identity] = name
		}
	}
	for _, name := range SortedKeys(s.Spec.Upstreams) {
		b := &builtUpstream{Upstream: s.Spec.Upstreams[name]}
		if err := b.load(s.context); err != nil {
			errs = append(errs, fmt.Errorf("upstream %s: %w", name, err))
			continue
		}
		s.upstreams[name] = b
		s.hosts[b.host()] = name
	}
	for _, name := range SortedKeys(s.Spec.Grants) {
		g := s.Spec.Grants[name]
		u := s.upstreams[g.Upstream]
		if u == nil {
			continue
		}
		if err := s.loadOwn(name, g, u); err != nil {
			errs = append(errs, fmt.Errorf("grant %s: %w", name, err))
			continue
		}
		format := s.format(u, name)
		if format == nil {
			continue
		}
		if known := format.Operations(); g.Operation != "" && !slices.Contains(known, g.Operation) || g.Operation == "" && g.Fields != nil && known != nil {
			errs = append(errs, fmt.Errorf("grant %s: operation %q is not one of %v", name, g.Operation, known))
		}
		if _, ok := format.(*JSONBody); !ok && g.Fields.limitsItems() != "" {
			errs = append(errs, fmt.Errorf("grant %s: fields.%s: maxItems is for the arrays of a JSON body", name, g.Fields.limitsItems()))
		}
	}
	return errors.Join(errs...)
}

// loadOwn makes what the grant has in place of the upstream's. Its secrets count among those of the upstream.
func (s *Snapshot) loadOwn(name string, g *Grant, u *builtUpstream) error {
	if g.Body != nil {
		format, err := load[BodyFormat](s.context, "body", g.Body)
		if err != nil {
			return err
		}
		s.formats[name] = format
	}
	if g.Auth != nil {
		first := len(s.context.secrets)
		t, err := newTransport(s.context, u.Upstream, g.Auth)
		if err != nil {
			return err
		}
		s.transports[name] = t
		u.secrets = append(u.secrets, s.context.secrets[first:]...)
	}
	return nil
}

func (s *Snapshot) format(u *builtUpstream, grant string) BodyFormat {
	if own := s.formats[grant]; own != nil {
		return own
	}
	return u.format
}

func (s *Snapshot) transport(u *builtUpstream, grant string) *transport {
	if own := s.transports[grant]; own != nil {
		return own
	}
	return u.transport
}

func (b *builtUpstream) load(ctx *Context) (err error) {
	if b.Body != nil {
		if b.format, err = load[BodyFormat](ctx, "body", b.Body); err != nil {
			return err
		}
	}
	first := len(ctx.secrets)
	b.transport, err = newTransport(ctx, b.Upstream, b.Auth)
	b.secrets = slices.Clone(ctx.secrets[first:])
	return err
}

// identify maps the proofs of a request to one principal. Two proofs of different principals are refused.
func (s *Snapshot) identify(r *http.Request) (string, []Identity, *Failure) {
	principal := ""
	var proven []Identity
	for _, name := range SortedKeys(s.trusts) {
		subject, err := s.trusts[name].Identify(r)
		if errors.Is(err, ErrIdentityUnavailable) {
			return "", nil, RefuseStatus("identity-unavailable", http.StatusServiceUnavailable)
		}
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
		reason := "identity-missing"
		if r.Header.Get("Authorization") != "" {
			reason = "identity-invalid" // a proof that no trust knows
		}
		return "", nil, RefuseStatus(reason, http.StatusUnauthorized)
	}
	return principal, proven, nil
}

// Request is what the rules judge.
type Request struct {
	Principal, Upstream, Method string
	Target                      *Target
	// HasBody is known before the body is read.
	HasBody bool
}

// Verdict of one grant. Detail names the field at fault and is only for explain: it may be the caller's text.
type Verdict struct {
	Grant  string `json:"grant,omitempty"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	// RefusedBy are all candidates of the request's operation when each refused its fields. Grant and Detail are of the last.
	RefusedBy []string `json:"refusedBy,omitempty"`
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
			miss = Verdict{Grant: name, Reason: "query-refused", Detail: field}
			continue
		}
		if q.HasBody && !g.judgesBody() {
			miss = Verdict{Grant: name, Reason: "body-refused"}
			continue
		}
		if !q.HasBody && g.judgesBody() {
			miss = Verdict{Grant: name, Reason: "body-missing"}
			continue
		}
		out = append(out, name)
	}
	return out, miss
}

// limited says whether the call may be one with a daily limit. Then its body tells whether it was sent before, and a
// stop must not answer without knowing that.
func (s *Snapshot) limited(d *Decision) bool {
	names, _ := s.candidates(&Request{Principal: d.Principal, Upstream: d.Upstream, Method: d.Method, Target: d.Target, HasBody: true})
	return slices.ContainsFunc(names, func(name string) bool { return s.Spec.Grants[name].Daily != nil })
}

func (g *Grant) judgesBody() bool { return g.Operation != "" || g.Fields != nil }

// judgeBody picks the grant among the candidates once the body is read.
func (s *Snapshot) judgeBody(names []string, u *builtUpstream, contentType string, raw []byte, target *Target) (Verdict, *Document) {
	miss := Verdict{Grant: names[0], Reason: "body-unreadable"}
	if int64(len(raw)) > u.maxBody() {
		miss.Reason = "body-too-large"
		return miss, nil
	}
	documents := map[BodyFormat]*Document{}
	for _, name := range names {
		format := s.format(u, name)
		doc, seen := documents[format]
		if !seen {
			var err error
			if doc, err = format.Read(contentType, raw); err != nil {
				doc = nil
			}
			documents[format] = doc
		}
		if doc == nil {
			continue
		}
		// Some servers merge the query with the body and let one win.
		for _, p := range target.Query {
			if doc.has(p.Name) {
				return Verdict{Grant: name, Reason: "query-refused", Detail: p.Name}, nil
			}
		}
		g := s.Spec.Grants[name]
		if g.Operation != doc.Operation {
			// A grant of the request's own operation says more about the refusal.
			if miss.RefusedBy == nil {
				miss = Verdict{Grant: name, Reason: "operation-refused", Detail: doc.Operation}
			}
			continue
		}
		if field := g.Fields.check(doc.Fields); field != "" {
			miss = Verdict{Grant: name, Reason: "field-refused", Detail: field, RefusedBy: append(miss.RefusedBy, name)}
			continue
		}
		return Verdict{Grant: name}, doc
	}
	return miss, nil
}

func (b *builtUpstream) maxBody() int64 {
	if b.MaxBody == nil {
		return defaultMaxBody
	}
	return *b.MaxBody
}
