package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"gopkg.in/yaml.v3"
)

const APIVersion = "posel/v1"

// Spec is the deployer's document: who may call what, where it goes and which credentials it gets. It holds
// references to secrets, never their values.
type Spec struct {
	APIVersion string                     `json:"apiVersion"`
	Trust      map[string]json.RawMessage `json:"trust,omitempty"`
	Principals map[string]*Principal      `json:"principals,omitempty"`
	Upstreams  map[string]*Upstream       `json:"upstreams,omitempty"`
	Grants     map[string]*Grant          `json:"grants,omitempty"`
}

type Principal struct {
	Identities []Identity `json:"identities"`
}

// Identity is a subject as one trust proves it: a role ARN of a token, a URI SAN of a certificate.
type Identity struct {
	Trust   string `json:"trust"`
	Subject string `json:"subject"`
}

// Upstream is one vendor account. It either forwards to Origin or, with Endpoint, is answered by a module here.
type Upstream struct {
	Origin   string            `json:"origin,omitempty"`
	Hosts    []string          `json:"hosts,omitempty"`
	TLS      *UpstreamTLS      `json:"tls,omitempty"`
	Auth     []json.RawMessage `json:"auth,omitempty" caddy:"namespace=posel.auth inline_key=module"`
	Endpoint json.RawMessage   `json:"endpoint,omitempty"`
	// Body names the format the grants' body rules are written for.
	Body           json.RawMessage `json:"body,omitempty"`
	MaxBody        int64           `json:"maxBody,omitempty"`
	AnswerTimeout  caddy.Duration  `json:"answerTimeout,omitempty"`
	PassSetCookies bool            `json:"passSetCookies,omitempty"`
	// PassHeaders names further headers of the caller that the vendor may get.
	PassHeaders []string `json:"passHeaders,omitempty"`
}

type UpstreamTLS struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	Passphrase  string `json:"passphrase,omitempty"`
	// Renegotiation accepts one TLS renegotiation, by which some servers ask for the certificate only after they
	// have read the path. It implies TLS 1.2.
	Renegotiation bool `json:"renegotiation,omitempty"`
}

// Grant allows one principal one operation. Everything it does not name is refused.
type Grant struct {
	Principal string `json:"principal"`
	Upstream  string `json:"upstream"`
	Method    string `json:"method"`
	// Path is matched segment by segment; `{name}` stands for one segment limited by Params.
	Path   string `json:"path"`
	Params Rules  `json:"params,omitempty"`
	Query  Rules  `json:"query,omitempty"`
	// Operation and Fields judge a body that the upstream's format has read.
	Operation string `json:"operation,omitempty"`
	Fields    Rules  `json:"fields,omitempty"`
	// UncheckedBody lets a body through unread. Without it and without Fields the request must have none.
	UncheckedBody bool `json:"uncheckedBody,omitempty"`
	// Subjects lists the accounts the call may act for, where the upstream's credentials have several.
	Subjects []string `json:"subjects,omitempty"`

	path []pathSegment
}

type pathSegment struct {
	literal string
	param   string
}

// ParseSpec reads the YAML document. Unknown fields, repeated keys and further documents are errors.
func ParseSpec(doc []byte) (*Spec, error) {
	var spec Spec
	if err := DecodeYAML(doc, &spec); err != nil {
		return nil, err
	}
	if spec.APIVersion != APIVersion {
		return nil, fmt.Errorf("apiVersion must be %q", APIVersion)
	}
	return &spec, spec.check()
}

// DecodeYAML goes through JSON, so module configuration keeps its raw form and Caddy decodes it with the same
// strictness as its own.
func DecodeYAML(doc []byte, target any) error {
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("yaml: only one document is allowed")
	}
	raw, err := json.Marshal(tree)
	if err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	return caddy.StrictUnmarshalJSON(raw, target)
}

var idPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (s *Spec) check() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	id := func(kind, name string) {
		if !idPattern.MatchString(name) {
			fail("%s %q: an ID is lowercase letters, digits and hyphens", kind, name)
		}
	}
	for name := range s.Trust {
		id("trust", name)
	}
	owner := map[Identity]string{}
	for _, name := range SortedKeys(s.Principals) {
		id("principal", name)
		if s.Principals[name] == nil {
			fail("principal %s is empty", name)
			continue
		}
		for _, identity := range s.Principals[name].Identities {
			if _, ok := s.Trust[identity.Trust]; !ok {
				fail("principal %s: unknown trust %q", name, identity.Trust)
			}
			if identity.Subject == "" {
				fail("principal %s: empty subject", name)
			}
			if other, taken := owner[identity]; taken {
				fail("principals %s and %s share the identity %s", other, name, identity.Subject)
			}
			owner[identity] = name
		}
	}
	hosts := map[string]string{}
	for _, name := range SortedKeys(s.Upstreams) {
		id("upstream", name)
		u := s.Upstreams[name]
		if u == nil {
			fail("upstream %s is empty", name)
			continue
		}
		if err := u.check(); err != nil {
			fail("upstream %s: %w", name, err)
			continue
		}
		for _, h := range u.hosts() {
			if other, taken := hosts[h]; taken {
				fail("upstreams %s and %s share the host %s", other, name, h)
			}
			hosts[h] = name
		}
	}
	for _, name := range SortedKeys(s.Grants) {
		id("grant", name)
		g := s.Grants[name]
		if g == nil {
			fail("grant %s is empty", name)
			continue
		}
		if s.Principals[g.Principal] == nil {
			fail("grant %s: unknown principal %q", name, g.Principal)
		}
		u := s.Upstreams[g.Upstream]
		if u == nil {
			fail("grant %s: unknown upstream %q", name, g.Upstream)
			continue
		}
		if err := g.prepare(u); err != nil {
			fail("grant %s: %w", name, err)
		}
	}
	return errors.Join(errs...)
}

func (u *Upstream) check() error {
	if (u.Origin == "") == (u.Endpoint == nil) {
		return errors.New("needs exactly one of origin and endpoint")
	}
	if u.Endpoint != nil && (u.TLS != nil || u.Auth != nil || len(u.Hosts) == 0) {
		return errors.New("an endpoint needs hosts and takes no tls or auth")
	}
	if u.Origin != "" {
		if _, err := ParseOrigin(u.Origin); err != nil {
			return err
		}
	}
	for _, h := range u.Hosts {
		if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "/@ *{") {
			return fmt.Errorf("host %q is not a plain lowercase host name", h)
		}
	}
	if u.TLS != nil {
		refs := []string{u.TLS.Certificate, u.TLS.Key}
		if u.TLS.Passphrase != "" {
			refs = append(refs, u.TLS.Passphrase)
		}
		for _, r := range refs {
			if _, err := ParseRef(r); err != nil {
				return err
			}
		}
	}
	if u.MaxBody < 0 || u.AnswerTimeout < 0 {
		return errors.New("a limit is negative")
	}
	return nil
}

// ParseOrigin accepts `https://host[:port]` alone.
func ParseOrigin(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.String() != "https://"+u.Host || strings.ToLower(u.Host) != u.Host || u.User != nil {
		return nil, fmt.Errorf("origin %q must be https://host[:port]", origin)
	}
	// One vendor has one spelling, or a suspension could be left by another.
	if !plainHost(u.Hostname()) {
		return nil, fmt.Errorf("origin %q: the host must be a plain ASCII name or an address in its shortest form", origin)
	}
	if port := u.Port(); port == "443" || strings.HasSuffix(u.Host, ":") || port != "" && !plainPort.MatchString(port) {
		return nil, fmt.Errorf("origin %q: leave out the default port and leading zeros", origin)
	}
	return u, nil
}

var (
	plainPort = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	hostName  = regexp.MustCompile(`^([a-z0-9_-]+\.)*[a-z0-9_-]+$`)
	// Some resolvers read such a name as an address: 127.1, 0x7f.1.
	numericName = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)
)

func plainHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		return address.String() == host && address.Zone() == "" && !address.Is4In6()
	}
	return hostName.MatchString(host) && !numericName.MatchString(host)
}

// place is what a suspension remembers of the upstream: where it leads, or where a module here answers.
func (u *Upstream) place() string {
	if u.Origin != "" {
		return u.Origin
	}
	return "here:" + strings.Join(slices.Sorted(slices.Values(u.Hosts)), ",")
}

// ParseEndpoint accepts a plain address of a token endpoint. A query could hide a credential in the spec.
func ParseEndpoint(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return nil, errors.New("an endpoint must be a plain https address without a query")
	}
	return u, nil
}

// hosts are the names a call may address the upstream by: the vendor's own, so an application only changes where it
// connects, or those the spec lists.
func (u *Upstream) hosts() []string {
	if len(u.Hosts) > 0 {
		return u.Hosts
	}
	origin, err := ParseOrigin(u.Origin)
	if err != nil {
		return nil
	}
	return []string{strings.TrimSuffix(origin.Host, ":443")}
}

var (
	methods      = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
	paramName    = regexp.MustCompile(`^\{([a-zA-Z][a-zA-Z0-9_]*)\}$`)
	defaultParam = regexp.MustCompile(`\A[A-Za-z0-9_-][A-Za-z0-9._~-]*\z`)
)

func (g *Grant) prepare(u *Upstream) error {
	if !slices.Contains(methods, g.Method) {
		return fmt.Errorf("method %q is not one of %v", g.Method, methods)
	}
	if !strings.HasPrefix(g.Path, "/") {
		return errors.New("path must start with /")
	}
	g.path = nil
	used := map[string]bool{}
	parts := strings.Split(g.Path[1:], "/")
	for i, part := range parts {
		if m := paramName.FindStringSubmatch(part); m != nil {
			if used[m[1]] {
				return fmt.Errorf("path parameter %s is used twice", m[1])
			}
			used[m[1]] = true
			g.path = append(g.path, pathSegment{param: m[1]})
			continue
		}
		decoded, ok := decodeSegment(part)
		if !ok || decoded == "." || decoded == ".." || strings.ContainsAny(part, "{}") || part == "" && i != len(parts)-1 {
			return fmt.Errorf("path segment %q is not canonical", part)
		}
		g.path = append(g.path, pathSegment{literal: part})
	}
	for name := range g.Params {
		if !used[name] {
			return fmt.Errorf("params.%s is not in the path", name)
		}
	}
	for label, rules := range map[string]Rules{"params": g.Params, "query": g.Query, "fields": g.Fields} {
		if err := rules.prepare(); err != nil {
			return fmt.Errorf("%s.%w", label, err)
		}
	}
	judged := g.Operation != "" || g.Fields != nil
	if judged && u.Body == nil {
		return errors.New("operation and fields need the upstream to name a body format")
	}
	if judged && g.UncheckedBody {
		return errors.New("uncheckedBody contradicts operation and fields")
	}
	return nil
}

func (g *Grant) matchPath(t *Target) bool {
	if len(t.Segments) != len(g.path) {
		return false
	}
	for i, want := range g.path {
		got := t.Segments[i]
		if want.param == "" {
			if t.raw[i] != want.literal {
				return false
			}
			continue
		}
		rule := g.Params[want.param]
		if rule == nil {
			// Without its own rule a parameter is a plain identifier, so `{id}` never covers `id:customMethod`.
			if !defaultParam.MatchString(got) {
				return false
			}
			continue
		}
		if got == "" || !rule.allows(Field{Value: got}) {
			return false
		}
	}
	return true
}

// Canonical is the spec as the store, the diff and the hash see it: independent of YAML layout and key order.
func (s *Spec) Canonical() []byte {
	raw, err := json.Marshal(s)
	if err != nil {
		panic(err) // the spec was itself decoded from JSON
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		panic(err)
	}
	out, err := json.Marshal(tree)
	if err != nil {
		panic(err)
	}
	return out
}

func (s *Spec) Hash() string {
	sum := sha256.Sum256(s.Canonical())
	return hex.EncodeToString(sum[:])
}

// Modules lists the modules the spec needs.
func (s *Spec) Modules() []string {
	need := map[string]bool{}
	add := func(namespace string, raw json.RawMessage) {
		var m struct {
			Module string `json:"module"`
		}
		if raw != nil && json.Unmarshal(raw, &m) == nil {
			need[namespace+"."+m.Module] = true
		}
	}
	for _, t := range s.Trust {
		add("posel.identity", t)
	}
	for _, u := range s.Upstreams {
		add("posel.body", u.Body)
		add("posel.endpoint", u.Endpoint)
		for _, a := range u.Auth {
			add("posel.auth", a)
		}
	}
	return SortedKeys(need)
}

// SortedKeys makes messages and builds repeatable.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
