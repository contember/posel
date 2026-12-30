package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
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
	Identities []Identity `json:"identities,omitempty"`
}

// Identity is a subject as one trust proves it: a role ARN of a token, a URI SAN of a certificate.
type Identity struct {
	Trust   string `json:"trust"`
	Subject string `json:"subject"`
}

// Upstream is one vendor account.
type Upstream struct {
	Origin string            `json:"origin"`
	Auth   []json.RawMessage `json:"auth,omitempty"`
	// Body names the format the grants' body rules are written for.
	Body          json.RawMessage `json:"body,omitempty"`
	MaxBody       *int64          `json:"maxBody,omitempty"`
	AnswerTimeout *Duration       `json:"answerTimeout,omitempty"`
	// Refusals are the statuses by which this vendor says that it did not carry a call out. They return the amount of a
	// daily limit; any other error answer proves nothing.
	Refusals []int `json:"refusals,omitempty"`
	// AnswerTypes are the media types, besides JSON, whose bodies the application gets. Of any other answer it gets the
	// status alone: an error page may spell the credential in a way that no mask knows.
	AnswerTypes []string `json:"answerTypes,omitempty"`
	// BinaryAnswers lets files pass as bytes. Without it every body that reaches the application is text.
	BinaryAnswers *BinaryAnswers `json:"binaryAnswers,omitempty"`
	// Calls bounds how many calls go out. Without it nothing does.
	Calls *Calls `json:"calls,omitempty"`
}

// BinaryAnswers are the types of files that one vendor may answer with, and how large such a file may be.
type BinaryAnswers struct {
	Types    []string `json:"types"`
	MaxBytes int64    `json:"maxBytes"`
}

// binaryTypes are the types an upstream may name as binary. The list guards against a mistake, not against a vendor:
// nobody checks that the bytes are what the type says. A document, whose text is compressed, is not on it.
var binaryTypes = []string{"audio/mpeg", "audio/wav", "image/jpeg", "image/png"}

func (b *BinaryAnswers) check() error {
	if len(b.Types) == 0 || b.MaxBytes < 1 {
		return errors.New("binaryAnswers: needs types and a maxBytes above zero")
	}
	for _, name := range b.Types {
		if !slices.Contains(binaryTypes, name) {
			return fmt.Errorf("binaryAnswers: %q is not one of %s", name, strings.Join(binaryTypes, ", "))
		}
	}
	return nil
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
	// Operation and Fields judge a body that the upstream's format has read. Without them the request must have none.
	Operation string `json:"operation,omitempty"`
	Fields    Rules  `json:"fields,omitempty"`
	// Auth and Body stand in place of the upstream's: a vendor may give one account several keys, or take JSON in one
	// operation and a file in another.
	Auth  []json.RawMessage `json:"auth,omitempty"`
	Body  json.RawMessage   `json:"body,omitempty"`
	Daily *Daily            `json:"daily,omitempty"`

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
	return spec.checked()
}

// ReadStored reads the form Canonical makes. A spec is activated only after it has gone through both, or a restart
// could change what is allowed.
func ReadStored(raw []byte) (*Spec, error) {
	var spec Spec
	if err := DecodeJSON(raw, &spec); err != nil {
		return nil, err
	}
	return spec.checked()
}

func (s *Spec) checked() (*Spec, error) {
	if s.APIVersion != APIVersion {
		return nil, fmt.Errorf("apiVersion must be %q", APIVersion)
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	return s, nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// IsID says whether a spec could name something so.
func IsID(name string) bool { return idPattern.MatchString(name) }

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
		if other, taken := hosts[u.host()]; taken {
			fail("upstreams %s and %s share the host %s", other, name, u.host())
		}
		hosts[u.host()] = name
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
	return errors.Join(append(errs, s.checkTotals()...)...)
}

// checkTotals makes a shared total mean one thing. A name that a single grant has is most likely misspelled, and two
// names would let the limit through twice.
func (s *Spec) checkTotals() (errs []error) {
	type key struct{ upstream, total string }
	sharing := map[key][]string{}
	for _, name := range SortedKeys(s.Grants) {
		g := s.Grants[name]
		if g == nil || g.Daily == nil || g.Daily.Total == "" {
			continue
		}
		of := key{g.Upstream, g.Daily.Total}
		sharing[of] = append(sharing[of], name)
		first := sharing[of][0]
		if a := s.Grants[first].Daily; a.Max != g.Daily.Max || !slices.Equal(a.By, g.Daily.By) || a.TimeZone != g.Daily.TimeZone {
			errs = append(errs, fmt.Errorf("grants %s and %s share daily.total %q: max, by and timeZone must be the same", first, name, of.total))
		}
	}
	for of, names := range sharing {
		if len(names) == 1 {
			errs = append(errs, fmt.Errorf("grant %s: daily.total %q is in no other grant of the upstream; name it there too, or leave it out", names[0], of.total))
		}
	}
	return errs
}

// mediaType is one exact type in lower case, without parameters.
var mediaType = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)

func (u *Upstream) check() error {
	if _, err := ParseOrigin(u.Origin); err != nil {
		return err
	}
	if u.MaxBody != nil && *u.MaxBody < 1 || u.AnswerTimeout != nil && *u.AnswerTimeout <= 0 {
		return errors.New("maxBody and answerTimeout must be above zero; leave them out for the default")
	}
	if u.Calls != nil {
		if err := u.Calls.check(); err != nil {
			return err
		}
	}
	for _, status := range u.Refusals {
		// A 5xx speaks for a server that failed, maybe after it had done its work, and a 408 for one that gave up waiting.
		if status < 400 || status > 499 || status == http.StatusRequestTimeout {
			return fmt.Errorf("refusals: %d does not prove that nothing happened", status)
		}
	}
	for _, name := range u.AnswerTypes {
		if !mediaType.MatchString(name) {
			return fmt.Errorf("answerTypes: %q is not a media type such as application/xml", name)
		}
	}
	if u.BinaryAnswers != nil {
		if err := u.BinaryAnswers.check(); err != nil {
			return err
		}
		for _, name := range u.BinaryAnswers.Types {
			if slices.Contains(u.AnswerTypes, name) {
				return fmt.Errorf("binaryAnswers: %q is in answerTypes as well", name)
			}
		}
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

// ParseEndpoint accepts a plain address of a token endpoint. A query could hide a credential in the spec.
func ParseEndpoint(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return nil, errors.New("an endpoint must be a plain https address without a query")
	}
	return u, nil
}

// host is the vendor's own name, by which calls address the upstream: an application only changes where it connects.
func (u *Upstream) host() string { return strings.TrimPrefix(u.Origin, "https://") }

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
		if name := rules.limitsItems(); name != "" && label != "fields" {
			return fmt.Errorf("%s.%s: maxItems is for the arrays of a JSON body", label, name)
		}
	}
	if g.Daily != nil {
		if err := g.Daily.prepare(g.Fields); err != nil {
			return fmt.Errorf("daily: %w", err)
		}
	}
	if g.judgesBody() && u.Body == nil && g.Body == nil {
		return errors.New("operation and fields need the upstream or the grant to name a body format")
	}
	if g.Body != nil && !g.judgesBody() {
		return errors.New("body names a format, but there are no fields to judge")
	}
	// The stored form would not have it, and the upstream's credentials would come back after a restart.
	if g.Auth != nil && len(g.Auth) == 0 {
		return errors.New("auth is empty: name the credentials, or leave it out for those of the upstream")
	}
	if g.Fields != nil && len(g.Fields) == 0 {
		return errors.New("fields is empty: name the fields, or leave it out for a request without a body")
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

// Canonical is the one form of the spec that is hashed, compared, stored and activated.
func (s *Spec) Canonical() []byte {
	out, err := json.Marshal(s)
	if err != nil {
		panic(err) // the spec was itself decoded from JSON
	}
	return out
}

func (s *Spec) Hash() string {
	sum := sha256.Sum256(s.Canonical())
	return hex.EncodeToString(sum[:])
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
