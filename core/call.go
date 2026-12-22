package core

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Decision is what the rules allowed. The transport sends exactly this and refuses a request that has no decision or
// no longer matches it.
type Decision struct {
	CallID    string
	Revision  int
	Principal string
	Upstream  string
	Grant     string
	Method    string
	Target    *Target
	// Subject is the account the caller acts for, already checked against the grant.
	Subject  string
	Document *Document
	// Body is the inspected body; nil when the grant lets the body stream through or allows none.
	Body []byte
	// Sealed is the value of X-Posel-Credential.
	Sealed string

	stream bool
	origin string
	// place, identities and pattern say what was used, whatever the spec calls it.
	place      string
	identities []Identity
	pattern    string
	sentAt     time.Time
	answerMs   int64
	masked     bool
}

// Origin is the vendor's `https://host[:port]`.
func (d *Decision) Origin() string { return d.origin }

type decisionKey struct{}

func withDecision(ctx context.Context, d *Decision) context.Context {
	return context.WithValue(ctx, decisionKey{}, d)
}

// Call is an allowed request on its way out. Auth modules add credentials to it; after the last of them nothing
// changes any more.
type Call struct {
	*Decision
	Header http.Header
	// Body replaces the inspected body, for formats whose signature lives inside it.
	Body []byte

	query     []Param
	sensitive []string
	owned     map[string]bool
}

// SetHeader puts a credential into a header.
func (c *Call) SetHeader(name, value string, secrets ...string) {
	c.Header.Set(name, value)
	c.Sensitive(append(secrets, value)...)
}

// AddQuery appends a credential to the query.
func (c *Call) AddQuery(name, value string) {
	c.query = append(c.query, Param{name, value})
	c.Sensitive(value)
}

// Sensitive registers values that must not come back in the answer.
func (c *Call) Sensitive(values ...string) { c.sensitive = append(c.sensitive, values...) }

func (c *Call) rawURI() string {
	uri := c.Target.Raw
	for _, p := range c.query {
		sep := "&"
		if !strings.Contains(uri, "?") {
			sep = "?"
		}
		uri += sep + url.QueryEscape(p.Name) + "=" + url.QueryEscape(p.Value)
	}
	return uri
}

// Auth adds credentials to a call. Modules live in the namespace `posel.auth` and run in the order of the spec.
type Auth interface {
	// Owns lists the headers and query parameters the module sets. A caller's own are dropped or refused.
	Owns() (headers, query []string)
	// Apply runs before anything is sent, so its error means the call was not sent.
	Apply(ctx context.Context, call *Call) error
}

// AnswerReader is an Auth that must see the whole answer before the caller does: to verify it or to take tokens out.
type AnswerReader interface {
	// Answer may change the header and the body. An error withholds the answer; the call may still have taken effect.
	Answer(call *Call, res *http.Response, body []byte) ([]byte, error)
}

// Rejectable is an Auth that wants to know that the vendor answered 401, so the next call does not use the same token.
type Rejectable interface {
	Rejected(call *Call)
}
