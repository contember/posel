package core

import (
	"context"
	"net/http"
	"time"
)

// Decision is what the rules allowed. The transport sends exactly this.
type Decision struct {
	CallID    string
	Revision  int
	Principal string
	Upstream  string
	Grant     string
	Method    string
	Target    *Target
	Document  *Document
	// Body is the inspected body; nil when the request has none.
	Body []byte

	// origin, identities and pattern say what was used, whatever the spec calls it.
	origin     string
	identities []Identity
	pattern    string
	sentAt     time.Time
	answerMs   int64
	masked     bool
	broken     string // why an answer that had begun was not finished
}

// Call is an allowed request on its way out. Auth modules add credentials to it; after the last of them nothing
// changes any more.
type Call struct {
	*Decision
	Header http.Header

	sensitive []string
}

// SetHeader puts a credential into a header.
func (c *Call) SetHeader(name, value string, secrets ...string) {
	c.Header.Set(name, value)
	c.Sensitive(append(secrets, value)...)
}

// Sensitive registers values that must not come back in the answer.
func (c *Call) Sensitive(values ...string) { c.sensitive = append(c.sensitive, values...) }

// Auth adds credentials to a call. Its modules are of the kind `auth` and run in the order of the spec.
type Auth interface {
	// Owns lists the headers the module sets. A caller's own are dropped.
	Owns() []string
	// Apply runs before anything is sent, so its error means the call was not sent.
	Apply(ctx context.Context, call *Call) error
}
