package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"regexp"
	"time"
)

// Decision is what the rules allowed. The transport sends exactly this.
type Decision struct {
	CallID    string
	Revision  int
	Principal string
	Upstream  string
	// Grant allowed the call. It is empty when none did, and refusedBy may then name those of its operation.
	Grant    string
	Method   string
	Target   *Target
	Document *Document
	// Body is the inspected body; nil when the request has none.
	Body []byte

	// origin, identities and pattern say what was used, whatever the spec calls it.
	origin     string
	identities []Identity
	pattern    string
	operation  string
	// limited is the grant whose daily limit the call takes from, suspensions the version the call was judged by.
	limited     *Grant
	suspensions int64
	attempt     string // the reservation's, once there is one
	// operationID is the caller's name for the operation.
	operationID string
	sentAt      time.Time
	answerMs    int64
	masked      bool
	broken      string // why the caller did not get the whole answer
	refusedBy   []string
}

// Call is an allowed request on its way out. Auth modules add credentials to it; after the last of them nothing
// changes any more.
type Call struct {
	*Decision
	Header http.Header
	// Body is what the vendor gets, for a format with the signature inside.
	Body []byte

	sensitive []string
}

// SetHeader puts a credential into a header.
func (c *Call) SetHeader(name, value string, secrets ...string) {
	c.Header.Set(name, value)
	c.Sensitive(append(secrets, value)...)
}

var word = regexp.MustCompile(`^[\x21-\x7e]+$`)

// CheckWord refuses a secret that a header cannot carry, such as one with a line end inside, and one with a space: a
// vendor may repeat the key without the word before it, and the mask would not know it.
func CheckWord(secret string) error {
	if !word.MatchString(secret) {
		return errors.New("the secret is not one word of plain characters")
	}
	return nil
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

// TLSAuth is an Auth that proves the caller in the TLS handshake. ConfigureTLS runs once, when the spec is loaded.
type TLSAuth interface{ ConfigureTLS(config *tls.Config) }

// Rejectable is an Auth that wants to know that the vendor answered 401, so the next call does not use the same token.
// The rejected call is not repeated.
type Rejectable interface{ Rejected(call *Call) }

// AnswerReader is an Auth that must see the whole answer before the caller does, such as to verify it.
type AnswerReader interface {
	// Answer returns the body for the caller and what it proves. An error withholds the answer; the call may still have
	// taken effect.
	Answer(ctx context.Context, call *Call, res *http.Response, body []byte) (out []byte, proves Outcome, err error)
}
