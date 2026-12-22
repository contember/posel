package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Result tells the application what happened to its call. Every answer that leaves Posel carries exactly one.
type Result string

const (
	// Refused: Posel's rules did not let the call through. Nothing was sent.
	Refused Result = "refused"
	// NotSent: the call was allowed, but failed before the vendor could receive any of it.
	NotSent Result = "not-sent"
	// MaybeSent: the vendor may have received the call and may have acted on it.
	MaybeSent Result = "maybe-sent"
	// Answered: status, headers and body are the vendor's.
	Answered Result = "answered"
)

const (
	HeaderResult = "X-Posel-Result"
	HeaderReason = "X-Posel-Reason"
	HeaderCall   = "X-Posel-Call"
	// HeaderCredential carries a sealed credential the application stores but cannot read.
	HeaderCredential = "X-Posel-Credential"
	// HeaderSubject names the account (a page, a mailbox) a call acts for, where the vendor's path does not.
	HeaderSubject = "X-Posel-Subject"
)

// Failure is a call that ended without the vendor's answer. Reason is a fixed word: it goes to the caller and to the
// log, so it never carries text from the vendor, the request or a credential.
type Failure struct {
	Result Result
	Reason string
	Status int
}

func (f *Failure) Error() string { return fmt.Sprintf("%s: %s", f.Result, f.Reason) }

func Refuse(reason string) *Failure {
	return &Failure{Result: Refused, Reason: reason, Status: http.StatusForbidden}
}

func RefuseStatus(reason string, status int) *Failure {
	return &Failure{Result: Refused, Reason: reason, Status: status}
}

func FailBeforeSend(reason string) *Failure {
	return &Failure{Result: NotSent, Reason: reason, Status: http.StatusBadGateway}
}

func FailAfterSend(reason string) *Failure {
	return &Failure{Result: MaybeSent, Reason: reason, Status: http.StatusGatewayTimeout}
}

// AsFailure finds the Failure in err. An error nobody classified proves nothing, so the vendor may have the call.
func AsFailure(err error) *Failure {
	var f *Failure
	if errors.As(err, &f) {
		return f
	}
	return FailAfterSend("internal")
}

func writeFailure(w http.ResponseWriter, f *Failure) {
	h := w.Header()
	clear(h)
	h.Set(HeaderResult, string(f.Result))
	h.Set(HeaderReason, f.Reason)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(f.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"result": string(f.Result), "reason": f.Reason})
}
