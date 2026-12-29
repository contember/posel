package header

import (
	"context"

	"github.com/contember/posel/core"
)

func init() { core.Register("auth.call_number", func() any { return new(CallNumber) }) }

// CallNumber sends the call's own number, the one in X-Posel-Call and in the log, to a vendor that wants each request
// numbered. It is no secret.
type CallNumber struct {
	Name string `json:"name"`
}

func (c *CallNumber) Provision(*core.Context) error { return checkName(c.Name) }

func (c *CallNumber) Owns() []string { return []string{c.Name} }

func (c *CallNumber) Apply(_ context.Context, call *core.Call) error {
	call.Header.Set(c.Name, call.CallID)
	return nil
}

var (
	_ core.Auth        = (*CallNumber)(nil)
	_ core.Provisioner = (*CallNumber)(nil)
)
