// Package bearer adds a secret as `Authorization: Bearer`.
package bearer

import (
	"context"

	"github.com/contember/posel/core"
)

func init() { core.Register("auth.bearer", func() any { return new(Bearer) }) }

type Bearer struct {
	// Token is a reference to the secret.
	Token string `json:"token"`

	secret *core.Secret
}

func (b *Bearer) Provision(ctx *core.Context) (err error) {
	b.secret, err = ctx.App.Secrets.Open(b.Token)
	return err
}

func (b *Bearer) Cleanup() {
	if b.secret != nil {
		b.secret.Close()
	}
}

func (b *Bearer) Owns() []string { return []string{"Authorization"} }

func (b *Bearer) Apply(ctx context.Context, call *core.Call) error {
	token, _, err := b.secret.Get(ctx)
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+token, token)
	return nil
}

var (
	_ core.Auth        = (*Bearer)(nil)
	_ core.Provisioner = (*Bearer)(nil)
	_ core.Cleaner     = (*Bearer)(nil)
)
