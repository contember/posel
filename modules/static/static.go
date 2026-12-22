// Package static adds credentials that do not change per call: a header, a bearer token, Basic and a query parameter.
package static

import (
	"context"
	"encoding/base64"
	"errors"
	"net/textproto"

	"github.com/caddyserver/caddy/v2"
	"github.com/contember/posel/core"
)

func init() {
	caddy.RegisterModule(Header{})
	caddy.RegisterModule(Bearer{})
	caddy.RegisterModule(Basic{})
	caddy.RegisterModule(Query{})
}

type secret struct{ handle *core.Secret }

func (s *secret) open(ctx caddy.Context, ref string) error {
	app, err := core.FromContext(ctx)
	if err != nil {
		return err
	}
	s.handle, err = app.Secrets.Open(ref)
	return err
}

func (s *secret) Cleanup() error {
	if s.handle != nil {
		s.handle.Close()
	}
	return nil
}

func (s *secret) get(ctx context.Context) (string, error) {
	v, _, err := s.handle.Get(ctx)
	return v, err
}

// Header sets a header to the secret alone.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	secret
}

func (Header) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.header", New: func() caddy.Module { return new(Header) }}
}

func (h *Header) Provision(ctx caddy.Context) error {
	if h.Name == "" || textproto.TrimString(h.Name) != h.Name {
		return errors.New("name is required")
	}
	return h.open(ctx, h.Value)
}

func (h *Header) Owns() ([]string, []string) { return []string{h.Name}, nil }

func (h *Header) Apply(ctx context.Context, call *core.Call) error {
	v, err := h.get(ctx)
	if err != nil {
		return err
	}
	call.SetHeader(h.Name, v)
	return nil
}

// Bearer sets `Authorization: Bearer`.
type Bearer struct {
	Token string `json:"token"`
	secret
}

func (Bearer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.bearer", New: func() caddy.Module { return new(Bearer) }}
}

func (b *Bearer) Provision(ctx caddy.Context) error { return b.open(ctx, b.Token) }

func (b *Bearer) Owns() ([]string, []string) { return []string{"Authorization"}, nil }

func (b *Bearer) Apply(ctx context.Context, call *core.Call) error {
	v, err := b.get(ctx)
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+v, v)
	return nil
}

// Basic sets `Authorization: Basic`. The user name is configuration, only the password is a secret.
type Basic struct {
	Username string `json:"username"`
	Password string `json:"password"`
	secret
}

func (Basic) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.basic", New: func() caddy.Module { return new(Basic) }}
}

func (b *Basic) Provision(ctx caddy.Context) error {
	if b.Username == "" {
		return errors.New("username is required")
	}
	return b.open(ctx, b.Password)
}

func (b *Basic) Owns() ([]string, []string) { return []string{"Authorization"}, nil }

func (b *Basic) Apply(ctx context.Context, call *core.Call) error {
	v, err := b.get(ctx)
	if err != nil {
		return err
	}
	pair := base64.StdEncoding.EncodeToString([]byte(b.Username + ":" + v))
	call.SetHeader("Authorization", "Basic "+pair, v, pair)
	return nil
}

// Query appends the secret to the query. The URL then is a secret too, which is why Posel never logs one.
type Query struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	secret
}

func (Query) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.query", New: func() caddy.Module { return new(Query) }}
}

func (q *Query) Provision(ctx caddy.Context) error {
	if q.Name == "" {
		return errors.New("name is required")
	}
	return q.open(ctx, q.Value)
}

func (q *Query) Owns() ([]string, []string) { return nil, []string{q.Name} }

func (q *Query) Apply(ctx context.Context, call *core.Call) error {
	v, err := q.get(ctx)
	if err != nil {
		return err
	}
	call.AddQuery(q.Name, v)
	return nil
}

var (
	_ core.Auth = (*Header)(nil)
	_ core.Auth = (*Bearer)(nil)
	_ core.Auth = (*Basic)(nil)
	_ core.Auth = (*Query)(nil)
)
