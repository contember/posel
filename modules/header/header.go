// Package header adds credentials that do not change from call to call: a key in a header of the vendor's own, and a
// name with a password as `Authorization: Basic`.
package header

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/contember/posel/core"
)

func init() {
	core.Register("auth.header", func() any { return new(Header) })
	core.Register("auth.basic", func() any { return new(Basic) })
}

// Header sends a secret of one word as the whole value of a header.
type Header struct {
	Name string `json:"name"`
	// Value is a reference to the secret.
	Value string `json:"value"`

	secret *core.Secret
}

var (
	name = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	// taken are the headers by which a request is read. A value in one of them would change the call.
	taken = []string{"accept-encoding", "connection", "content-encoding", "content-language", "content-length", "content-type", "expect", "host", "keep-alive", "proxy-connection", "range", "te", "trailer", "transfer-encoding", "upgrade", "x-http-method", "x-http-method-override", "x-method-override"}
)

func checkName(header string) error {
	if lower := strings.ToLower(header); !name.MatchString(header) || slices.Contains(taken, lower) || strings.HasPrefix(lower, "x-posel-") {
		return errors.New("name must be the vendor's header for the value, such as X-Api-Key, of letters, digits and dashes")
	}
	return nil
}

func (h *Header) Provision(ctx *core.Context) (err error) {
	if err := checkName(h.Name); err != nil {
		return err
	}
	h.secret, err = ctx.Secret(h.Value)
	return err
}

func (h *Header) Owns() []string { return []string{h.Name} }

func (h *Header) Apply(ctx context.Context, call *core.Call) error {
	value, _, err := h.secret.Get(ctx)
	if err != nil {
		return err
	}
	if err := core.CheckWord(value); err != nil {
		return err
	}
	call.SetHeader(h.Name, value)
	return nil
}

// Basic sends a name and a password.
type Basic struct {
	// Username and Password are references to secrets.
	Username string `json:"username"`
	Password string `json:"password"`

	username, password *core.Secret
}

func (b *Basic) Provision(ctx *core.Context) (err error) {
	if b.username, err = ctx.Secret(b.Username); err != nil {
		return err
	}
	b.password, err = ctx.Secret(b.Password)
	return err
}

func (b *Basic) Owns() []string { return []string{"Authorization"} }

func (b *Basic) Apply(ctx context.Context, call *core.Call) error {
	// Together, so a name never goes out with the password of another version of the same secret.
	values, _, err := core.GetTogether(ctx, b.username, b.password)
	if err != nil {
		return err
	}
	if strings.Contains(values[0], ":") {
		return errors.New("a name in Basic cannot have a colon")
	}
	// Base64 would hide a line end from every check on the way, and the vendor would count a wrong password.
	if strings.ContainsFunc(values[0]+values[1], unicode.IsControl) {
		return errors.New("a name or a password in Basic cannot have a control character")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(values[0] + ":" + values[1]))
	// The name too: with some vendors it is the key.
	call.SetHeader("Authorization", "Basic "+encoded, encoded, strings.TrimRight(encoded, "="), values[0], values[1])
	return nil
}

var (
	_ core.Auth        = (*Header)(nil)
	_ core.Provisioner = (*Header)(nil)
	_ core.Auth        = (*Basic)(nil)
	_ core.Provisioner = (*Basic)(nil)
)
