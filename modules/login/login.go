// Package login trades a long-lived credential for a short-lived access token and sends that as a bearer.
package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/contember/posel/core"
)

func init() { core.Register("auth.json_login", func() any { return new(Login) }) }

// Login posts the credentials as a JSON object and reads the token from the JSON answer. One token serves all calls
// until it expires, and a new revision of the spec keeps it.
type Login struct {
	URL string `json:"url"`
	// Username and Password are references to secrets.
	Username string `json:"username"`
	Password string `json:"password"`
	// The members of the request and of the answer.
	UsernameField string `json:"usernameField,omitempty"`
	PasswordField string `json:"passwordField,omitempty"`
	TokenField    string `json:"tokenField,omitempty"`
	ExpiresField  string `json:"expiresField,omitempty"`
	// Lifetime is used when the answer names none.
	Lifetime core.Duration `json:"lifetime,omitempty"`

	app     *core.App
	secrets []*core.Secret
	// config is part of the token's key: another exchange gives another token.
	config string
}

func orDefault(value *string, name string) {
	if *value == "" {
		*value = name
	}
}

func checkEndpoint(app *core.App, address string) error {
	u, err := core.ParseEndpoint(address)
	if err != nil {
		return err
	}
	return app.Network.CheckOrigin(u.Scheme + "://" + u.Host)
}

func (l *Login) Provision(ctx *core.Context) error {
	l.app = ctx.App
	orDefault(&l.UsernameField, "username")
	orDefault(&l.PasswordField, "password")
	orDefault(&l.TokenField, "access_token")
	orDefault(&l.ExpiresField, "expires_in")
	if err := checkEndpoint(l.app, l.URL); err != nil {
		return err
	}
	if l.Lifetime < 0 {
		return errors.New("lifetime is negative")
	}
	config, err := json.Marshal(l)
	if err != nil {
		return err
	}
	l.config = string(config)
	for _, ref := range []string{l.Username, l.Password} {
		s, err := ctx.Secret(ref)
		if err != nil {
			return err
		}
		l.secrets = append(l.secrets, s)
	}
	return nil
}

func (l *Login) Owns() []string { return []string{"Authorization"} }

func (l *Login) Apply(ctx context.Context, call *core.Call) error {
	values, _, err := core.GetTogether(ctx, l.secrets...)
	if err != nil {
		return err
	}
	token, err := l.app.Tokens.Get(ctx, l.key(values), func(ctx context.Context) (core.Token, error) { return l.exchange(ctx, values) })
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+token, token, values[1])
	return nil
}

// Rejected forgets the token the vendor no longer takes.
func (l *Login) Rejected(call *core.Call) {
	dropBearer(l.app, call)
}

func dropBearer(app *core.App, call *core.Call) {
	app.Tokens.Drop(strings.TrimPrefix(call.Header.Get("Authorization"), "Bearer "))
}

// key holds the credentials too, so a changed password never uses a token of the old one.
func (l *Login) key(values []string) string {
	return core.TokenKey(append([]string{l.config}, values...)...)
}

// bearer is what RFC 6750 allows in the header.
var bearer = regexp.MustCompile(`\A[A-Za-z0-9._~+/-]+=*\z`)

// maxLifetime is above any lifetime a vendor would mean.
const maxLifetime = 10 * 365 * 24 * time.Hour

func (l *Login) exchange(ctx context.Context, values []string) (core.Token, error) {
	body, err := json.Marshal(map[string]string{l.UsernameField: values[0], l.PasswordField: values[1]})
	if err != nil {
		return core.Token{}, core.FailBeforeSend("login-request")
	}
	return trade(ctx, l.app, l.URL, "application/json", body, answerShape{l.TokenField, l.ExpiresField, time.Duration(l.Lifetime)})
}

// answerShape says where the token and its life in seconds are. The lifetime is used when the answer states none.
type answerShape struct {
	token, expires string
	lifetime       time.Duration
}

// trade asks for a token. Whatever goes wrong here, the vendor has not seen the caller's operation. The text of a
// refusal is dropped: it may repeat the credential.
func trade(ctx context.Context, app *core.App, address, contentType string, body []byte, shape answerShape) (core.Token, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return core.Token{}, core.FailBeforeSend("login-request")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	res, err := app.Do(req)
	if err != nil {
		return core.Token{}, core.FailBeforeSend("login-unreachable")
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode >= 500:
		return core.Token{}, core.FailBeforeSend("login-unreachable")
	case res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated:
		return core.Token{}, &core.CredentialRefused{Failure: core.FailBeforeSend("login-refused")}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var answer map[string]json.RawMessage
	var token string
	if err != nil || json.Unmarshal(raw, &answer) != nil || json.Unmarshal(answer[shape.token], &token) != nil || !bearer.MatchString(token) {
		return core.Token{}, core.FailBeforeSend("login-answer")
	}
	lifetime := shape.lifetime
	if stated := answer[shape.expires]; stated != nil && string(stated) != "null" {
		var seconds float64
		if json.Unmarshal(stated, &seconds) != nil || seconds <= 0 || seconds > maxLifetime.Seconds() {
			return core.Token{}, core.FailBeforeSend("login-answer")
		}
		lifetime = time.Duration(seconds * float64(time.Second))
	}
	if lifetime <= 0 {
		return core.Token{}, core.FailBeforeSend("login-answer")
	}
	return core.Token{Value: token, Expires: time.Now().Add(lifetime)}, nil
}

var (
	_ core.Auth        = (*Login)(nil)
	_ core.Provisioner = (*Login)(nil)
	_ core.Rejectable  = (*Login)(nil)
)
