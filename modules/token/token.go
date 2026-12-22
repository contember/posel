// Package token trades a long-lived credential for a short-lived access token and sends that as a bearer.
package token

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.step.sm/crypto/pemutil"

	"github.com/contember/posel/core"
)

func init() {
	caddy.RegisterModule(JSONLogin{})
	caddy.RegisterModule(Refresh{})
	caddy.RegisterModule(JWTBearer{})
}

// Exchange is the part all three share: where the token comes from and how it is cached.
type Exchange struct {
	URL string `json:"url"`
	// TokenField and ExpiresField name the members of the JSON answer. Lifetime is used when the answer has none.
	TokenField   string         `json:"tokenField,omitempty"`
	ExpiresField string         `json:"expiresField,omitempty"`
	Lifetime     caddy.Duration `json:"lifetime,omitempty"`

	app     *core.App
	secrets []*core.Secret
	config  string
}

// provision takes the whole module as part of the cache key: two scopes of one key are two tokens.
func (e *Exchange) provision(ctx caddy.Context, module caddy.Module, refs ...string) error {
	var err error
	if e.app, err = core.FromContext(ctx); err != nil {
		return err
	}
	u, err := core.ParseEndpoint(e.URL)
	if err != nil {
		return err
	}
	if err := e.app.Network.CheckOrigin(u.Scheme + "://" + u.Host); err != nil {
		return err
	}
	if e.TokenField == "" {
		e.TokenField = "access_token"
	}
	if e.ExpiresField == "" {
		e.ExpiresField = "expires_in"
	}
	config, err := json.Marshal(module)
	if err != nil {
		return err
	}
	e.config = string(module.CaddyModule().ID) + string(config)
	for _, r := range refs {
		s, err := e.app.Secrets.Open(r)
		if err != nil {
			return err
		}
		e.secrets = append(e.secrets, s)
	}
	return nil
}

func (e *Exchange) Cleanup() error {
	for _, s := range e.secrets {
		s.Close()
	}
	return nil
}

func (e *Exchange) Owns() ([]string, []string) { return []string{"Authorization"}, nil }

// apply gets the token for these secret values. The cache key is a hash of them, so a rotated credential never uses a
// token of the old one.
func (e *Exchange) apply(ctx context.Context, call *core.Call, values, sensitive []string, request func() (*http.Request, error)) error {
	token, err := e.app.Tokens.Get(ctx, e.key(values), func(ctx context.Context) (core.Token, error) {
		req, err := request()
		if err != nil {
			return core.Token{}, core.FailBeforeSend("token-request")
		}
		return Fetch(ctx, e.app, req, e.TokenField, e.ExpiresField, time.Duration(e.Lifetime))
	})
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+token, append(sensitive, token)...)
	return nil
}

func (e *Exchange) drop(call *core.Call, values []string) {
	token := strings.TrimPrefix(call.Header.Get("Authorization"), "Bearer ")
	e.app.Tokens.Drop(e.key(values), token)
}

// Rejected forgets the token after a 401. The call itself is not repeated.
func (e *Exchange) Rejected(call *core.Call) {
	if values, _, err := core.GetTogether(context.Background(), e.secrets...); err == nil {
		e.drop(call, values)
	}
}

func (e *Exchange) key(values []string) string {
	return core.TokenKey(append([]string{e.config}, values...)...)
}

// Fetch runs one exchange. Whatever goes wrong here, the vendor has not seen the caller's operation.
func Fetch(ctx context.Context, app *core.App, req *http.Request, tokenField, expiresField string, lifetime time.Duration) (core.Token, error) {
	doc, err := FetchJSON(ctx, app, req)
	if err != nil {
		return core.Token{}, err
	}
	var value string
	if json.Unmarshal(doc[tokenField], &value) != nil || value == "" {
		return core.Token{}, core.FailBeforeSend("token-answer")
	}
	var seconds float64
	if raw, ok := doc[expiresField]; ok && json.Unmarshal(raw, &seconds) == nil && seconds > 0 {
		lifetime = time.Duration(seconds * float64(time.Second))
	}
	if lifetime <= 0 {
		return core.Token{}, core.FailBeforeSend("token-answer")
	}
	return core.Token{Value: value, Expires: time.Now().Add(lifetime)}, nil
}

// FetchJSON sends a request to a token endpoint and reads its JSON object. The text of a refusal is dropped: it may
// repeat the credential.
func FetchJSON(ctx context.Context, app *core.App, req *http.Request) (map[string]json.RawMessage, error) {
	req.Header.Set("Accept", "application/json")
	res, err := app.Do(ctx, req)
	if err != nil {
		return nil, core.FailBeforeSend("token-unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		if res.StatusCode >= 500 {
			return nil, core.FailBeforeSend("token-unreachable")
		}
		return nil, core.FailBeforeSend("token-refused")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var doc map[string]json.RawMessage
	if err != nil || json.Unmarshal(body, &doc) != nil {
		return nil, core.FailBeforeSend("token-answer")
	}
	return doc, nil
}

// FormRequest is a POST of a form, the way OAuth2 token endpoints take it.
func FormRequest(address string, form url.Values) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// JSONLogin posts a user name and password as JSON.
type JSONLogin struct {
	Exchange
	Username      string `json:"username"`
	Password      string `json:"password"`
	UsernameField string `json:"usernameField,omitempty"`
	PasswordField string `json:"passwordField,omitempty"`
}

func (JSONLogin) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.json_login", New: func() caddy.Module { return new(JSONLogin) }}
}

func (j *JSONLogin) Provision(ctx caddy.Context) error {
	if j.UsernameField == "" {
		j.UsernameField = "username"
	}
	if j.PasswordField == "" {
		j.PasswordField = "password"
	}
	return j.provision(ctx, j, j.Username, j.Password)
}

func (j *JSONLogin) Apply(ctx context.Context, call *core.Call) error {
	v, _, err := core.GetTogether(ctx, j.secrets...)
	if err != nil {
		return err
	}
	return j.apply(ctx, call, v, v[1:], func() (*http.Request, error) {
		body, err := json.Marshal(map[string]string{j.UsernameField: v[0], j.PasswordField: v[1]})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, j.URL, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	})
}

// Refresh uses the OAuth2 refresh token grant with one long-lived refresh token. The client is optional.
type Refresh struct {
	Exchange
	RefreshToken string `json:"refreshToken"`
	ClientID     string `json:"clientId,omitempty"`
	ClientSecret string `json:"clientSecret,omitempty"`
}

func (Refresh) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.oauth2_refresh", New: func() caddy.Module { return new(Refresh) }}
}

func (r *Refresh) Provision(ctx caddy.Context) error {
	refs := []string{r.RefreshToken}
	if r.ClientSecret != "" {
		refs = append(refs, r.ClientSecret)
	}
	return r.provision(ctx, r, refs...)
}

func (r *Refresh) Apply(ctx context.Context, call *core.Call) error {
	v, _, err := core.GetTogether(ctx, r.secrets...)
	if err != nil {
		return err
	}
	return r.apply(ctx, call, v, v, func() (*http.Request, error) {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {v[0]}}
		if r.ClientID != "" {
			form.Set("client_id", r.ClientID)
		}
		if len(v) > 1 {
			form.Set("client_secret", v[1])
		}
		return FormRequest(r.URL, form)
	})
}

// JWTBearer uses the grant of RFC 7523 with an RS256 assertion, as service accounts do.
type JWTBearer struct {
	Exchange
	Issuer string `json:"issuer"`
	Key    string `json:"key"`
	Scope  string `json:"scope"`
	// Audience defaults to the token URL.
	Audience string `json:"audience,omitempty"`
}

func (JWTBearer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.jwt_bearer", New: func() caddy.Module { return new(JWTBearer) }}
}

func (j *JWTBearer) Provision(ctx caddy.Context) error {
	if j.Issuer == "" || j.Scope == "" {
		return errors.New("issuer and scope are required")
	}
	if j.Audience == "" {
		j.Audience = j.URL
	}
	return j.provision(ctx, j, j.Key)
}

func (j *JWTBearer) Apply(ctx context.Context, call *core.Call) error {
	v, _, err := core.GetTogether(ctx, j.secrets...)
	if err != nil {
		return err
	}
	return j.apply(ctx, call, v, v, func() (*http.Request, error) {
		key, err := pemutil.ParseKey([]byte(v[0]))
		if err != nil {
			return nil, err
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			return nil, err
		}
		now := time.Now()
		assertion, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": j.Issuer, "scope": j.Scope, "aud": j.Audience, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		}).Serialize()
		if err != nil {
			return nil, err
		}
		return FormRequest(j.URL, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {assertion}})
	})
}

var (
	_ core.Auth       = (*JSONLogin)(nil)
	_ core.Auth       = (*Refresh)(nil)
	_ core.Auth       = (*JWTBearer)(nil)
	_ core.Rejectable = (*Exchange)(nil)
)
