package login

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/contember/posel/core"
)

func init() { core.Register("auth.jwt_bearer", func() any { return new(Assertion) }) }

// Assertion is the login of a service account: it signs a statement of who it is with its own RSA key and trades it at
// the token endpoint (RFC 7523). The key itself never leaves.
type Assertion struct {
	URL string `json:"url"`
	// Issuer and Key are references to secrets. Often both are fields of the one file the vendor gives out.
	Issuer string `json:"issuer"`
	Key    string `json:"key"`
	// Scope is what the token may be used for, several with a space between them.
	Scope string `json:"scope"`

	app     *core.App
	secrets []*core.Secret
	config  string
}

func (a *Assertion) Provision(ctx *core.Context) error {
	a.app = ctx.App
	if err := checkEndpoint(a.app, a.URL); err != nil {
		return err
	}
	if a.Scope == "" || strings.Join(strings.Fields(a.Scope), " ") != a.Scope {
		return errors.New("scope must name what the token is for, several with one space between them")
	}
	config, err := json.Marshal(a)
	if err != nil {
		return err
	}
	a.config = string(config)
	for _, ref := range []string{a.Issuer, a.Key} {
		s, err := ctx.Secret(ref)
		if err != nil {
			return err
		}
		a.secrets = append(a.secrets, s)
	}
	return nil
}

func (a *Assertion) Owns() []string { return []string{"Authorization"} }

func (a *Assertion) Apply(ctx context.Context, call *core.Call) error {
	values, _, err := core.GetTogether(ctx, a.secrets...)
	if err != nil {
		return err
	}
	key := core.TokenKey(append([]string{a.config}, values...)...)
	token, err := a.app.Tokens.Get(ctx, key, func(ctx context.Context) (core.Token, error) { return a.exchange(ctx, values[0], values[1]) })
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+token, token)
	return nil
}

func (a *Assertion) Rejected(call *core.Call) { dropBearer(a.app, call) }

// assertionLife is the longest that vendors take. The assertion is used once, at once.
const assertionLife = time.Hour

func (a *Assertion) exchange(ctx context.Context, issuer, key string) (core.Token, error) {
	signer, err := rsaKey(key)
	if err != nil {
		return core.Token{}, core.FailBeforeSend("signing-key-invalid")
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{"iss": issuer, "scope": a.Scope, "aud": a.URL, "iat": now.Unix(), "exp": now.Add(assertionLife).Unix()})
	if err != nil {
		return core.Token{}, core.FailBeforeSend("login-request")
	}
	encode := base64.RawURLEncoding.EncodeToString
	statement := encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode(claims)
	sum := sha256.Sum256([]byte(statement))
	signature, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	if err != nil {
		return core.Token{}, core.FailBeforeSend("signing-key-invalid")
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {statement + "." + encode(signature)}}
	return trade(ctx, a.app, a.URL, "application/x-www-form-urlencoded", []byte(form.Encode()), answerShape{token: "access_token", expires: "expires_in"})
}

// rsaKey reads one key without a password. Go itself refuses to sign with one shorter than 1024 bits.
func rsaKey(text string) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("not one PEM block")
	}
	if block.Type == "RSA PRIVATE KEY" {
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return key, nil
}

var (
	_ core.Auth        = (*Assertion)(nil)
	_ core.Provisioner = (*Assertion)(nil)
	_ core.Rejectable  = (*Assertion)(nil)
)
