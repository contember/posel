// Package mailbox handles OAuth2 credentials that appear at runtime, one for each account a person connects.
//
// Posel stores nothing. It trades the authorization code itself, seals the refresh token with its own key and hands
// the sealed text to the application, which keeps it and sends it back with each call. The application can neither
// read it nor use it for another principal or account.
package mailbox

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/contember/posel/core"
	"github.com/contember/posel/modules/token"
)

func init() {
	caddy.RegisterModule(Connect{})
	caddy.RegisterModule(Sealed{})
}

// Client is the OAuth2 client and the sealing keys, shared by both modules.
type Client struct {
	TokenURL     string `json:"tokenUrl"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	// SealKeys are 32-byte keys in base64. The first seals, all of them open, so a key can be replaced.
	SealKeys []string `json:"sealKeys"`
	// Purpose separates the credentials of two integrations that share a key.
	Purpose string `json:"purpose"`

	app    *core.App
	secret *core.Secret
	keys   []*core.Secret
}

func (c *Client) provision(ctx caddy.Context) error {
	var err error
	if c.app, err = core.FromContext(ctx); err != nil {
		return err
	}
	if c.ClientID == "" || c.Purpose == "" || len(c.SealKeys) == 0 {
		return errors.New("clientId, purpose and sealKeys are required")
	}
	if u, err := url.Parse(c.TokenURL); err != nil {
		return err
	} else if err := c.app.Network.CheckOrigin(u.Scheme + "://" + u.Host); err != nil {
		return err
	}
	if c.secret, err = c.app.Secrets.Open(c.ClientSecret); err != nil {
		return err
	}
	for _, ref := range c.SealKeys {
		k, err := c.app.Secrets.Open(ref)
		if err != nil {
			return err
		}
		c.keys = append(c.keys, k)
	}
	return nil
}

func (c *Client) Cleanup() error {
	for _, s := range append(c.keys, c.secret) {
		if s != nil {
			s.Close()
		}
	}
	return nil
}

func (c *Client) aead(ctx context.Context, key *core.Secret) (cipher.AEAD, error) {
	text, _, err := key.Get(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return nil, core.FailBeforeSend("seal-key-invalid")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// binding ties a sealed credential to who may use it and for which account.
func (c *Client) binding(d *core.Decision) []byte {
	raw, _ := json.Marshal([]string{"posel-sealed-v1", c.Purpose, d.Principal, d.Subject})
	return raw
}

func (c *Client) seal(ctx context.Context, d *core.Decision, refreshToken string) (string, error) {
	a, err := c.aead(ctx, c.keys[0])
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(a.Seal(nil, nil, []byte(refreshToken), c.binding(d))), nil
}

func (c *Client) open(ctx context.Context, d *core.Decision) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(d.Sealed)
	if err != nil || len(raw) == 0 {
		return "", core.Refuse("credential-invalid")
	}
	for _, k := range c.keys {
		a, err := c.aead(ctx, k)
		if err != nil {
			return "", err
		}
		if text, err := a.Open(nil, nil, raw, c.binding(d)); err == nil {
			return string(text), nil
		}
	}
	return "", core.Refuse("credential-invalid")
}

// Connect trades an authorization code for a sealed credential, and revokes one on DELETE.
type Connect struct {
	Client
	RevokeURL string `json:"revokeUrl,omitempty"`
}

func (Connect) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.endpoint.oauth2_connect", New: func() caddy.Module { return new(Connect) }}
}

func (c *Connect) Provision(ctx caddy.Context) error { return c.provision(ctx) }

func (c *Connect) Serve(w http.ResponseWriter, r *http.Request, d *core.Decision) error {
	if d.Subject == "" {
		return core.Refuse("subject-missing")
	}
	if r.Method == http.MethodDelete {
		return c.revoke(w, r, d)
	}
	if d.Document == nil {
		return core.Refuse("body-missing")
	}
	secret, _, err := c.secret.Get(r.Context())
	if err != nil {
		return core.FailBeforeSend("credential-unavailable")
	}
	req, err := token.FormRequest(c.TokenURL, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {c.ClientID}, "client_secret": {secret},
		"code": {d.Document.Value("code")}, "redirect_uri": {d.Document.Value("redirectUri")}, "code_verifier": {d.Document.Value("codeVerifier")},
	})
	if err != nil {
		return core.FailBeforeSend("internal")
	}
	doc, err := token.FetchJSON(r.Context(), c.app, req)
	if f := (*core.Failure)(nil); errors.As(err, &f) && f.Reason != "token-refused" {
		// Here the exchange is the operation itself, and a code works once.
		return core.FailAfterSend(f.Reason)
	} else if err != nil {
		return err
	}
	var refresh, idToken, scope string
	if json.Unmarshal(doc["refresh_token"], &refresh) != nil || refresh == "" {
		return core.FailAfterSend("no-refresh-token")
	}
	_ = json.Unmarshal(doc["scope"], &scope)
	_ = json.Unmarshal(doc["id_token"], &idToken)
	// The account is what the vendor says, not what the application asked for: otherwise a credential of one mailbox
	// could be sealed under the name of another. The token came straight from the vendor over TLS, so OpenID Connect
	// lets the client skip its signature.
	if !strings.EqualFold(emailOf(idToken, c.ClientID), d.Subject) {
		return core.RefuseStatus("subject-mismatch", http.StatusForbidden)
	}
	sealed, err := c.seal(r.Context(), d, refresh)
	if err != nil {
		return core.FailAfterSend("seal-failed")
	}
	return writeJSON(w, map[string]string{"credential": sealed, "scope": scope})
}

func emailOf(idToken, clientID string) string {
	parsed, err := jwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return ""
	}
	var claims struct {
		Audience jwt.Audience `json:"aud"`
		Email    string       `json:"email"`
		Verified bool         `json:"email_verified"`
	}
	if parsed.UnsafeClaimsWithoutVerification(&claims) != nil || !claims.Audience.Contains(clientID) || !claims.Verified {
		return ""
	}
	return claims.Email
}

func (c *Connect) revoke(w http.ResponseWriter, r *http.Request, d *core.Decision) error {
	if c.RevokeURL == "" {
		return core.Refuse("no-grant")
	}
	refresh, err := c.open(r.Context(), d)
	if err != nil {
		return err
	}
	req, err := token.FormRequest(c.RevokeURL, url.Values{"token": {refresh}})
	if err != nil {
		return core.FailBeforeSend("internal")
	}
	res, err := c.app.Do(r.Context(), req)
	if err != nil {
		return core.FailAfterSend("connection")
	}
	defer res.Body.Close()
	return writeJSON(w, map[string]bool{"revoked": res.StatusCode == http.StatusOK})
}

func writeJSON(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(v)
}

// Sealed opens the credential a call brings and sends an access token of its account.
type Sealed struct{ Client }

func (Sealed) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.auth.oauth2_sealed", New: func() caddy.Module { return new(Sealed) }}
}

func (s *Sealed) Provision(ctx caddy.Context) error { return s.provision(ctx) }

func (s *Sealed) Owns() ([]string, []string) { return []string{"Authorization"}, nil }

func (s *Sealed) key(d *core.Decision, secret string) string {
	sum := sha256.Sum256([]byte(s.TokenURL + "\x00" + secret + "\x00" + string(s.binding(d)) + "\x00" + d.Sealed))
	return string(sum[:])
}

func (s *Sealed) Apply(ctx context.Context, call *core.Call) error {
	refresh, err := s.open(ctx, call.Decision)
	if err != nil {
		return err
	}
	secret, _, err := s.secret.Get(ctx)
	if err != nil {
		return err
	}
	access, err := s.app.Tokens.Get(ctx, s.key(call.Decision, secret), func(ctx context.Context) (core.Token, error) {
		req, err := token.FormRequest(s.TokenURL, url.Values{
			"grant_type": {"refresh_token"}, "client_id": {s.ClientID}, "client_secret": {secret}, "refresh_token": {refresh},
		})
		if err != nil {
			return core.Token{}, err
		}
		return token.Fetch(ctx, s.app, req, "access_token", "expires_in", 0)
	})
	if err != nil {
		return err
	}
	call.SetHeader("Authorization", "Bearer "+access, access, refresh)
	return nil
}

func (s *Sealed) Rejected(call *core.Call) {
	if secret, _, err := s.secret.Get(context.Background()); err == nil {
		s.app.Tokens.Drop(s.key(call.Decision, secret), strings.TrimPrefix(call.Header.Get("Authorization"), "Bearer "))
	}
}

var (
	_ core.Endpoint   = (*Connect)(nil)
	_ core.Auth       = (*Sealed)(nil)
	_ core.Rejectable = (*Sealed)(nil)
)
