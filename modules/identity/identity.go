// Package identity proves who calls Posel by a short-lived token of the platform the caller runs on.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/contember/posel/core"
)

func init() { core.Register("identity.token", func() any { return new(Token) }) }

// Token accepts a JWT signed by the platform, such as the one AWS STS issues for a role (GetWebIdentityToken) or a
// Kubernetes service account token. The subject is its `sub`.
type Token struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	// Keys is the https address or the file of the issuer's JSON Web Key Set.
	Keys string `json:"keys"`
	// MaxLifetime refuses a token issued for longer, so a caller cannot settle for a day-long one.
	MaxLifetime core.Duration `json:"maxLifetime,omitempty"`

	app *core.App

	mu        sync.Mutex
	set       *jose.JSONWebKeySet
	fetched   time.Time
	attempted time.Time
}

const (
	keysMaxAge = time.Hour
	// An unknown key ID asks for new keys, but not more often than this.
	keysMinAge = 10 * time.Second
	leeway     = 30 * time.Second
)

func (t *Token) Provision(ctx *core.Context) error {
	if t.Issuer == "" || t.Audience == "" || t.Keys == "" {
		return errors.New("issuer, audience and keys are required")
	}
	if t.MaxLifetime == 0 {
		t.MaxLifetime = core.Duration(10 * time.Minute)
	}
	t.app = ctx.App
	if strings.Contains(t.Keys, "://") {
		u, err := core.ParseEndpoint(t.Keys)
		if err != nil {
			return err
		}
		return t.app.Network.CheckOrigin(u.Scheme + "://" + u.Host)
	}
	return nil
}

func (t *Token) Identify(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", nil
	}
	raw, ok := strings.CutPrefix(values[0], "Bearer ")
	if len(values) > 1 || !ok {
		return "", errors.New("not a bearer token")
	}
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES384, jose.ES256, jose.RS256})
	if err != nil || len(parsed.Headers) != 1 {
		return "", errors.New("not a signed token")
	}
	var claims jwt.Claims
	// Only to leave another issuer's token to its own trust; nothing else is read before the signature is checked.
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil || claims.Issuer == "" {
		return "", errors.New("no issuer")
	}
	if claims.Issuer != t.Issuer {
		return "", nil
	}
	key, err := t.key(r.Context(), parsed.Headers[0].KeyID)
	if err != nil {
		return "", err
	}
	claims = jwt.Claims{}
	if err := parsed.Claims(key, &claims); err != nil {
		return "", errors.New("bad signature")
	}
	if claims.IssuedAt == nil || claims.Expiry == nil || claims.Subject == "" {
		return "", errors.New("claims missing")
	}
	if claims.Expiry.Time().Sub(claims.IssuedAt.Time()) > time.Duration(t.MaxLifetime) {
		return "", errors.New("issued for too long")
	}
	err = claims.ValidateWithLeeway(jwt.Expected{Issuer: t.Issuer, AnyAudience: jwt.Audience{t.Audience}, Time: time.Now()}, leeway)
	return claims.Subject, err
}

func (t *Token) key(ctx context.Context, id string) (*jose.JSONWebKey, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	find := func() *jose.JSONWebKey {
		if t.set != nil && id != "" {
			if keys := t.set.Key(id); len(keys) == 1 && keys[0].IsPublic() {
				return &keys[0]
			}
		}
		return nil
	}
	if key := find(); key != nil && time.Since(t.fetched) < keysMaxAge {
		return key, nil
	}
	if time.Since(t.attempted) > keysMinAge {
		t.attempted = time.Now()
		set, err := t.load(ctx)
		if err != nil {
			return nil, err
		}
		t.set, t.fetched = set, t.attempted
	}
	if key := find(); key != nil && time.Since(t.fetched) < keysMaxAge {
		return key, nil
	}
	return nil, errors.New("unknown key")
}

func (t *Token) load(ctx context.Context) (*jose.JSONWebKeySet, error) {
	var raw []byte
	var err error
	if strings.Contains(t.Keys, "://") {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Keys, nil)
		if err != nil {
			return nil, err
		}
		res, err := t.app.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, errors.New("keys not available")
		}
		if raw, err = io.ReadAll(io.LimitReader(res.Body, 1<<20)); err != nil {
			return nil, err
		}
	} else if raw, err = os.ReadFile(t.Keys); err != nil {
		return nil, err
	}
	var set jose.JSONWebKeySet
	return &set, json.Unmarshal(raw, &set)
}

var (
	_ core.IdentitySource = (*Token)(nil)
	_ core.Provisioner    = (*Token)(nil)
)
