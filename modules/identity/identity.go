// Package identity proves who calls Posel by a short-lived token of the platform the caller runs on.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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
	log *slog.Logger

	mu       sync.Mutex
	keys     map[string]jose.JSONWebKey
	fetched  time.Time
	fetching *fetch
	last     *fetch
}

// fetch is one attempt to get the issuer's keys, shared by all who wait for it.
type fetch struct {
	done chan struct{}
	at   time.Time
	err  error
}

const (
	keysMaxAge = time.Hour
	// Older keys are still used while new ones are on the way.
	keysFresh = keysMaxAge / 2
	// An unknown key ID asks for new keys, but not more often than this. After a failure the next try comes sooner.
	keysMinAge = 10 * time.Second
	keysRetry  = time.Second
	keysLimit  = 5 * time.Second
	leeway     = 30 * time.Second
)

func (t *Token) Provision(ctx *core.Context) error {
	if t.Issuer == "" || t.Audience == "" || t.Keys == "" {
		return errors.New("issuer, audience and keys are required")
	}
	if t.MaxLifetime == 0 {
		t.MaxLifetime = core.Duration(10 * time.Minute)
	}
	t.app, t.log = ctx.App, ctx.Log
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
	// Only to leave a token of another issuer or for another audience to its own trust; both are checked again below.
	if err := parsed.UnsafeClaimsWithoutVerification(&claims); err != nil || claims.Issuer == "" {
		return "", errors.New("no issuer")
	}
	if claims.Issuer != t.Issuer || !claims.Audience.Contains(t.Audience) {
		return "", nil
	}
	key, err := t.key(r.Context(), parsed.Headers[0].KeyID)
	if err != nil {
		return "", err
	}
	claims = jwt.Claims{}
	if err := parsed.Claims(&key, &claims); err != nil {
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

// key never waits for a fetch when it knows the key, so nobody's token can hold up another caller.
func (t *Token) key(ctx context.Context, id string) (jose.JSONWebKey, error) {
	t.mu.Lock()
	age := time.Since(t.fetched)
	key, known := t.keys[id]
	known = known && age < keysMaxAge
	var pending *fetch
	if !known || age > keysFresh {
		pending = t.fetch()
	}
	t.mu.Unlock()
	if known {
		return key, nil
	}
	select {
	case <-pending.done:
	case <-ctx.Done():
		return key, core.ErrIdentityUnavailable
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if key, known = t.keys[id]; known && time.Since(t.fetched) < keysMaxAge {
		return key, nil
	}
	if pending.err != nil {
		return key, core.ErrIdentityUnavailable
	}
	return key, errors.New("unknown key")
}

// fetch joins the running attempt, takes the result of a recent one or starts a new one. The attempt belongs to no
// request: a caller who goes away must not cancel it for the others.
func (t *Token) fetch() *fetch {
	if t.fetching != nil {
		return t.fetching
	}
	if t.last != nil {
		wait := keysMinAge
		if t.last.err != nil {
			wait = keysRetry
		}
		if time.Since(t.last.at) < wait {
			return t.last
		}
	}
	f := &fetch{done: make(chan struct{})}
	t.fetching = f
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), keysLimit)
		defer cancel()
		keys, err := t.load(ctx)
		t.mu.Lock()
		defer t.mu.Unlock()
		if f.at, f.err = time.Now(), err; err == nil {
			t.keys, t.fetched = keys, f.at
		} else {
			t.log.Warn("the issuer's keys could not be read", "issuer", t.Issuer, "error", err)
		}
		t.fetching, t.last = nil, f
		close(f.done)
	}()
	return f
}

const maxKeySet = 1 << 20

func (t *Token) load(ctx context.Context) (map[string]jose.JSONWebKey, error) {
	var source io.ReadCloser
	if strings.Contains(t.Keys, "://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Keys, nil)
		if err != nil {
			return nil, err
		}
		res, err := t.app.Do(req)
		if err != nil {
			return nil, err
		}
		if source = res.Body; res.StatusCode != http.StatusOK {
			source.Close()
			return nil, errors.New("keys not available")
		}
	} else {
		file, err := os.Open(t.Keys)
		if err != nil {
			return nil, err
		}
		source = file
	}
	defer source.Close()
	raw, err := io.ReadAll(io.LimitReader(source, maxKeySet))
	if err != nil {
		return nil, err
	}
	return usableKeys(raw)
}

// usableKeys skips what it does not understand: an issuer may add a key of a new type beside those in use.
func usableKeys(raw []byte) (map[string]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, errors.New("not a key set")
	}
	keys, seen := map[string]jose.JSONWebKey{}, map[string]bool{}
	for _, one := range set.Keys {
		var key jose.JSONWebKey
		if json.Unmarshal(one, &key) != nil || key.KeyID == "" || !key.IsPublic() || !key.Valid() {
			continue
		}
		// Two keys under one ID leave it open which one signs.
		if keys[key.KeyID] = key; seen[key.KeyID] {
			delete(keys, key.KeyID)
		}
		seen[key.KeyID] = true
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable key in the set")
	}
	return keys, nil
}

var (
	_ core.IdentitySource = (*Token)(nil)
	_ core.Provisioner    = (*Token)(nil)
)
