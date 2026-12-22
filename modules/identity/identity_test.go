package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/contember/posel/core"
)

// issuer is a mock whose key endpoint can fail or hang.
type issuer struct {
	key     *ecdsa.PrivateKey
	server  *httptest.Server
	fetches atomic.Int32
	fail    atomic.Bool
	hold    atomic.Pointer[chan struct{}]
}

func publicSet(t *testing.T, key *ecdsa.PrivateKey, id string, more ...string) []byte {
	t.Helper()
	one, err := json.Marshal(jose.JSONWebKey{Key: key.Public(), KeyID: id})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"keys":[` + strings.Join(append(more, string(one)), ",") + `]}`)
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func setup(t *testing.T) (*issuer, *Token) {
	t.Helper()
	i := &issuer{key: newKey(t)}
	set := publicSet(t, i.key, "k1")
	i.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.fetches.Add(1)
		if gate := i.hold.Load(); gate != nil {
			select {
			case <-*gate:
			case <-r.Context().Done():
				return
			}
		}
		if i.fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(set)
	}))
	t.Cleanup(i.server.Close)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, err := core.New(core.Config{Network: &core.Network{
		AllowPrivate: []string{"127.0.0.0/8"}, Roots: roots, Addresses: map[string]string{"example.com:443": i.server.Listener.Addr().String()},
	}}, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	token := &Token{Issuer: "https://issuer.example.com", Audience: "posel", Keys: "https://example.com/keys"}
	if err := token.Provision(&core.Context{App: app, Log: log}); err != nil {
		t.Fatal(err)
	}
	return i, token
}

func (i *issuer) request(t *testing.T, ctx context.Context, keyID string, audience string) *http.Request {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: i.key, KeyID: keyID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": "https://issuer.example.com", "aud": audience, "sub": "role-web", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	return r
}

// age makes everything the trust knows older.
func (t *Token) age(d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fetched = t.fetched.Add(-d)
	if t.last != nil {
		t.last.at = t.last.at.Add(-d)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + what)
		}
	}
}

// Callers without a valid identity ask for the keys and leave at once. The valid ones still get in.
func TestLeavingCallersCannotSpoilTheKeys(t *testing.T) {
	i, token := setup(t)
	gate := make(chan struct{})
	i.hold.Store(&gate)
	for range 20 {
		ctx, leave := context.WithTimeout(t.Context(), 5*time.Millisecond)
		if _, err := token.Identify(i.request(t, ctx, "unknown", "posel")); !errors.Is(err, core.ErrIdentityUnavailable) {
			t.Fatalf("got %v", err)
		}
		leave()
	}
	time.AfterFunc(50*time.Millisecond, func() { close(gate) })
	if subject, err := token.Identify(i.request(t, t.Context(), "k1", "posel")); err != nil || subject != "role-web" {
		t.Fatalf("a valid caller: %q %v", subject, err)
	}
	if n := i.fetches.Load(); n != 1 {
		t.Errorf("%d fetches for one set of keys", n)
	}
}

// While one caller's unknown key has the issuer asked, a known key is not held up, and unknown ones do not multiply
// the requests to the issuer.
func TestKnownKeyNeverWaits(t *testing.T) {
	i, token := setup(t)
	valid := func() error { _, err := token.Identify(i.request(t, t.Context(), "k1", "posel")); return err }
	if err := valid(); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, err := token.Identify(i.request(t, t.Context(), "unknown", "posel")); err == nil || errors.Is(err, core.ErrIdentityUnavailable) {
			t.Fatalf("an unknown key: %v", err)
		}
	}
	if n := i.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches, want 1 within %s", n, keysMinAge)
	}
	token.age(keysMinAge)
	gate := make(chan struct{})
	i.hold.Store(&gate)
	waiting := make(chan error, 1)
	r := i.request(t, t.Context(), "unknown", "posel")
	go func() { _, err := token.Identify(r); waiting <- err }()
	eventually(t, "the issuer is asked", func() bool { return i.fetches.Load() == 2 })
	started := time.Now()
	if err := valid(); err != nil || time.Since(started) > time.Second {
		t.Fatalf("a known key waited %s: %v", time.Since(started), err)
	}
	close(gate)
	<-waiting
}

// Keys are renewed before they expire. An outage of the issuer is not the caller's fault, and keys that are too old
// let nobody in.
func TestKeysExpire(t *testing.T) {
	i, token := setup(t)
	valid := func() error { _, err := token.Identify(i.request(t, t.Context(), "k1", "posel")); return err }
	if err := valid(); err != nil {
		t.Fatal(err)
	}
	token.age(keysFresh)
	if err := valid(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the keys are renewed in the background", func() bool { return i.fetches.Load() == 2 })
	eventually(t, "the renewed keys are in use", func() bool {
		token.mu.Lock()
		defer token.mu.Unlock()
		return token.fetching == nil && time.Since(token.fetched) < time.Minute
	})
	i.fail.Store(true)
	token.age(keysFresh)
	if err := valid(); err != nil {
		t.Fatalf("keys that are still valid during an outage: %v", err)
	}
	token.age(keysFresh)
	if err := valid(); !errors.Is(err, core.ErrIdentityUnavailable) {
		t.Fatalf("expired keys: %v", err)
	}
	i.fail.Store(false)
	token.age(keysRetry)
	if err := valid(); err != nil {
		t.Fatalf("after the outage: %v", err)
	}
}

// A token for another audience belongs to another trust, which may have the same issuer.
func TestAnotherAudienceIsAnotherTrust(t *testing.T) {
	i, token := setup(t)
	if subject, err := token.Identify(i.request(t, t.Context(), "k1", "someone-else")); subject != "" || err != nil {
		t.Fatalf("got %q %v", subject, err)
	}
}

func TestUsableKeys(t *testing.T) {
	key := newKey(t)
	foreign := `{"kty":"AKP","kid":"new","alg":"ML-DSA-44","pub":"AAAA"}`
	keys, err := usableKeys(publicSet(t, key, "k1", foreign, `{"kty":"OKP","crv":"X25519","kid":"x","x":"AAAA"}`, `7`))
	if err != nil || len(keys) != 1 || keys["k1"].Key == nil {
		t.Errorf("a new kind of key beside a known one: %v %v", keys, err)
	}
	private, err := json.Marshal(jose.JSONWebKey{Key: key, KeyID: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	same := publicSet(t, newKey(t), "k1", strings.TrimSuffix(strings.TrimPrefix(string(publicSet(t, key, "k1")), `{"keys":[`), `]}`))
	for name, raw := range map[string][]byte{"no usable key": []byte(`{"keys":[` + foreign + `]}`), "a private key": []byte(`{"keys":[` + string(private) + `]}`), "two keys under one ID": same, "not a set": []byte(`x`)} {
		if keys, err := usableKeys(raw); err == nil {
			t.Errorf("%s: %v", name, keys)
		}
	}
}
