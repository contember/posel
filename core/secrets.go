package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrSecretGone        = errors.New("secret gone")
	ErrSecretUnavailable = errors.New("secret unavailable")
)

// Ref is `scheme://name` or `scheme://name#field`, where field selects a member of a JSON secret.
type Ref struct{ Scheme, Name, Field string }

func ParseRef(s string) (Ref, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" || u.RawQuery != "" || u.User != nil {
		// The text is not repeated: a value pasted instead of a reference would end up in a log.
		return Ref{}, errors.New("a secret must be a reference such as file://name#field, never a value")
	}
	return Ref{Scheme: u.Scheme, Name: strings.TrimSuffix(u.Host+u.Path, "/"), Field: u.Fragment}, nil
}

func (r Ref) String() string {
	if r.Field == "" {
		return r.source()
	}
	return r.source() + "#" + r.Field
}

func (r Ref) source() string { return r.Scheme + "://" + r.Name }

// Secrets caches secrets in memory and re-reads each on an interval. All fields of one secret come from one read.
type Secrets struct {
	providers map[string]SecretProvider
	refresh   time.Duration
	maxStale  time.Duration
	log       *slog.Logger

	mu      sync.Mutex
	entries map[string]*secretEntry
}

type secretEntry struct {
	ref    Ref
	cancel context.CancelFunc
	kick   chan chan error
	users  int
	loaded chan struct{} // closed after the first attempt

	mu       sync.Mutex
	raw      []byte
	version  int
	verified time.Time
	changed  time.Time
	failure  string
}

func NewSecrets(providers map[string]SecretProvider, refresh, maxStale time.Duration, log *slog.Logger) *Secrets {
	return &Secrets{providers: providers, refresh: refresh, maxStale: maxStale, log: log, entries: map[string]*secretEntry{}}
}

// Secret is one user's hold on a reference. Close releases it.
type Secret struct {
	Ref   Ref
	entry *secretEntry
	store *Secrets
}

// Check says whether a reference names a provider, without reading the secret.
func (s *Secrets) Check(reference string) error {
	_, _, err := s.resolve(reference)
	return err
}

func (s *Secrets) resolve(reference string) (Ref, SecretProvider, error) {
	ref, err := ParseRef(reference)
	if err != nil {
		return Ref{}, nil, err
	}
	provider := s.providers[ref.Scheme]
	if provider == nil {
		return Ref{}, nil, fmt.Errorf("no secret provider %q in the bootstrap", ref.Scheme)
	}
	return ref, provider, nil
}

func (s *Secrets) Open(reference string) (*Secret, error) {
	ref, provider, err := s.resolve(reference)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[ref.source()]
	if e == nil {
		ctx, cancel := context.WithCancel(context.Background())
		e = &secretEntry{ref: ref, cancel: cancel, kick: make(chan chan error), loaded: make(chan struct{})}
		s.entries[ref.source()] = e
		go s.keepFresh(ctx, e, provider)
	}
	e.users++
	return &Secret{Ref: ref, entry: e, store: s}, nil
}

func (h *Secret) Close() {
	if h.entry == nil {
		return
	}
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	h.entry.users--
	if h.entry.users == 0 {
		h.entry.cancel()
		delete(h.store.entries, h.Ref.source())
	}
}

func (s *Secrets) keepFresh(ctx context.Context, e *secretEntry, p SecretProvider) {
	first := true
	var asked chan error
	for {
		err := s.fetch(ctx, e, p)
		if first {
			close(e.loaded)
			first = false
		}
		if asked != nil {
			asked <- err
			asked = nil
		}
		wait := s.refresh - s.refresh/10 + rand.N(s.refresh/5+1)
		if err != nil {
			wait = min(wait, max(s.refresh/4, 100*time.Millisecond))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case asked = <-e.kick:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *Secrets) fetch(ctx context.Context, e *secretEntry, p SecretProvider) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := p.Fetch(ctx, e.ref.Name)
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err() // nobody uses the secret any more
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case err == nil:
		e.verified, e.failure = time.Now(), ""
		if e.raw == nil || string(raw) != string(e.raw) {
			e.raw, e.changed = raw, e.verified
			e.version++
			s.log.Info("secret loaded", "secret", e.ref.source(), "version", e.version)
		}
	case errors.Is(err, ErrSecretGone):
		e.raw, e.failure = nil, "gone"
		e.version++
		s.log.Error("secret gone; its integrations stop", "secret", e.ref.source())
	default:
		// A provider's error may quote the secret, so only the fact is logged.
		e.failure = "refresh failed"
		s.log.Warn("secret refresh failed", "secret", e.ref.source(), "verified", e.verified)
	}
	return err
}

// Get returns the value and the version of the whole secret it belongs to.
func (h *Secret) Get(ctx context.Context) (string, int, error) {
	values, version, err := GetTogether(ctx, h)
	if err != nil {
		return "", 0, err
	}
	return values[0], version, nil
}

// GetTogether reads several fields of one secret from the same version of it, so a key never meets the certificate of
// another version. References to different secrets are read one after another and the caller validates the pair.
func GetTogether(ctx context.Context, handles ...*Secret) ([]string, int, error) {
	values := make([]string, len(handles))
	total := 0
	docs := map[*secretEntry][]byte{}
	for i, h := range handles {
		raw, ok := docs[h.entry]
		if !ok {
			var version int
			var err error
			if raw, version, err = h.entry.current(ctx, h.store.maxStale); err != nil {
				return nil, 0, err
			}
			docs[h.entry] = raw
			total += version
		}
		value, err := selectField(raw, h.Ref.Field)
		if err != nil {
			return nil, 0, err
		}
		values[i] = value
	}
	return values, total, nil
}

func (e *secretEntry) current(ctx context.Context, maxStale time.Duration) ([]byte, int, error) {
	select {
	case <-e.loaded:
	case <-ctx.Done():
		return nil, 0, ErrSecretUnavailable
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.raw == nil || time.Since(e.verified) > maxStale {
		return nil, 0, ErrSecretUnavailable
	}
	return e.raw, e.version, nil
}

func selectField(raw []byte, field string) (string, error) {
	if field == "" {
		value := strings.TrimRight(string(raw), "\r\n")
		if value == "" {
			return "", ErrSecretUnavailable
		}
		return value, nil
	}
	var doc map[string]json.RawMessage
	var value string
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc[field], &value) != nil || value == "" {
		return "", ErrSecretUnavailable
	}
	return value, nil
}

// reload reads the secret again now. The handle must stay open: without a user nobody would answer.
func (h *Secret) reload(ctx context.Context) error {
	done := make(chan error, 1)
	select {
	case h.entry.kick <- done:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// stale says that the last read failed, so the value is an older one.
func (h *Secret) stale() bool {
	h.entry.mu.Lock()
	defer h.entry.mu.Unlock()
	return h.entry.failure != ""
}

// SecretStatus says how fresh a secret is, never what it is.
type SecretStatus struct {
	Secret   string    `json:"secret"`
	Version  int       `json:"version"`
	Verified time.Time `json:"lastVerified"`
	Changed  time.Time `json:"lastChanged"`
	Usable   bool      `json:"usable"`
	Failure  string    `json:"failure,omitempty"`
}

func (s *Secrets) Status() []SecretStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []SecretStatus{}
	for _, source := range SortedKeys(s.entries) {
		e := s.entries[source]
		e.mu.Lock()
		out = append(out, SecretStatus{source, e.version, e.verified, e.changed, e.raw != nil && time.Since(e.verified) <= s.maxStale, e.failure})
		e.mu.Unlock()
	}
	return out
}
