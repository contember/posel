package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"
)

// Tokens caches the short-lived tokens that vendors issue. A key names the exchange, the account and the version of
// the long-lived credential, so a rotated credential never meets a token of the old one.
type Tokens struct {
	mu      sync.Mutex
	cached  map[string]Token
	refused map[string]refusal
	flights map[string]*flight
}

// flight is one exchange and the calls that wait for it.
type flight struct {
	waiting int
	cancel  context.CancelFunc
	done    chan struct{}
	value   string
	err     error
}

type refusal struct {
	err   error
	until time.Time
}

// CredentialRefused marks the failure of an exchange in which the vendor did not take the credential. The next calls
// get the same answer for a while: each further try could bring the account closer to being locked.
type CredentialRefused struct{ *Failure }

func (r *CredentialRefused) Unwrap() error { return r.Failure }

// TokenKey hashes everything that shapes a token: the exchange with its whole configuration and the credentials.
func TokenKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return string(h.Sum(nil))
}

type Token struct {
	Value   string
	Expires time.Time
}

func NewTokens() *Tokens {
	return &Tokens{cached: map[string]Token{}, refused: map[string]refusal{}, flights: map[string]*flight{}}
}

const (
	tokenTimeout = 10 * time.Second
	// refusalMemory is short enough for a person who has just repaired the account at the vendor.
	refusalMemory = 15 * time.Second
)

// Get returns the cached token or runs the exchange once for all who wait. It goes on when one of them leaves. The last
// one ends it and waits for that, so once a stop has cut the calls, no credential is on its way either.
func (t *Tokens) Get(ctx context.Context, key string, exchange func(context.Context) (Token, error)) (string, error) {
	t.mu.Lock()
	if token, ok := t.cached[key]; ok && time.Now().Before(token.Expires) {
		t.mu.Unlock()
		return token.Value, nil
	}
	if r, ok := t.refused[key]; ok && time.Now().Before(r.until) {
		t.mu.Unlock()
		return "", r.err
	}
	f := t.flights[key]
	if f == nil {
		limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), tokenTimeout)
		f = &flight{cancel: cancel, done: make(chan struct{})}
		t.flights[key] = f
		go t.run(limited, key, f, exchange)
	}
	f.waiting++
	t.mu.Unlock()
	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
	}
	t.mu.Lock()
	f.waiting--
	last := f.waiting == 0
	if last {
		f.cancel()
		// Whoever comes now needs an exchange that was not cancelled.
		if t.flights[key] == f {
			delete(t.flights, key)
		}
	}
	t.mu.Unlock()
	if last {
		<-f.done
	}
	return "", FailBeforeSend(CutReason(ctx))
}

func (t *Tokens) run(ctx context.Context, key string, f *flight, exchange func(context.Context) (Token, error)) {
	defer close(f.done)
	defer f.cancel()
	token, err := exchange(ctx)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flights[key] != f {
		// Nobody waits any more. The next exchange may have its token already, and this one could be older.
		f.err = FailBeforeSend("cancelled")
		return
	}
	delete(t.flights, key)
	now := time.Now()
	maps.DeleteFunc(t.cached, func(_ string, old Token) bool { return now.After(old.Expires) })
	maps.DeleteFunc(t.refused, func(_ string, old refusal) bool { return now.After(old.until) })
	if f.value, f.err = token.Value, err; err != nil {
		if r := (*CredentialRefused)(nil); errors.As(err, &r) {
			t.refused[key] = refusal{err, now.Add(refusalMemory)}
		}
		return
	}
	// Ends early, so a token does not expire on the way; a short one keeps half of its life.
	life := token.Expires.Sub(now)
	token.Expires = token.Expires.Add(-min(time.Minute, life/2))
	t.cached[key] = token
}

// Drop forgets a token the vendor refused. A newer one stays, since it is another value.
func (t *Tokens) Drop(value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.cached, func(_ string, have Token) bool { return have.Value == value })
}
