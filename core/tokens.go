package core

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Tokens caches the short-lived tokens that vendors issue. A key names the exchange, the account and the version of
// the long-lived credential, so a rotated credential never meets a token of the old one.
type Tokens struct {
	flight singleflight.Group
	mu     sync.Mutex
	cached map[string]Token
}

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

func NewTokens() *Tokens { return &Tokens{cached: map[string]Token{}} }

const tokenTimeout = 10 * time.Second

// Get returns the cached token or runs the exchange once for all who wait. The exchange has its own time limit and
// does not end with the caller that started it.
func (t *Tokens) Get(ctx context.Context, key string, exchange func(context.Context) (Token, error)) (string, error) {
	t.mu.Lock()
	token, ok := t.cached[key]
	t.mu.Unlock()
	if ok && time.Now().Before(token.Expires) {
		return token.Value, nil
	}
	ch := t.flight.DoChan(key, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), tokenTimeout)
		defer cancel()
		token, err := exchange(ctx)
		if err != nil {
			return nil, err
		}
		// Ends early, so a token does not expire on the way; a short one keeps half of its life.
		life := time.Until(token.Expires)
		token.Expires = token.Expires.Add(-min(time.Minute, life/2))
		t.mu.Lock()
		defer t.mu.Unlock()
		maps.DeleteFunc(t.cached, func(_ string, old Token) bool { return time.Now().After(old.Expires) })
		t.cached[key] = token
		return token, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(Token).Value, nil
	case <-ctx.Done():
		return "", FailBeforeSend(CutReason(ctx))
	}
}

// Drop forgets a token the vendor refused. A newer one stays, since it is another value.
func (t *Tokens) Drop(value string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	maps.DeleteFunc(t.cached, func(_ string, have Token) bool { return have.Value == value })
}
