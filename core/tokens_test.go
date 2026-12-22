package core

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fresh(value string) Token { return Token{Value: value, Expires: time.Now().Add(time.Hour)} }

// The exchange belongs to all who wait: it survives the one who began it and ends with the last one, who sees it end.
func TestExchangeEndsWithTheLastWaiter(t *testing.T) {
	tokens := NewTokens()
	began, ended := make(chan struct{}), atomic.Bool{}
	exchange := func(ctx context.Context) (Token, error) {
		close(began)
		<-ctx.Done()
		// Whoever comes while the cancelled exchange still ends gets one of their own.
		next := make(chan string, 1)
		go func() {
			got, _ := tokens.Get(t.Context(), "k", func(context.Context) (Token, error) { return fresh("next"), nil })
			next <- got
		}()
		select {
		case got := <-next:
			if got != "next" {
				t.Errorf("a new caller got %q", got)
			}
		case <-time.After(time.Second):
			t.Error("a new caller waits for the cancelled exchange")
		}
		time.Sleep(50 * time.Millisecond)
		ended.Store(true)
		return Token{}, ctx.Err()
	}
	wait := func() (leave func(), left chan error) {
		ctx, cancel := context.WithCancel(t.Context())
		left = make(chan error, 1)
		go func() {
			_, err := tokens.Get(ctx, "k", exchange)
			left <- err
		}()
		return cancel, left
	}
	waiting := func(n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			tokens.mu.Lock()
			got := tokens.flights["k"].waiting
			tokens.mu.Unlock()
			if got == n {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%d are waiting, not %d", got, n)
			}
		}
	}
	leaveFirst, first := wait()
	<-began
	leaveSecond, second := wait()
	waiting(2)
	leaveFirst()
	if err := <-first; AsFailure(err).Reason != "caller-gone" || ended.Load() {
		t.Errorf("%v, ended: %v", err, ended.Load())
	}
	time.Sleep(100 * time.Millisecond)
	if ended.Load() {
		t.Error("the exchange ended with the one who began it")
	}
	leaveSecond()
	if err := <-second; AsFailure(err).Reason != "caller-gone" || !ended.Load() {
		t.Errorf("%v, ended: %v", err, ended.Load())
	}
}

// The answer to a login that nobody waits for any more comes after the next login has its own. The newer one stays.
func TestLateAnswerOfACancelledExchange(t *testing.T) {
	for name, late := range map[string]error{"a token": nil, "a refusal": &CredentialRefused{FailBeforeSend("login-refused")}} {
		tokens := NewTokens()
		began, answer := make(chan struct{}), make(chan struct{})
		ctx, leave := context.WithCancel(t.Context())
		left := make(chan struct{})
		go func() {
			defer close(left)
			_, _ = tokens.Get(ctx, "a", func(context.Context) (Token, error) {
				close(began)
				<-answer
				return fresh("old"), late
			})
		}()
		<-began
		leave()
		for gone := false; !gone; time.Sleep(time.Millisecond) {
			tokens.mu.Lock()
			gone = tokens.flights["a"] == nil
			tokens.mu.Unlock()
		}
		get := func(value string) (string, error) {
			return tokens.Get(t.Context(), "a", func(context.Context) (Token, error) { return fresh(value), nil })
		}
		if got, err := get("new"); got != "new" {
			t.Fatalf("%s: %q %v", name, got, err)
		}
		close(answer)
		<-left
		if got, err := get("third"); got != "new" {
			t.Errorf("%s: after the late answer the next call got %q %v", name, got, err)
		}
		if len(tokens.refused) != 0 {
			t.Errorf("%s: the late refusal is remembered", name)
		}
	}
}

// However close two calls come, one key has one exchange.
func TestOneExchangeAtATime(t *testing.T) {
	tokens := NewTokens()
	for round := range 3000 {
		var exchanges atomic.Int32
		var all sync.WaitGroup
		for range 8 {
			all.Go(func() {
				_, _ = tokens.Get(t.Context(), strconv.Itoa(round), func(context.Context) (Token, error) {
					exchanges.Add(1)
					return fresh("x"), nil
				})
			})
		}
		all.Wait()
		if n := exchanges.Load(); n != 1 {
			t.Fatalf("round %d: %d exchanges", round, n)
		}
	}
}

func TestDroppedAndRefusedTokens(t *testing.T) {
	tokens := NewTokens()
	exchanges := 0
	get := func(key string, token Token, fails error) (string, error) {
		return tokens.Get(t.Context(), key, func(context.Context) (Token, error) { exchanges++; return token, fails })
	}
	_, _ = get("a", fresh("old"), nil)
	_, _ = get("b", fresh("other"), nil)
	tokens.Drop("old")
	_, _ = get("a", fresh("new"), nil)
	tokens.Drop("old") // a call that was still on its way with the old one
	for key, want := range map[string]string{"a": "new", "b": "other"} {
		if got, _ := get(key, Token{}, errors.New("a second exchange")); got != want {
			t.Errorf("%s: %q", key, got)
		}
	}
	exchanges = 0
	refused := &CredentialRefused{FailBeforeSend("login-refused")}
	for range 3 {
		if _, err := get("c", Token{}, refused); AsFailure(err).Reason != "login-refused" {
			t.Error(err)
		}
	}
	if exchanges != 1 {
		t.Errorf("%d exchanges with a refused credential", exchanges)
	}
	tokens.refused["c"] = refusal{refused, time.Now()}
	if got, err := get("c", fresh("repaired"), nil); got != "repaired" {
		t.Errorf("after a while: %q %v", got, err)
	}
}
