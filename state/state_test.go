package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"go.etcd.io/bbolt"

	"github.com/contember/posel/core"
)

func TestFile(t *testing.T) {
	suite(t, func(t *testing.T) Store {
		s, err := OpenFile(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}, func(*testing.T, Store) {})
}

// Damage must not open a limit anew or lift a stop. Neither may it be found only by the call that meets it.
func TestDamagedFile(t *testing.T) {
	key := totalKey("2026-03-01", "refunds")
	put := func(bucket, key, raw []byte) func(*bbolt.Tx) error {
		return func(tx *bbolt.Tx) error { return tx.Bucket(bucket).Put(key, raw) }
	}
	for name, damage := range map[string]func(*bbolt.Tx) error{
		"short total":                  put(bTotals, key, []byte{1}),
		"negative total":               put(bTotals, key, bytes.Repeat([]byte{255}, 8)),
		"lower total":                  put(bTotals, key, number(0)),
		"higher total":                 put(bTotals, key, number(101)),
		"total of nothing":             put(bTotals, totalKey("2026-03-02", "refunds"), number(5)),
		"missing total":                func(tx *bbolt.Tx) error { return tx.Bucket(bTotals).Delete(key) },
		"unreadable reservation":       put(bHeld, []byte("a"), []byte("{")),
		"version of suspensions":       put(bMeta, kSuspensions, []byte{1}),
		"active revision":              put(bMeta, kActive, []byte{}),
		"suspension of another form":   put(bSuspensions, []byte("x"), []byte(`{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","place":"https://shop.example.com","at":"2026-03-01T00:00:00Z"}`)),
		"suspension that names nobody": put(bSuspensions, []byte("x"), []byte(`{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","at":"2026-03-01T00:00:00Z"}`)),
	} {
		path := filepath.Join(t.TempDir(), "state.db")
		s, err := OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100}
		if err := errors.Join(s.Reserve(t.Context(), r, 100, 0), s.db.Update(damage), s.Close()); err != nil {
			t.Fatal(err)
		}
		if s, err = OpenFile(path); err != nil {
			continue
		}
		_, _, suspensions := s.Suspensions(t.Context())
		_, active := s.Active(t.Context())
		if suspensions == nil && active == nil {
			t.Errorf("%s: nobody noticed", name)
		}
		_ = s.Close()
	}

	// Damage under a running instance: an attempt that was given up does not come back for ever, an outcome does.
	s, err := OpenFile(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.db.Update(put(bHeld, []byte("a"), []byte("{"))); err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(t.Context(), "a", "2", core.NotDone); err != nil {
		t.Errorf("giving up: %v", err)
	}
	if err := s.Settle(t.Context(), "a", "1", core.Done); !errors.Is(err, errDamaged) {
		t.Errorf("an outcome was lost: %v", err)
	}
}

// testTable makes a table in the local DynamoDB, whose address is in the variable.
func testTable(t *testing.T) *Dynamo {
	endpoint := os.Getenv("POSEL_TEST_DYNAMODB")
	if endpoint == "" {
		t.Skip("POSEL_TEST_DYNAMODB is not set")
	}
	c := DynamoDB{Table: "posel-" + rand.Text(), Region: "eu-central-1", Endpoint: endpoint}
	db := dynamodb.New(dynamodb.Options{Region: c.Region, BaseEndpoint: &endpoint, Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")})
	_, err := db.CreateTable(t.Context(), &dynamodb.CreateTableInput{
		TableName: &c.Table, BillingMode: types.BillingModePayPerRequest,
		AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String("pk"), AttributeType: "S"}, {AttributeName: aws.String("sk"), AttributeType: "S"}},
		KeySchema:            []types.KeySchemaElement{{AttributeName: aws.String("pk"), KeyType: "HASH"}, {AttributeName: aws.String("sk"), KeyType: "RANGE"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	s, err := OpenDynamo(t.Context(), c, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	c.Table = "missing"
	if _, err := OpenDynamo(t.Context(), c, slog.Default()); err == nil {
		t.Error("a missing table did not show")
	}
	return s
}

func TestDynamo(t *testing.T) {
	suite(t, func(t *testing.T) Store { return testTable(t) }, func(t *testing.T, s Store) { silent(t, s.(*Dynamo)) })
}

// silent makes the instance one that has not written for long.
func silent(t *testing.T, s *Dynamo) {
	t.Helper()
	i, err := s.get(t.Context(), pkInstance, s.instance)
	if err != nil {
		t.Fatal(err)
	}
	i["seen"] = whole(time.Now().Add(-silence).Unix())
	if _, err := s.client.PutItem(t.Context(), &dynamodb.PutItemInput{TableName: s.table, Item: i}); err != nil {
		t.Fatal(err)
	}
}

// Another instance may run the call or know how it ended. While it lives nobody releases the amount, whatever the
// clock says about the call.
func TestReleaseAtAnotherInstance(t *testing.T) {
	a := testTable(t)
	b, err := OpenDynamo(t.Context(), DynamoDB{Table: *a.table, Region: "eu-central-1", Endpoint: os.Getenv("POSEL_TEST_DYNAMODB")}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100, Until: time.Now().Add(-time.Minute)}
	if err := a.Reserve(t.Context(), r, 100, 0); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(t.Context(), "a", "1", "olga", "x"); !errors.Is(err, ErrRunning) {
		t.Errorf("its instance lives: %v", err)
	}
	silent(t, a)
	if err := b.Release(t.Context(), "a", "1", "olga", "x"); err != nil {
		t.Errorf("its instance is gone: %v", err)
	}
	// The one that made it knows whether it still runs. It was asked before.
	r.ID = "b"
	if err := errors.Join(a.live(t.Context()), a.Reserve(t.Context(), r, 100, 0), a.Release(t.Context(), "b", "1", "olga", "x")); err != nil {
		t.Errorf("at its own instance: %v", err)
	}
}

// openBehind opens the table once more, through a line on which `before` sees each request first.
func openBehind(t *testing.T, s *Dynamo, before func(action, body string)) *Dynamo {
	t.Helper()
	table := must(url.Parse(os.Getenv("POSEL_TEST_DYNAMODB")))
	forward := httputil.NewSingleHostReverseProxy(table)
	line := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := must(io.ReadAll(r.Body))
		_, action, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
		before(action, string(body))
		// It goes on also when its sender has given up. Without a context that can end, the proxy would watch the sender's
		// connection instead.
		ctx, end := context.WithCancel(context.WithoutCancel(r.Context()))
		defer end()
		r = r.WithContext(ctx)
		r.Body = io.NopCloser(bytes.NewReader(body))
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(line.Close)
	b, err := OpenDynamo(t.Context(), DynamoDB{Table: *s.table, Region: "eu-central-1", Endpoint: line.URL}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A release is decided by what the table holds when it is written, not when it was read.
func TestReleaseMeetsALateOutcome(t *testing.T) {
	for name, c := range map[string]struct {
		meanwhile func(a *Dynamo) error
		want      error
	}{
		"it was carried out":     {func(a *Dynamo) error { return a.Settle(context.Background(), "a", "1", core.Done) }, ErrDone},
		"its instance came back": {func(a *Dynamo) error { return a.live(context.Background()) }, ErrRunning},
		"it did not happen":      {func(a *Dynamo) error { return a.Settle(context.Background(), "a", "1", core.NotDone) }, ErrOtherAttempt},
	} {
		a := testTable(t)
		var once sync.Once
		b := openBehind(t, a, func(action, _ string) {
			if action == "TransactWriteItems" {
				once.Do(func() {
					if err := c.meanwhile(a); err != nil {
						t.Error(err)
					}
				})
			}
		})
		r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100, Until: time.Now().Add(-time.Minute)}
		if err := a.Reserve(t.Context(), r, 100, 0); err != nil {
			t.Fatal(err)
		}
		silent(t, a)
		if err := b.Release(t.Context(), "a", "1", "olga", "x"); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if l, err := a.Limits(t.Context(), r.Day); err != nil || l.Reservations[0].ReleasedBy != "" {
			t.Errorf("%s: %+v %v", name, l, err)
		}
	}
}

// The caller gives up while its reservation is on the way to the table. Nothing was sent, so nothing may stay taken,
// whether it arrives before or after the attempt is cancelled.
func TestLateReservation(t *testing.T) {
	for name, early := range map[string]bool{"before it is cancelled": true, "after it": false} {
		a := testTable(t)
		sent, arrive, arrived := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var first, cancelled sync.Once
		b := openBehind(t, a, func(action, body string) {
			switch {
			case action == "TransactWriteItems":
				first.Do(func() {
					close(sent)
					<-arrive
					// On its own way: the line forwards it only after this returns.
					go func() {
						defer close(arrived)
						for end := time.Now().Add(10 * time.Second); early; {
							if l, err := a.Limits(context.Background(), "2026-03-01"); err == nil && len(l.Reservations) == 1 {
								return
							} else if err != nil || time.Now().After(end) {
								t.Errorf("the reservation did not arrive: %v", err)
								return
							}
						}
					}()
				})
			case action == "PutItem" && strings.Contains(body, pkCancelled) && early:
				cancelled.Do(func() { close(arrive); <-arrived })
			}
		})
		r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100}
		ctx, leave := context.WithCancel(t.Context())
		go func() { <-sent; leave() }()
		if err := b.Reserve(ctx, r, 100, 0); err == nil {
			t.Fatal("the caller did not give up")
		}
		if err := b.Settle(t.Context(), "a", "1", core.NotDone); err != nil {
			t.Fatal(err)
		}
		if !early {
			close(arrive)
			time.Sleep(300 * time.Millisecond)
		}
		if l, err := a.Limits(t.Context(), r.Day); err != nil || l.Totals["refunds"] != 0 {
			t.Errorf("%s: %+v %v", name, l, err)
		}
		r.Attempt = "2"
		if err := b.Reserve(t.Context(), r, 100, 0); err != nil {
			t.Errorf("%s: the operation again: %v", name, err)
		}
	}
}

// An older write of an attempt that was given back takes nothing any more.
func TestAttemptIsGivenBackForGood(t *testing.T) {
	s := testTable(t)
	r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100}
	if err := errors.Join(s.Reserve(t.Context(), r, 100, 0), s.Settle(t.Context(), "a", "1", core.NotDone)); err != nil {
		t.Fatal(err)
	}
	if err := s.Reserve(t.Context(), r, 100, 0); !errors.Is(err, errCancelled) {
		t.Errorf("the same attempt: %v", err)
	}
	r.Attempt = "2"
	if err := s.Reserve(t.Context(), r, 100, 0); err != nil {
		t.Errorf("the next attempt: %v", err)
	}
}

// Whatever a call may write about itself leaves room for how it ends, in a record of at most 400 KB.
func TestLargestReservation(t *testing.T) {
	s := testTable(t)
	r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 1, About: map[string]string{"id": strings.Repeat("\x01", 16<<10)}}
	err := errors.Join(s.Reserve(t.Context(), r, 100, 0), s.Settle(t.Context(), "a", "1", core.Unknown), s.Release(t.Context(), "a", "1", "olga", strings.Repeat("\x01", 1000)))
	if err != nil {
		t.Error(err)
	}
}

// What is not a number or not a known suspension is an error and never zero or nothing.
func TestDamagedTable(t *testing.T) {
	s := testTable(t)
	ctx := t.Context()
	put := func(i item, more item) {
		t.Helper()
		maps.Copy(i, more)
		if _, err := s.client.PutItem(ctx, &dynamodb.PutItemInput{TableName: s.table, Item: i}); err != nil {
			t.Fatal(err)
		}
	}
	for name, more := range map[string]item{
		"no version": {"record": text("[]")},
		"no list":    {"number": whole(1), "record": text("null")},
		"no forms":   {"number": whole(1), "record": text(`[{"id":"x","kind":"upstream","target":"shop"}]`)},
		"new field":  {"number": whole(1), "record": text(`[{"id":"x","kind":"upstream","target":"shop","forms":[{"name":"shop"}],"scope":"x"}]`)},
	} {
		put(key(pkMeta, skSuspensions), more)
		if list, _, err := s.Suspensions(ctx); err == nil {
			t.Errorf("suspensions with %s: %v", name, list)
		}
	}
	put(key(pkMeta, skSuspensions), item{"number": whole(1), "record": text("[]")})

	r := core.Reservation{ID: "a", Attempt: "1", Counter: "refunds", Day: "2026-03-01", Amount: 100}
	if err := s.Reserve(ctx, r, 100, 1); err != nil {
		t.Fatal(err)
	}
	put(key(pkDay+r.Day, skTotal+r.Counter), item{"taken": whole(99)})
	if err := s.Settle(ctx, "a", "1", core.NotDone); !errors.Is(err, errDamaged) {
		t.Errorf("a total went below zero: %v", err)
	}
	put(key(pkDay+r.Day, skTotal+r.Counter), nil)
	if l, err := s.Limits(ctx, r.Day); err == nil {
		t.Errorf("a total without a number: %+v", l)
	}
	r.ID = "b"
	if err := s.Reserve(ctx, r, 100, 1); !errors.Is(err, errDamaged) {
		t.Errorf("a total without a number: %v", err)
	}
	for name, more := range map[string]item{"no number": nil, "no such revision": {"number": whole(7)}} {
		put(key(pkMeta, skActive), more)
		if r, err := s.Active(ctx); err == nil {
			t.Errorf("an active revision with %s: %+v", name, r)
		}
	}

	// A reservation that lost a part of itself must not look free.
	whole := func() item {
		i, err := held(&Reservation{Reservation: r, Held: true, Outcome: core.Done})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	r.Counter = "others"
	for name, change := range map[string]func(item){
		"no standing":      func(i item) { delete(i, "held") },
		"another standing": func(i item) { i["held"] = text("released") },
		"no content":       func(i item) { i["record"] = text("null") },
		"half a record":    func(i item) { i["record"] = text(`{"id":"b",`) },
		"another ID":       func(i item) { i["record"] = text(strings.Replace(textOf(i, "record"), `"id":"b"`, `"id":"c"`, 1)) },
		"no attempt": func(i item) {
			i["record"] = text(strings.Replace(textOf(i, "record"), `"attempt":"1"`, `"attempt":""`, 1))
		},
	} {
		i := whole()
		change(i)
		put(i, nil)
		next := r
		next.Attempt = "2"
		if err := s.Reserve(ctx, next, 100, 1); !errors.Is(err, errDamaged) {
			t.Errorf("a reservation with %s: %v", name, err)
		}
		if earlier, err := s.Earlier(ctx, "b", "2"); !errors.Is(err, errDamaged) {
			t.Errorf("a reservation with %s: earlier %v %v", name, earlier, err)
		}
		// The core gives such an attempt up. It must not come back for ever, and its late write takes nothing.
		if err := s.Settle(ctx, "b", "2", core.NotDone); err != nil {
			t.Errorf("a reservation with %s: giving up: %v", name, err)
		}
		if i, err := s.get(ctx, pkCancelled, "2"); err != nil || i == nil {
			t.Errorf("a reservation with %s: the attempt is not cancelled: %v", name, err)
		}
		if _, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{TableName: s.table, Key: key(pkCancelled, "2")}); err != nil {
			t.Fatal(err)
		}
		if err := s.Settle(ctx, "b", "1", core.Done); !errors.Is(err, errDamaged) {
			t.Errorf("a reservation with %s: an outcome was lost: %v", name, err)
		}
	}
}

// suite is what every store must hold to, whatever is behind it.
func suite(t *testing.T, open func(*testing.T) Store, die func(*testing.T, Store)) {
	ctx := t.Context()
	is := func(t *testing.T, what string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) || want == nil && got != nil {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	refund := func(id, attempt string, amount int64) core.Reservation {
		return core.Reservation{ID: id, Attempt: attempt, Counter: "refunds", Day: "2026-03-01", Amount: amount}
	}
	total := func(t *testing.T, s Store, day string) int64 {
		t.Helper()
		l, err := s.Limits(ctx, day)
		is(t, "limits", err, nil)
		return l.Totals["refunds"]
	}

	t.Run("a day's total stops at the limit", func(t *testing.T) {
		s := open(t)
		is(t, "first", s.Reserve(ctx, refund("a", "1", 60), 100, 0), nil)
		is(t, "over", s.Reserve(ctx, refund("b", "1", 41), 100, 0), core.ErrOverLimit)
		is(t, "up to the limit", s.Reserve(ctx, refund("c", "1", 40), 100, 0), nil)
		is(t, "one more", s.Reserve(ctx, refund("d", "1", 1), 100, 0), core.ErrOverLimit)
		is(t, "a negative amount", s.Reserve(ctx, refund("e", "1", -50), 100, 0), core.ErrOverLimit)
		is(t, "a lowered limit", s.Reserve(ctx, refund("f", "1", 1), 50, 0), core.ErrOverLimit)
		other := refund("g", "1", 100)
		other.Day = "2026-03-02"
		is(t, "the next day", s.Reserve(ctx, other, 100, 0), nil)
		other = refund("h", "1", 100)
		other.Counter = "others"
		is(t, "another counter", s.Reserve(ctx, other, 100, 0), nil)
		if got := total(t, s, "2026-03-01"); got != 100 {
			t.Errorf("total %d", got)
		}
	})

	t.Run("one operation holds one reservation", func(t *testing.T) {
		s := open(t)
		is(t, "first", s.Reserve(ctx, refund("a", "1", 60), 200, 0), nil)
		is(t, "again", s.Reserve(ctx, refund("a", "2", 60), 200, 0), core.ErrHeld)
		later := refund("a", "3", 60)
		later.Day = "2026-03-02"
		is(t, "again on another day", s.Reserve(ctx, later, 200, 0), core.ErrHeld)
		is(t, "another attempt gives back", s.Settle(ctx, "a", "2", core.NotDone), nil)
		if got := total(t, s, "2026-03-01"); got != 60 {
			t.Errorf("a stranger returned the reservation: total %d", got)
		}
		for range 2 {
			is(t, "its own attempt gives back", s.Settle(ctx, "a", "1", core.NotDone), nil)
		}
		is(t, "an unknown one", s.Settle(ctx, "z", "1", core.NotDone), nil)
		if got := total(t, s, "2026-03-01"); got != 0 {
			t.Errorf("total %d after the return", got)
		}
		is(t, "a returned one goes out again", s.Reserve(ctx, refund("a", "4", 60), 200, 0), nil)
	})

	t.Run("a person's release frees the amount only", func(t *testing.T) {
		s := open(t)
		is(t, "reserve", s.Reserve(ctx, refund("a", "1", 60), 100, 0), nil)
		die(t, s)
		is(t, "release", s.Release(ctx, "a", "1", "alice", "seen at the vendor"), nil)
		is(t, "release again", s.Release(ctx, "a", "1", "alice", "x"), ErrOtherAttempt)
		is(t, "release of nothing", s.Release(ctx, "z", "1", "alice", "x"), ErrNotFound)
		is(t, "the late return of its call", s.Settle(ctx, "a", "1", core.NotDone), nil)
		is(t, "the same operation", s.Reserve(ctx, refund("a", "2", 60), 100, 0), core.ErrHeld)
		if got := total(t, s, "2026-03-01"); got != 0 {
			t.Errorf("total %d", got)
		}
		l, err := s.Limits(ctx, "2026-03-01")
		is(t, "limits", err, nil)
		if len(l.Reservations) != 1 || l.Reservations[0].Held || l.Reservations[0].ReleasedBy != "alice" {
			t.Errorf("%+v", l.Reservations)
		}
		log, err := s.AuditLog(ctx, Page{Limit: 100})
		is(t, "audit", err, nil)
		if len(log) != 1 || log[0].Actor != "alice" || log[0].Action != "release" || log[0].Reason != "seen at the vendor" {
			t.Errorf("%+v", log)
		}
	})

	t.Run("only an unknown outcome can be released", func(t *testing.T) {
		s := open(t)
		running := refund("a", "1", 10)
		running.Until = time.Now().Add(time.Hour)
		is(t, "reserve", s.Reserve(ctx, running, 100, 0), nil)
		is(t, "release of a running one", s.Release(ctx, "a", "1", "alice", "x"), ErrRunning)
		is(t, "it was refused", s.Settle(ctx, "a", "1", core.NotDone), nil)
		running.Attempt = "2"
		is(t, "again", s.Reserve(ctx, running, 100, 0), nil)
		is(t, "unknown", s.Settle(ctx, "a", "2", core.Unknown), nil)
		is(t, "release of the attempt before", s.Release(ctx, "a", "1", "alice", "x"), ErrOtherAttempt)
		is(t, "release of an unknown one", s.Release(ctx, "a", "2", "alice", "x"), nil)

		done := refund("b", "3", 20)
		is(t, "reserve", s.Reserve(ctx, done, 100, 0), nil)
		is(t, "done", s.Settle(ctx, "b", "3", core.Done), nil)
		is(t, "release of a done one", s.Release(ctx, "b", "3", "alice", "x"), ErrDone)

		// Its instance died in the middle: nobody will write down how it ended.
		lost := refund("c", "4", 40)
		lost.Until = time.Now().Add(-time.Second)
		is(t, "reserve", s.Reserve(ctx, lost, 100, 0), nil)
		if got := total(t, s, "2026-03-01"); got != 60 {
			t.Errorf("total %d", got)
		}
		die(t, s)
		is(t, "release of a lost one", s.Release(ctx, "c", "4", "alice", "x"), nil)
		if got := total(t, s, "2026-03-01"); got != 20 {
			t.Errorf("total %d", got)
		}
	})

	t.Run("an earlier attempt is known", func(t *testing.T) {
		s := open(t)
		earlier := func(when string, want bool) {
			t.Helper()
			if got, err := s.Earlier(ctx, "a", "9"); err != nil || got != want {
				t.Errorf("%s: %v %v", when, got, err)
			}
		}
		earlier("none", false)
		is(t, "reserve", s.Reserve(ctx, refund("a", "1", 10), 100, 0), nil)
		earlier("it runs", true)
		if own, err := s.Earlier(ctx, "a", "1"); err != nil || own {
			t.Errorf("the attempt itself: %v %v", own, err)
		}
		is(t, "refused", s.Settle(ctx, "a", "1", core.NotDone), nil)
		earlier("it did not happen", false)
		is(t, "reserve", s.Reserve(ctx, refund("a", "2", 10), 100, 0), nil)
		is(t, "done", s.Settle(ctx, "a", "2", core.Unknown), nil)
		earlier("unknown", true)
		is(t, "release", s.Release(ctx, "a", "2", "alice", "x"), nil)
		earlier("released", true)
	})

	t.Run("the same attempt again takes nothing more", func(t *testing.T) {
		s := open(t)
		for range 2 {
			is(t, "reserve", s.Reserve(ctx, refund("a", "1", 60), 100, 0), nil)
		}
		if got := total(t, s, "2026-03-01"); got != 60 {
			t.Errorf("total %d", got)
		}
	})

	// More than 32 bits hold.
	t.Run("large amounts", func(t *testing.T) {
		s := open(t)
		const half = int64(1) << 31
		is(t, "first", s.Reserve(ctx, refund("a", "1", half), 2*half, 0), nil)
		is(t, "over", s.Reserve(ctx, refund("b", "1", half+1), 2*half, 0), core.ErrOverLimit)
		is(t, "second", s.Reserve(ctx, refund("b", "1", half), 2*half, 0), nil)
		is(t, "refused", s.Settle(ctx, "a", "1", core.NotDone), nil)
		if got := total(t, s, "2026-03-01"); got != half {
			t.Errorf("total %d", got)
		}
	})

	t.Run("a reservation knows the suspensions", func(t *testing.T) {
		s := open(t)
		is(t, "suspend", s.Suspend(ctx, core.Suspension{ID: "x", Kind: "upstream", Target: "shop", By: "alice", Forms: []core.Form{{Name: "shop"}}}, 0), nil)
		is(t, "judged before the stop", s.Reserve(ctx, refund("a", "1", 1), 100, 0), core.ErrSuspensionsChanged)
		list, version, err := s.Suspensions(ctx)
		is(t, "suspensions", err, nil)
		if len(list) != 1 || list[0].ID != "x" {
			t.Errorf("%+v", list)
		}
		is(t, "judged after it", s.Reserve(ctx, refund("a", "1", 1), 100, version), nil)
		is(t, "resume", s.Resume(ctx, "x", "bob", nil), nil)
		is(t, "resume again", s.Resume(ctx, "x", "bob", nil), ErrNotFound)
		is(t, "judged before the resume", s.Reserve(ctx, refund("b", "1", 1), 100, version), core.ErrSuspensionsChanged)
	})

	t.Run("many at once", func(t *testing.T) {
		s := open(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		passed := map[string]int{}
		for i := range 40 {
			id := string(rune('a' + i%20)) // each operation twice
			wg.Go(func() {
				err := s.Reserve(context.Background(), refund(id, string(rune('A'+i)), 10), 100, 0)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					passed[id]++
				case !errors.Is(err, core.ErrHeld) && !errors.Is(err, core.ErrOverLimit):
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if len(passed) != 10 || total(t, s, "2026-03-01") != 100 {
			t.Errorf("%d operations passed, total %d", len(passed), total(t, s, "2026-03-01"))
		}
	})

	t.Run("changes at once", func(t *testing.T) {
		s := open(t)
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				x := core.Suspension{ID: fmt.Sprint(i), Kind: "upstream", Target: "shop", By: "alice", Forms: []core.Form{{Name: "shop"}}}
				is(t, "suspend", s.Suspend(ctx, x, 0), nil)
				is(t, "audit", s.Audit(ctx, AuditRecord{Actor: "bob"}), nil)
			})
		}
		wg.Wait()
		list, version, err := s.Suspensions(ctx)
		if err != nil || len(list) != 20 || version != 20 {
			t.Errorf("%d suspensions, version %d, %v", len(list), version, err)
		}
		if log, err := s.AuditLog(ctx, Page{Limit: 100}); err != nil || len(log) != 40 || log[0].Seq != 40 {
			t.Errorf("%d records, %v", len(log), err)
		}
	})

	t.Run("revisions", func(t *testing.T) {
		s := open(t)
		spec, err := core.ParseSpec([]byte("apiVersion: posel/v1"))
		is(t, "spec", err, nil)
		r, err := s.Active(ctx)
		if is(t, "active", err, nil); r != nil {
			t.Errorf("active %+v before the first apply", r)
		}
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 0, By: "alice"})
		is(t, "put", err, nil)
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 0, By: "bob"})
		is(t, "put against an old one", err, ErrConflict)
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 1, By: "bob", RollbackOf: 1})
		is(t, "rollback", err, nil)
		if r, err = s.Active(ctx); err != nil || r.ID != 2 || r.RollbackOf != 1 || r.Hash != spec.Hash() || len(r.Spec) == 0 {
			t.Errorf("active %+v %v", r, err)
		}
		if r, err = s.Revision(ctx, 3); err != nil || r != nil {
			t.Errorf("revision 3: %+v %v", r, err)
		}
		list, err := s.Revisions(ctx, Page{Limit: 100})
		if err != nil || len(list) != 2 || list[0].Spec != nil {
			t.Errorf("%+v %v", list, err)
		}
		log, err := s.AuditLog(ctx, Page{Limit: 100})
		if err != nil || len(log) != 2 || log[0].Action != "rollback" || log[0].Actor != "bob" {
			t.Errorf("%+v %v", log, err)
		}
	})

	t.Run("what an application states", func(t *testing.T) {
		s := open(t)
		spec, err := core.ParseSpec([]byte("apiVersion: posel/v1"))
		is(t, "spec", err, nil)
		statement := func(operation string) *core.Stated {
			return &core.Stated{Operation: operation, Operator: core.StatedOperator{ID: "u-" + operation, Name: "Alice"}}
		}
		x := core.Suspension{ID: "x", Kind: "upstream", Target: "shop", By: "page", Forms: []core.Form{{Name: "shop"}}, Stated: statement("1")}
		is(t, "suspend", s.Suspend(ctx, x, 0), nil)
		list, version, err := s.Suspensions(ctx)
		if is(t, "suspensions", err, nil); len(list) != 1 || list[0].Stated == nil || *list[0].Stated != *x.Stated {
			t.Fatalf("%+v", list)
		}
		list[0].Forms = append(list[0].Forms, core.Form{Name: "store"})
		_, err = s.Put(ctx, Change{Spec: spec, Suspensions: list, Version: version, By: "alice"})
		is(t, "put", err, nil)
		if list, _, err = s.Suspensions(ctx); err != nil || len(list) != 1 || list[0].Stated == nil || *list[0].Stated != *x.Stated {
			t.Fatalf("after an apply: %+v %v", list, err)
		}
		is(t, "resume", s.Resume(ctx, "x", "page", statement("2")), nil)
		log, err := s.AuditLog(ctx, Page{Limit: 3})
		if is(t, "audit", err, nil); len(log) != 3 || log[0].Stated == nil || *log[0].Stated != *statement("2") || log[1].Stated != nil || log[2].Stated == nil || *log[2].Stated != *x.Stated {
			t.Errorf("%+v", log)
		}
	})

	t.Run("applications at once leave room", func(t *testing.T) {
		s := open(t)
		stop := func(id string, stated *core.Stated) error {
			return s.Suspend(ctx, core.Suspension{ID: id, Kind: "upstream", Target: "shop", By: "page", Forms: []core.Form{{Name: "shop"}}, Stated: stated}, 0)
		}
		for n := range MaxStated - 1 {
			is(t, "suspend", stop(fmt.Sprint(n), &core.Stated{Operation: "op"}), nil)
		}
		var wg sync.WaitGroup
		var made, full atomic.Int32
		for n := range 6 {
			wg.Go(func() {
				switch err := stop(fmt.Sprint("late", n), &core.Stated{Operation: "op"}); {
				case err == nil:
					made.Add(1)
				case errors.Is(err, ErrFull):
					full.Add(1)
				default:
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if made.Load() != 1 || full.Load() != 5 {
			t.Errorf("%d made, %d refused", made.Load(), full.Load())
		}
		is(t, "a person's", stop("person", nil), nil)
	})

	t.Run("suspensions that go with a revision", func(t *testing.T) {
		s := open(t)
		spec, err := core.ParseSpec([]byte("apiVersion: posel/v1"))
		is(t, "spec", err, nil)
		x := core.Suspension{ID: "x", Kind: "upstream", Target: "shop", By: "alice", Forms: []core.Form{{Name: "shop"}}}
		is(t, "suspend", s.Suspend(ctx, x, 0), nil)
		_, before, err := s.Suspensions(ctx)
		is(t, "suspensions", err, nil)
		x.Forms = append(x.Forms, core.Form{Name: "store"})
		_, err = s.Put(ctx, Change{Spec: spec, Suspensions: []core.Suspension{x}, Version: before, Expected: 5, By: "alice"})
		is(t, "put against an old one", err, ErrConflict)
		list, version, err := s.Suspensions(ctx)
		if is(t, "suspensions", err, nil); version != before || len(list[0].Forms) != 1 {
			t.Errorf("a refused apply changed %+v, version %d", list, version)
		}
		_, err = s.Put(ctx, Change{Spec: spec, Suspensions: []core.Suspension{x}, Version: before, Expected: 0, By: "alice"})
		is(t, "put", err, nil)
		list, version, err = s.Suspensions(ctx)
		if is(t, "suspensions", err, nil); version == before || len(list) != 1 || len(list[0].Forms) != 2 {
			t.Errorf("got %+v, version %d", list, version)
		}
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 1, Version: before, By: "alice"})
		is(t, "put for older suspensions", err, core.ErrSuspensionsChanged)
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 1, Version: before, Suspensions: []core.Suspension{x}, By: "alice"})
		is(t, "put with suspensions made from older ones", err, core.ErrSuspensionsChanged)
		is(t, "a stop that knows an older revision", s.Suspend(ctx, core.Suspension{ID: "y", Kind: "upstream", Target: "shop", By: "alice"}, 0), ErrConflict)
		_, err = s.Put(ctx, Change{Spec: spec, Expected: 1, Version: version, By: "alice"})
		is(t, "put", err, nil)
		if _, same, _ := s.Suspensions(ctx); same != version {
			t.Error("an apply that touched no suspension changed their version")
		}
	})

	t.Run("ended suspensions and pages", func(t *testing.T) {
		s := open(t)
		past := time.Now().Add(-time.Minute)
		for n := range 250 {
			is(t, "suspend", s.Suspend(ctx, core.Suspension{ID: fmt.Sprintf("s%03d", n), Kind: "upstream", Target: "shop", Forms: []core.Form{{Name: "shop"}}, By: "olga", Expires: &past}, 0), nil)
		}
		if list, _, err := s.Suspensions(ctx); err != nil || len(list) != 0 {
			t.Errorf("%d in force, %v", len(list), err)
		}
		is(t, "an ended one is dropped", s.Resume(ctx, "s000", "olga", nil), ErrNotFound)
		var seen []uint64
		for before := uint64(0); ; {
			list, err := s.AuditLog(ctx, Page{Before: before, Limit: 100})
			if is(t, "audit", err, nil); len(list) == 0 {
				break
			}
			for _, r := range list {
				seen = append(seen, r.Seq)
			}
			before = list[len(list)-1].Seq
		}
		if len(seen) != 250 || seen[0] != 250 || seen[249] != 1 {
			t.Errorf("%d records", len(seen))
		}
		if list, err := s.AuditLog(ctx, Page{Before: 9999, Limit: 1}); err != nil || len(list) != 1 || list[0].Seq != 250 {
			t.Errorf("%v %v", list, err)
		}
	})
}

// A stored stop in a form this binary does not know must not be listed and ignored.
func TestUnknownStopsAreAnError(t *testing.T) {
	for name, raw := range map[string]string{
		"another form": `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","place":"https://shop.example.com","at":"2026-03-01T00:00:00Z"}`,
		"no forms":     `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","at":"2026-03-01T00:00:00Z"}`,
		"new field":    `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","forms":[{"name":"shop"}],"except":"ann","at":"2026-03-01T00:00:00Z"}`,
		"new kind":     `{"id":"x","kind":"trust","target":"shop","reason":"r","by":"olga","forms":[{"name":"shop"}],"at":"2026-03-01T00:00:00Z"}`,
		"no name":      `{"id":"x","kind":"upstream","target":"shop","reason":"r","by":"olga","forms":[{"name":""}],"at":"2026-03-01T00:00:00Z"}`,
	} {
		s, err := OpenFile(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bSuspensions).Put([]byte("x"), []byte(raw)) }); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Suspensions(t.Context()); err == nil || !strings.Contains(err.Error(), "suspension") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each instance tells the others about itself. One that is silent, or has nothing to tell yet, is not among them.
func TestReports(t *testing.T) {
	a := testTable(t)
	b, err := OpenDynamo(t.Context(), DynamoDB{Table: *a.table, Region: "eu-central-1", Endpoint: os.Getenv("POSEL_TEST_DYNAMODB")}, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	others := func(s *Dynamo) []Report {
		t.Helper()
		list, err := s.Others(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if list := others(a); len(list) != 0 {
		t.Errorf("before the first report: %+v", list)
	}
	at := time.Now().UTC()
	b.Share(func() Report {
		return Report{Binary: "x", Revision: 7, Seen: at, Since: at, Calls: map[string]core.Traffic{"https://shop.example.com": {Answered: 3, LastAnswered: &at}}}
	})
	if err := b.tell(t.Context()); err != nil {
		t.Fatal(err)
	}
	list := others(a)
	if len(list) != 1 || list[0].Revision != 7 || list[0].Calls["https://shop.example.com"].Answered != 3 || !list[0].Seen.Equal(at) {
		t.Errorf("%+v", list)
	}
	if list := others(b); len(list) != 0 {
		t.Errorf("it is not another one to itself: %+v", list)
	}

	// One that nobody can read hides only itself.
	logs := &strings.Builder{}
	a.log = slog.New(slog.NewTextHandler(logs, nil))
	broken := key(pkReport, "newer")
	broken["seen"], broken["record"] = whole(time.Now().Unix()), text(`{"revision":"seven"}`)
	if _, err := a.client.PutItem(t.Context(), &dynamodb.PutItemInput{TableName: a.table, Item: broken}); err != nil {
		t.Fatal(err)
	}
	if list := others(a); len(list) != 1 || !strings.Contains(logs.String(), "instance=newer") {
		t.Errorf("beside an unreadable one: %+v, %s", list, logs)
	}

	old, err := a.get(t.Context(), pkReport, b.instance)
	if err != nil {
		t.Fatal(err)
	}
	old["seen"] = whole(time.Now().Add(-silence).Unix())
	if _, err := a.client.PutItem(t.Context(), &dynamodb.PutItemInput{TableName: a.table, Item: old}); err != nil {
		t.Fatal(err)
	}
	if list := others(a); len(list) != 0 {
		t.Errorf("after the silence: %+v", list)
	}
}

// A report that does not fit into the table must not let others take a living instance for gone, and is not silent.
func TestLargeReportKeepsTheSignOfLife(t *testing.T) {
	s := testTable(t)
	_ = s.Close()
	logs := &strings.Builder{}
	s.log = slog.New(slog.NewTextHandler(logs, nil))
	beats := 0
	s.Share(func() Report {
		beats++
		return Report{Binary: strings.Repeat("x", 401<<10)}
	})
	silent(t, s)
	ctx, stop := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer stop()
	s.signs(ctx, 10*time.Millisecond)
	s.beating.Wait()
	if lives, _, err := s.lives(t.Context(), s.instance); err != nil || !lives {
		t.Errorf("it looks gone: %v", err)
	}
	if beats < 2 || strings.Count(logs.String(), "cannot tell the others") != 1 || strings.Contains(logs.String(), "that it lives") {
		t.Errorf("after %d beats: %s", beats, logs)
	}
	logs.Reset()
	s.table = aws.String("missing")
	s.Share(func() Report { return Report{} })
	ctx, stop = context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	s.signs(ctx, 10*time.Millisecond)
	s.beating.Wait()
	if strings.Count(logs.String(), "that it lives") != 1 {
		t.Errorf("without the table: %s", logs)
	}
}

// The table answers one of the two and not the other. The sign of life keeps its beat.
func TestReportThatHangs(t *testing.T) {
	a := testTable(t)
	var lives, reports atomic.Int32
	hang := make(chan struct{})
	b := openBehind(t, a, func(action, body string) {
		switch {
		case action != "PutItem":
		case strings.Contains(body, `"`+pkReport+`"`):
			reports.Add(1)
			<-hang
		case strings.Contains(body, `"`+pkInstance+`"`):
			lives.Add(1)
		}
	})
	defer close(hang)
	_ = b.Close()
	b.Share(func() Report { return Report{} })
	lives.Store(0)
	ctx, stop := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer stop()
	b.signs(ctx, 10*time.Millisecond)
	b.beating.Wait()
	if lives.Load() < 5 || reports.Load() != 1 {
		t.Errorf("%d signs of life beside %d reports", lives.Load(), reports.Load())
	}
}
