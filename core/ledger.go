package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Daily bounds the sum of an amount over one day and lets each operation go out once.
type Daily struct {
	// Amount is the body's field with a whole number, such as a sum in minor units.
	Amount string `json:"amount"`
	Max    int64  `json:"max"`
	// Once names the fields that identify one operation. A repeated one is not sent again.
	Once []string `json:"once"`
	// By names the fields that split the total, such as a merchant with a currency of its own.
	By []string `json:"by,omitempty"`
	// TimeZone says when the day starts, such as Europe/Prague. UTC when absent.
	TimeZone string `json:"timeZone,omitempty"`

	zone *time.Location
}

func (d *Daily) prepare(fields Rules) (err error) {
	if d.Max <= 0 || d.Amount == "" || len(d.Once) == 0 {
		return errors.New("amount, once and a max above zero are required")
	}
	for _, name := range slices.Concat([]string{d.Amount}, d.Once, d.By) {
		// Each must be there exactly once, or the operation would have no identity or two amounts.
		if r := fields[name]; r == nil || r.Optional || r.Repeat || strings.ContainsAny(name, "[]*") {
			return fmt.Errorf("%q must be a required field of its own among fields", name)
		}
	}
	if d.zone, err = time.LoadLocation(d.TimeZone); err != nil || d.TimeZone == "Local" {
		return fmt.Errorf("unknown time zone %q", d.TimeZone)
	}
	return nil
}

// Reservation is an amount taken from a day's limit before its call is sent. It stays unless the call is proven not to
// have happened.
type Reservation struct {
	// ID is the operation, the same for every attempt at it.
	ID string `json:"id"`
	// Attempt is the one call that may give the amount back.
	Attempt string `json:"attempt"`
	// Counter is what the total belongs to: the vendor's operation and the values of `by`, whatever the spec calls them.
	Counter string `json:"counter"`
	Day     string `json:"day"`
	Amount  int64  `json:"amount"`
	// The rest is for people.
	About     map[string]string `json:"about"`
	Principal string            `json:"principal"`
	Upstream  string            `json:"upstream"`
	Grant     string            `json:"grant"`
	Call      string            `json:"call"`
	At        time.Time         `json:"at"`
}

// Ledger takes and returns reservations. Every method is one transaction.
type Ledger interface {
	// Reserve adds the amount to the day's total unless that would pass max. The error says why nothing was reserved:
	// ErrHeld, ErrOverLimit, ErrSuspensionsChanged when suspensions are no longer of the given version, or a failure of
	// the store, after which the reservation may or may not be there.
	Reserve(ctx context.Context, r Reservation, max, suspensions int64) error
	// Return takes the reservation back if the attempt still holds it.
	Return(ctx context.Context, id, attempt string) error
}

var (
	ErrHeld               = errors.New("the operation has a reservation")
	ErrOverLimit          = errors.New("over the day's limit")
	ErrSuspensionsChanged = errors.New("suspensions have changed")
)

const ledgerTimeout = 5 * time.Second

// reservation describes what a judged call takes from its grant's limit.
func (d *Decision) reservation(g *Grant, now time.Time) (Reservation, *Failure) {
	amount, err := strconv.ParseInt(d.Document.Value(g.Daily.Amount), 10, 64)
	if err != nil || amount <= 0 {
		// A negative amount would make room in the total.
		return Reservation{}, Refuse("field-refused")
	}
	about := map[string]string{"operation": g.Operation}
	pick := func(names []string) (out []string) {
		for _, n := range names {
			about[n] = d.Document.Value(n)
			out = append(out, n, about[n])
		}
		return out
	}
	counter := digest(append([]string{d.origin, d.Method, anyParam.ReplaceAllString(g.Path, "{}"), g.Operation, g.Daily.Amount}, pick(g.Daily.By)...))
	return Reservation{
		ID: digest(append([]string{counter}, pick(g.Daily.Once)...)), Attempt: rand.Text(), Counter: counter,
		Day: now.In(g.Daily.zone).Format(time.DateOnly), Amount: amount, About: about,
		Principal: d.Principal, Upstream: d.Upstream, Grant: d.Grant, Call: d.CallID, At: now.UTC(),
	}, nil
}

func digest(parts []string) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err) // strings always marshal
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// reserve is the last step before sending. It returns how to give the amount back, or why the call must not go out.
func (a *App) reserve(ctx context.Context, d *Decision) (giveBack func(), f *Failure) {
	if d.limited == nil {
		return func() {}, nil
	}
	r, f := d.reservation(d.limited, time.Now())
	if f != nil {
		return nil, f
	}
	giveBack = func() {
		// The caller may be gone; the total must still be put right.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ledgerTimeout)
		defer cancel()
		if err := a.ledger.Return(ctx, r.ID, r.Attempt); err != nil {
			a.log.Error("a reservation was not returned and stays in the day's total", "reservation", r.ID, "call", d.CallID, "error", err)
		}
	}
	reserving, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	switch err := a.ledger.Reserve(reserving, r, d.limited.Daily.Max, d.suspensions); {
	case err == nil:
		return giveBack, nil
	case errors.Is(err, ErrHeld):
		// An earlier attempt may have reached the vendor. "Refused" would read as if nothing had happened.
		return nil, &Failure{Result: MaybeSent, Reason: "already-sent", Status: 409}
	case errors.Is(err, ErrOverLimit):
		return nil, Refuse("daily-limit")
	case errors.Is(err, ErrSuspensionsChanged):
		return nil, RefuseStatus("suspensions-changed", 503)
	default:
		a.log.Error("the state store failed; the call was not sent", "call", d.CallID, "error", err)
		giveBack()
		return nil, RefuseStatus("state-unavailable", 503)
	}
}
