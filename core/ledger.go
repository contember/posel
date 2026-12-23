package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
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
	// Once names the fields that identify one operation, together with the path's parameters. A repeated one is not sent
	// again. `X-Posel-Operation` stands for the caller's header, for a body without such a field.
	Once []string `json:"once"`
	// By names the fields that split the total, such as a merchant with a currency of its own.
	By []string `json:"by,omitempty"`
	// Total names one total for several operations of the upstream. Without it each operation has its own.
	Total string `json:"total,omitempty"`
	// TimeZone says when the day starts, such as Europe/Prague. UTC when absent.
	TimeZone string `json:"timeZone,omitempty"`

	zone *time.Location
	// once and by without order and repetition: to write the names another way must not make a new total or operation.
	once, by []string
}

func (d *Daily) prepare(fields Rules) (err error) {
	if d.Max <= 0 || d.Amount == "" || len(d.Once) == 0 {
		return errors.New("amount, once and a max above zero are required")
	}
	if name := HeaderOperation; name == d.Amount || slices.Contains(d.By, name) {
		// No rule judges the header, so the caller could choose the total by it.
		return fmt.Errorf("%s can stand in once only", name)
	}
	for _, name := range slices.Concat([]string{d.Amount}, d.Once, d.By) {
		if name == HeaderOperation {
			continue
		}
		// Each must be there exactly once, or the operation would have no identity or two amounts.
		if r := fields[name]; r == nil || r.Optional || r.Repeat || strings.ContainsAny(name, "[]*") {
			return fmt.Errorf("%q must be a required field of its own among fields", name)
		}
	}
	if d.Total != "" && !idPattern.MatchString(d.Total) {
		return fmt.Errorf("total %q: a name is lowercase letters, digits and hyphens", d.Total)
	}
	d.once, d.by = slices.Compact(slices.Sorted(slices.Values(d.Once))), slices.Compact(slices.Sorted(slices.Values(d.By)))
	if d.zone, err = time.LoadLocation(d.TimeZone); err != nil || d.TimeZone == "Local" {
		return fmt.Errorf("unknown time zone %q", d.TimeZone)
	}
	return nil
}

// Outcome is what is known about a call that took from a limit.
type Outcome string

const (
	// Unknown: the vendor may have carried it out. A person can find out and release the amount.
	Unknown Outcome = "unknown"
	// Done: the vendor's answer says that it carried it out.
	Done Outcome = "done"
	// NotDone is proven: nothing was sent, or the vendor says that it refused. Only this gives the amount back by itself.
	NotDone Outcome = "not-done"
)

// Reservation is an amount taken from a day's limit before its call is sent. It stays unless the call is proven not to
// have happened.
type Reservation struct {
	// ID is the operation, the same for every attempt at it.
	ID string `json:"id"`
	// Attempt is the one call that may give the amount back.
	Attempt string `json:"attempt"`
	// Counter is what the total belongs to: the vendor's operation, or the name of a shared total, and the values of `by`.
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
	// Until is when the call has ended for certain, even if its instance died and nobody wrote down how.
	Until time.Time `json:"until"`
}

// Ledger takes and returns reservations. Every method is one transaction.
type Ledger interface {
	// Reserve adds the amount to the day's total unless that would pass max. The error says why nothing was reserved:
	// ErrHeld, ErrOverLimit, ErrSuspensionsChanged when suspensions are no longer of the given version, or a failure of
	// the store, after which the reservation may or may not be there. The same attempt again changes nothing and is no
	// error, so a write whose answer was lost can be repeated.
	Reserve(ctx context.Context, r Reservation, max, suspensions int64) error
	// Settle writes down how the attempt ended, if it still holds the reservation. NotDone gives the amount back, also
	// when the reservation reaches the store only after that.
	Settle(ctx context.Context, id, attempt string, o Outcome) error
	// Earlier says whether an attempt other than the given one may have reached the vendor.
	Earlier(ctx context.Context, id, attempt string) (bool, error)
}

var (
	ErrHeld               = errors.New("the operation has a reservation")
	ErrOverLimit          = errors.New("over the day's limit")
	ErrSuspensionsChanged = errors.New("suspensions have changed")
)

const ledgerTimeout = 5 * time.Second

// identity finds the operation of a judged call and the total it belongs to.
func (d *Decision) identity(g *Grant) (id, counter string, about map[string]string) {
	about = map[string]string{"operation": strings.TrimSpace(g.Method + " " + g.Path + " " + g.Operation)}
	var parameters []string
	for i, s := range g.path {
		if s.param != "" {
			about[s.param] = d.Target.Segments[i]
			parameters = append(parameters, about[s.param])
		}
	}
	pick := func(names []string) (out []string) {
		for _, n := range names {
			about[n] = d.Document.Value(n)
			if n == HeaderOperation {
				about[n] = d.operationID
			}
			out = append(out, n, about[n])
		}
		return out
	}
	pick(g.Daily.by)
	// Without the name of a shared total: whoever adds one must not make Posel forget what it has sent.
	own := g.ownCounter(d.origin, about)
	return digest(slices.Concat([]string{own}, parameters, pick(g.Daily.once))), g.counter(d.origin, about), about
}

// counter names the total of the calls that have these values of `by`.
func (g *Grant) counter(origin string, about map[string]string) string {
	if g.Daily.Total == "" {
		return g.ownCounter(origin, about)
	}
	// No method is called `total`, so this is never the counter of one operation.
	return g.split([]string{origin, "total", g.Daily.Total}, about)
}

func (g *Grant) ownCounter(origin string, about map[string]string) string {
	return g.split([]string{origin, g.Method, anyParam.ReplaceAllString(g.Path, "{}"), g.Operation, g.Daily.Amount}, about)
}

func (g *Grant) split(parts []string, about map[string]string) string {
	for _, n := range g.Daily.by {
		parts = append(parts, n, about[n])
	}
	return digest(parts)
}

// TakesFrom says whether the reservation is in a total that the grant's daily limit bounds, and which values of `by`
// that total is for. Grants of several callers can share one.
func (s *Spec) TakesFrom(r *Reservation, grant string) (by map[string]string, ok bool) {
	g := s.Grants[grant]
	by = map[string]string{}
	for _, n := range g.Daily.by {
		by[n] = r.About[n]
	}
	return by, r.Counter == g.counter(s.Upstreams[g.Upstream].Origin, by)
}

// Day is the one that a call at the given time belongs to.
func (d *Daily) Day(at time.Time) string { return at.In(d.zone).Format(time.DateOnly) }

// reservation describes what a judged call takes from its grant's limit. It ends within `patience`.
func (d *Decision) reservation(g *Grant, now time.Time, patience time.Duration) (Reservation, *Failure) {
	amount, err := strconv.ParseInt(d.Document.Value(g.Daily.Amount), 10, 64)
	if err != nil || amount <= 0 {
		// A negative amount would make room in the total.
		return Reservation{}, Refuse("field-refused")
	}
	if slices.Contains(g.Daily.Once, HeaderOperation) && !plainKey.MatchString(d.operationID) {
		return Reservation{}, RefuseStatus("operation-missing", 400)
	}
	id, counter, about := d.identity(g)
	size := 0
	for name, value := range about {
		size += len(name) + len(value)
	}
	if size > maxAbout {
		return Reservation{}, RefuseStatus("operation-too-large", http.StatusRequestEntityTooLarge)
	}
	return Reservation{
		ID: id, Attempt: rand.Text(), Counter: counter,
		Day: g.Daily.Day(now), Amount: amount, About: about,
		Principal: d.Principal, Upstream: d.Upstream, Grant: d.Grant, Call: d.CallID, At: now.UTC(), Until: now.UTC().Add(patience),
	}, nil
}

// maxAbout leaves a stored reservation far below the 400 KB of a record in DynamoDB, even when JSON escapes every byte.
// One that fits only until its outcome is added could never be settled.
const maxAbout = 16 << 10

// plainKey bounds what a caller can write into the state.
var plainKey = regexp.MustCompile(`^[A-Za-z0-9._:/+=-]{8,128}$`)

func digest(parts []string) string {
	raw, err := json.Marshal(parts)
	if err != nil {
		panic(err) // strings always marshal
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// reserve is the last step before sending. It returns where to say how the call ended, or why it must not go out.
func (a *App) reserve(ctx context.Context, d *Decision, timeout time.Duration) (settle func(Outcome), f *Failure) {
	if d.limited == nil {
		return func(Outcome) {}, nil
	}
	r, f := d.reservation(d.limited, time.Now(), timeout+ledgerTimeout)
	if f != nil {
		return nil, f
	}
	d.attempt = r.Attempt
	settle = func(o Outcome) { a.settler.end(r, o) }
	if !a.settler.begin(r.Attempt) {
		a.log.Error("too many calls wait for the state store to take how they ended; the call was not sent", "call", d.CallID)
		return nil, stateUnavailable
	}
	reserving, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	err := a.ledger.Reserve(reserving, r, d.limited.Daily.Max, d.suspensions)
	switch {
	case err == nil:
		return settle, nil
	case errors.Is(err, ErrHeld):
		f = alreadySent
	case errors.Is(err, ErrOverLimit):
		f = Refuse("daily-limit")
	case errors.Is(err, ErrSuspensionsChanged):
		f = RefuseStatus("suspensions-changed", 503)
	default:
		a.log.Error("the state store failed; the call was not sent", "call", d.CallID, "error", err)
		settle(NotDone)
		return nil, stateUnavailable
	}
	a.settler.drop(r.Attempt)
	return nil, f
}

var (
	alreadySent = &Failure{Result: MaybeSent, Reason: "already-sent", Status: http.StatusConflict}
	// Without the store nobody knows whether this was the operation's first attempt.
	stateUnavailable = &Failure{Result: MaybeSent, Reason: "state-unavailable", Status: http.StatusServiceUnavailable}
)

// whole makes a failure speak for the operation and not for this attempt alone. "Refused" would read as if nothing had
// happened, although an earlier attempt may have reached the vendor.
func (a *App) whole(ctx context.Context, d *Decision, f *Failure) *Failure {
	if d.limited == nil || f.Result == MaybeSent {
		return f
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ledgerTimeout)
	defer cancel()
	id, _, _ := d.identity(d.limited)
	switch earlier, err := a.ledger.Earlier(ctx, id, d.attempt); {
	case err != nil:
		a.log.Error("the state store failed; an earlier attempt is not ruled out", "call", d.CallID, "error", err)
		return stateUnavailable
	case earlier:
		return alreadySent
	}
	return f
}
