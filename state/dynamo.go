package state

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/contember/posel/core"
)

// DynamoDB is the store of several instances. Its table has a string partition key `pk` and a string sort key `sk`.
type DynamoDB struct {
	Table  string `json:"table"`
	Region string `json:"region"`
	// Endpoint replaces the service's address, for tests.
	Endpoint string `json:"endpoint,omitempty"`
}

// Dynamo keeps each kind of record under its own partition key. What two writers could fight over has a number that
// each of them expects to be unchanged.
type Dynamo struct {
	client *dynamodb.Client
	table  *string
	// instance names this opening. Its record says when it last wrote.
	instance string
	report   atomic.Pointer[func() Report]
	log      *slog.Logger
	stop     context.CancelFunc
	beating  sync.WaitGroup
}

// An instance writes that it lives every beat. After the silence the others take it for gone.
const (
	beat    = 5 * time.Second
	silence = 30 * time.Second
	// forgotten is when the table may delete the record, by its attribute `expires`.
	forgotten = 24 * time.Hour
)

// OpenDynamo reads and writes once, so a missing table or a missing right shows at the start.
func OpenDynamo(ctx context.Context, c DynamoDB, log *slog.Logger) (*Dynamo, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(c.Region))
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	s := &Dynamo{instance: cryptorand.Text(), log: log, table: aws.String(c.Table), client: dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
		if c.Endpoint != "" {
			o.BaseEndpoint = aws.String(c.Endpoint)
		}
	})}
	if _, err := s.Active(ctx); err != nil {
		return nil, fmt.Errorf("state in table %s: %w", c.Table, err)
	}
	if err := s.live(ctx); err != nil {
		return nil, fmt.Errorf("state in table %s: %w", c.Table, err)
	}
	living, stop := context.WithCancel(context.WithoutCancel(ctx))
	s.stop = stop
	s.signs(living, beat)
	return s, nil
}

// signs begins to write that the instance lives, and what it tells the others. They are two records and do not wait for
// each other: a report that is too large or hangs must not make a living instance look gone.
func (s *Dynamo) signs(ctx context.Context, every time.Duration) {
	s.beating.Go(func() {
		s.repeat(ctx, every, s.live, "this instance cannot write that it lives; after 30 seconds the others take it for gone")
	})
	s.beating.Go(func() { s.repeat(ctx, every, s.tell, "this instance cannot tell the others about its calls") })
}

func (s *Dynamo) repeat(ctx context.Context, every time.Duration, write func(context.Context) error, failure string) {
	for failing := false; ; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		limited, cancel := context.WithTimeout(ctx, beat)
		err := write(limited)
		cancel()
		if err != nil && !failing && ctx.Err() == nil {
			s.log.Error(failure, "error", err)
		}
		failing = err != nil
	}
}

func (s *Dynamo) live(ctx context.Context) error { return s.sign(ctx, key(pkInstance, s.instance)) }

func (s *Dynamo) tell(ctx context.Context) error {
	report := s.report.Load()
	if report == nil {
		return nil
	}
	i, err := record(pkReport, s.instance, (*report)())
	if err != nil {
		return err
	}
	return s.sign(ctx, i)
}

// sign writes the record with the time, and with the end of its use to the others.
func (s *Dynamo) sign(ctx context.Context, i item) error {
	i["seen"], i["expires"] = whole(time.Now().Unix()), whole(time.Now().Add(forgotten).Unix())
	_, err := s.client.PutItem(ctx, &dynamodb.PutItemInput{TableName: s.table, Item: i})
	return err
}

// lives says whether the instance has written lately. One that has not may only be cut off from the table, so silent is
// the condition that it has not come back by the time of a change.
func (s *Dynamo) lives(ctx context.Context, instance string) (lives bool, silent step, _ error) {
	i, err := s.get(ctx, pkInstance, instance)
	if err != nil {
		return false, step{}, err
	}
	seen, err := wholeOf(i, "seen")
	if err != nil {
		return false, step{}, err
	}
	condition, values := "attribute_not_exists(pk)", item(nil)
	if i != nil {
		condition, values = "seen = :seen", item{":seen": whole(seen)}
	}
	return recent(seen), s.check(key(pkInstance, instance), condition, values, errAgain), nil
}

func recent(seen int64) bool { return time.Since(time.Unix(seen, 0)) < silence }

// Share takes effect with the next beat.
func (s *Dynamo) Share(report func() Report) { s.report.Store(&report) }

func (s *Dynamo) Others(ctx context.Context) ([]Report, error) {
	var out []Report
	in := &dynamodb.QueryInput{KeyConditionExpression: aws.String("pk = :pk"), ExpressionAttributeValues: item{":pk": text(pkReport)}}
	err := s.query(ctx, in, 0, func(i item) error {
		instance := textOf(i, "sk")
		seen, err := wholeOf(i, "seen")
		if err == nil && (instance == s.instance || !recent(seen)) {
			return nil
		}
		r, unreadable := read[Report](i)
		if err = errors.Join(err, unreadable); err != nil {
			// Maybe a newer version wrote it. What the others tell is still worth showing.
			s.log.Error("the report of another instance cannot be read", "instance", instance, "error", err)
			return nil
		}
		out = append(out, *r)
		return nil
	})
	return out, err
}

type item = map[string]types.AttributeValue

const (
	pkMeta        = "meta"
	skActive      = "active"
	skSuspensions = "suspensions"
	skAudit       = "audit"
	pkRevision    = "revision"
	pkSpec        = "spec"
	pkAudit       = "audit"
	pkReservation = "reservation"
	pkInstance    = "instance"
	pkReport      = "report"
	pkCancelled   = "cancelled"
	pkDay         = "day/"
	skTotal       = "total/"
	skTaken       = "taken/"
)

func text(s string) types.AttributeValue { return &types.AttributeValueMemberS{Value: s} }

func whole(n int64) types.AttributeValue {
	return &types.AttributeValueMemberN{Value: strconv.FormatInt(n, 10)}
}

func key(pk, sk string) item { return item{"pk": text(pk), "sk": text(sk)} }

// order makes numbers sort as text.
func order(n uint64) string { return fmt.Sprintf("%020d", n) }

func record(pk, sk string, v any) (item, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	i := key(pk, sk)
	i["record"] = text(string(raw))
	return i, nil
}

func textOf(i item, name string) string {
	if v, ok := i[name].(*types.AttributeValueMemberS); ok {
		return v.Value
	}
	return ""
}

func wholeOf(i item, name string) (int64, error) {
	if i == nil {
		return 0, nil
	}
	v, ok := i[name].(*types.AttributeValueMemberN)
	if !ok {
		return 0, errDamaged
	}
	n, err := strconv.ParseInt(v.Value, 10, 64)
	if err != nil || n < 0 {
		return 0, errDamaged
	}
	return n, nil
}

func read[T any](i item) (*T, error) {
	if i == nil {
		return nil, nil
	}
	v := new(T)
	return v, json.Unmarshal([]byte(textOf(i, "record")), v)
}

func (s *Dynamo) get(ctx context.Context, pk, sk string) (item, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{TableName: s.table, Key: key(pk, sk), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return nil, err
	}
	return out.Item, nil
}

// number is a counter in the meta records, 0 before its first change.
func (s *Dynamo) number(ctx context.Context, name string) (int64, error) {
	i, err := s.get(ctx, pkMeta, name)
	if err != nil {
		return 0, err
	}
	return wholeOf(i, "number")
}

func (s *Dynamo) query(ctx context.Context, in *dynamodb.QueryInput, limit int, use func(item) error) error {
	in.TableName, in.ConsistentRead = s.table, aws.Bool(true)
	for n := 0; ; {
		out, err := s.client.Query(ctx, in)
		if err != nil {
			return err
		}
		for _, i := range out.Items {
			if n == limit && limit > 0 {
				return nil
			}
			if err := use(i); err != nil {
				return err
			}
			n++
		}
		if in.ExclusiveStartKey = out.LastEvaluatedKey; in.ExclusiveStartKey == nil {
			return nil
		}
	}
}

// step is one write of a transaction and the error to give when its condition does not hold.
type step struct {
	write types.TransactWriteItem
	fails error
	// judge finds the error in what the table has, where that may also be damaged.
	judge func(old item) error
}

// errAgain means that somebody else was faster and the change has to be made anew from what is there now.
var errAgain = errors.New("changed meanwhile")

func (s *Dynamo) put(i item, condition string, values item, fails error) step {
	p := &types.Put{TableName: s.table, Item: i}
	if condition != "" {
		p.ConditionExpression = aws.String(condition)
	}
	if len(values) > 0 {
		p.ExpressionAttributeValues = values
	}
	return step{write: types.TransactWriteItem{Put: p}, fails: fails}
}

// check only looks at a record.
func (s *Dynamo) check(key item, condition string, values item, fails error) step {
	c := &types.ConditionCheck{TableName: s.table, Key: key, ConditionExpression: aws.String(condition)}
	if len(values) > 0 {
		c.ExpressionAttributeValues = values
	}
	return step{write: types.TransactWriteItem{ConditionCheck: c}, fails: fails}
}

// named stands for an attribute whose name the table reserves for itself.
func (x step) named(name, attribute string) step {
	names := map[string]string{name: attribute}
	if x.write.Put != nil {
		x.write.Put.ExpressionAttributeNames = names
	} else {
		x.write.ConditionCheck.ExpressionAttributeNames = names
	}
	return x
}

// expect is a condition on a counter; 0 stands for one that is not there yet.
func expect(n int64) (string, item) {
	if n == 0 {
		return "attribute_not_exists(pk)", nil
	}
	return "#n = :expected", item{":expected": whole(n)}
}

// raise moves a counter from the number it is expected to have to the next one.
func (s *Dynamo) raise(name string, from int64, more item, fails error) step {
	i := key(pkMeta, name)
	i["number"] = whole(from + 1)
	for k, v := range more {
		i[k] = v
	}
	condition, values := expect(from)
	p := s.put(i, condition, values, fails)
	if from > 0 {
		p = p.named("#n", "number")
	}
	return p
}

// unchanged only looks at a counter.
func (s *Dynamo) unchanged(name string, from int64, fails error) step {
	condition, values := expect(from)
	c := s.check(key(pkMeta, name), condition, values, fails)
	if from > 0 {
		c = c.named("#n", "number")
	}
	return c
}

// commit writes all or nothing. The first step whose condition does not hold says why nothing was written.
func (s *Dynamo) commit(ctx context.Context, steps ...step) error {
	in := &dynamodb.TransactWriteItemsInput{}
	for _, x := range steps {
		in.TransactItems = append(in.TransactItems, x.write)
	}
	_, err := s.client.TransactWriteItems(ctx, in)
	var cancelled *types.TransactionCanceledException
	if !errors.As(err, &cancelled) || len(cancelled.CancellationReasons) != len(steps) {
		return err
	}
	again := false
	for n, r := range cancelled.CancellationReasons {
		switch aws.ToString(r.Code) {
		case "ConditionalCheckFailed":
			if steps[n].judge != nil {
				return steps[n].judge(r.Item)
			}
			return steps[n].fails
		case "TransactionConflict", "ProvisionedThroughputExceeded", "ThrottlingError":
			again = true
		}
	}
	if again {
		return errAgain
	}
	return err
}

// retry makes a change anew until nobody interferes or the caller's time is up.
func retry(ctx context.Context, change func() error) error {
	for wait := 5 * time.Millisecond; ; wait = min(2*wait, 200*time.Millisecond) {
		err := change()
		if !errors.Is(err, errAgain) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rand.N(wait) + time.Millisecond):
		}
	}
}

// audited commits a change together with its audit record.
func (s *Dynamo) audited(ctx context.Context, r AuditRecord, steps ...step) error {
	last, err := s.number(ctx, skAudit)
	if err != nil {
		return err
	}
	r.Seq, r.At = uint64(last)+1, time.Now().UTC()
	i, err := record(pkAudit, order(r.Seq), r)
	if err != nil {
		return err
	}
	return s.commit(ctx, append(steps, s.raise(skAudit, last, nil, errAgain), s.put(i, "attribute_not_exists(pk)", nil, errAgain))...)
}

func (s *Dynamo) Audit(ctx context.Context, r AuditRecord) error {
	return retry(ctx, func() error { return s.audited(ctx, r) })
}

func (s *Dynamo) Active(ctx context.Context) (*Revision, error) {
	n, err := s.number(ctx, skActive)
	if err != nil || n == 0 {
		return nil, err
	}
	r, err := s.Revision(ctx, int(n))
	if err == nil && r == nil {
		err = fmt.Errorf("%w: there is no revision %d", errDamaged, n)
	}
	return r, err
}

func (s *Dynamo) Revision(ctx context.Context, n int) (*Revision, error) {
	if n <= 0 {
		return nil, nil
	}
	i, err := s.get(ctx, pkRevision, order(uint64(n)))
	if err != nil {
		return nil, err
	}
	r, err := read[Revision](i)
	if err != nil || r == nil {
		return nil, err
	}
	if r.ID != n {
		return nil, fmt.Errorf("%w: revision %d", errDamaged, n)
	}
	// Beside it, so a list of revisions does not read all specs.
	if i, err = s.get(ctx, pkSpec, order(uint64(n))); err != nil {
		return nil, err
	}
	r.Spec = json.RawMessage(textOf(i, "record"))
	return r, nil
}

func (s *Dynamo) Put(ctx context.Context, c Change) (*Revision, error) {
	r := c.revision()
	head, err := record(pkRevision, order(uint64(r.ID)), r)
	if err != nil {
		return nil, err
	}
	body := key(pkSpec, order(uint64(r.ID)))
	body["record"] = text(string(c.Spec.Canonical()))
	return r, retry(ctx, func() error {
		suspensions := s.unchanged(skSuspensions, c.Version, core.ErrSuspensionsChanged)
		if len(c.Suspensions) > 0 {
			var version int64
			suspensions, version, err = s.changeSuspensions(ctx, func(list []core.Suspension) ([]core.Suspension, error) {
				for _, x := range c.Suspensions {
					list = append(without(list, x.ID), x)
				}
				return list, nil
			})
			if err != nil {
				return err
			}
			if version != c.Version {
				return core.ErrSuspensionsChanged
			}
		}
		return s.audited(ctx, c.audit(), s.raise(skActive, int64(c.Expected), nil, ErrConflict), suspensions, s.put(head, "", nil, nil), s.put(body, "", nil, nil))
	})
}

func list[T any](ctx context.Context, s *Dynamo, pk string, p Page) ([]T, error) {
	in := &dynamodb.QueryInput{
		KeyConditionExpression: aws.String("pk = :pk"), ExpressionAttributeValues: item{":pk": text(pk)},
		ScanIndexForward: aws.Bool(false), Limit: aws.Int32(int32(p.Limit)),
	}
	if p.Before > 0 {
		in.KeyConditionExpression = aws.String("pk = :pk AND sk < :before")
		in.ExpressionAttributeValues[":before"] = text(order(p.Before))
	}
	out := []T{}
	err := s.query(ctx, in, p.Limit, func(i item) error {
		v, err := read[T](i)
		if err == nil {
			out = append(out, *v)
		}
		return err
	})
	return out, err
}

func (s *Dynamo) Revisions(ctx context.Context, p Page) ([]Revision, error) {
	return list[Revision](ctx, s, pkRevision, p)
}

func (s *Dynamo) AuditLog(ctx context.Context, p Page) ([]AuditRecord, error) {
	return list[AuditRecord](ctx, s, pkAudit, p)
}

// Suspensions are one record with their version, so nobody reads a list of one version and the number of another.
func (s *Dynamo) Suspensions(ctx context.Context) ([]core.Suspension, int64, error) {
	i, err := s.get(ctx, pkMeta, skSuspensions)
	if err != nil {
		return nil, 0, err
	}
	version, err := wholeOf(i, "number")
	if err != nil {
		return nil, 0, err
	}
	list := []core.Suspension{}
	if i != nil {
		err := core.DecodeJSON([]byte(textOf(i, "record")), &list)
		if list == nil {
			err = cmp.Or(err, errDamaged)
		}
		if err := understood(err, list...); err != nil {
			return nil, 0, err
		}
	}
	return slices.DeleteFunc(list, func(x core.Suspension) bool { return x.Expired() }), version, nil
}

func without(list []core.Suspension, id string) []core.Suspension {
	return slices.DeleteFunc(list, func(x core.Suspension) bool { return x.ID == id })
}

// changeSuspensions also drops those that have ended, since Suspensions leaves them out; the audit still has them.
func (s *Dynamo) changeSuspensions(ctx context.Context, change func([]core.Suspension) ([]core.Suspension, error)) (_ step, version int64, _ error) {
	list, version, err := s.Suspensions(ctx)
	if err != nil {
		return step{}, 0, err
	}
	if list, err = change(list); err != nil {
		return step{}, 0, err
	}
	i, err := record("", "", list)
	if err != nil {
		return step{}, 0, err
	}
	return s.raise(skSuspensions, version, item{"record": i["record"]}, errAgain), version, nil
}

func (s *Dynamo) Suspend(ctx context.Context, x core.Suspension, revision int) error {
	r := AuditRecord{Actor: x.By, Action: "suspend", Target: x.Kind + "/" + x.Target + " as " + x.ID, Result: "ok", Reason: x.Reason, Stated: x.Stated}
	return retry(ctx, func() error {
		change, _, err := s.changeSuspensions(ctx, func(list []core.Suspension) ([]core.Suspension, error) {
			list = without(list, x.ID)
			stated := 0
			for _, other := range list {
				if other.Stated != nil {
					stated++
				}
			}
			return append(list, x), roomFor(x, stated)
		})
		if err != nil {
			return err
		}
		return s.audited(ctx, r, s.unchanged(skActive, int64(revision), ErrConflict), change)
	})
}

func (s *Dynamo) Resume(ctx context.Context, id, by string, stated *core.Stated) error {
	return retry(ctx, func() error {
		change, _, err := s.changeSuspensions(ctx, func(list []core.Suspension) ([]core.Suspension, error) {
			had := len(list)
			if list = without(list, id); len(list) == had {
				return nil, ErrNotFound
			}
			return list, nil
		})
		if err != nil {
			return err
		}
		return s.audited(ctx, AuditRecord{Actor: by, Action: "resume", Target: id, Result: "ok", Stated: stated}, change)
	})
}

// held is a reservation with what the conditions look at beside it.
func held(r *Reservation) (item, error) {
	i, err := record(pkReservation, r.ID, r)
	if err != nil {
		return nil, err
	}
	i["held"] = text(standing(r))
	return i, nil
}

// standing is never absent, so a reservation that has lost it does not look like one that was given back.
func standing(r *Reservation) string {
	switch {
	case r.Held:
		return "yes"
	case r.ReleasedBy != "":
		return "released"
	}
	return "no"
}

// total changes a day's sum.
func (s *Dynamo) total(r *core.Reservation, amount int64, condition string, values item, judge func(item) error) step {
	u := &types.Update{
		TableName: s.table, ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld, Key: key(pkDay+r.Day, skTotal+r.Counter), UpdateExpression: aws.String("ADD taken :amount"),
		ExpressionAttributeValues: item{":amount": whole(amount)},
	}
	for k, v := range values {
		u.ExpressionAttributeValues[k] = v
	}
	u.ConditionExpression = aws.String(condition)
	return step{write: types.TransactWriteItem{Update: u}, judge: judge}
}

func (s *Dynamo) Reserve(ctx context.Context, r core.Reservation, limit, suspensions int64) error {
	if r.Amount <= 0 || r.Amount > limit {
		return core.ErrOverLimit
	}
	i, err := held(&Reservation{Reservation: r, Held: true, Instance: s.instance})
	if err != nil {
		return err
	}
	over := func(old item) error {
		if _, err := wholeOf(old, "taken"); err != nil {
			return fmt.Errorf("%w: the total of %s on %s", errDamaged, r.Counter, r.Day)
		}
		return core.ErrOverLimit
	}
	return retry(ctx, func() error {
		err := s.commit(ctx,
			s.unchanged(skSuspensions, suspensions, core.ErrSuspensionsChanged),
			s.check(key(pkCancelled, r.Attempt), "attribute_not_exists(pk)", nil, errCancelled),
			s.put(i, "attribute_not_exists(pk) OR held = :no", item{":no": text("no")}, core.ErrHeld),
			s.total(&r, r.Amount, "attribute_not_exists(pk) OR taken BETWEEN :zero AND :room", item{":zero": whole(0), ":room": whole(limit - r.Amount)}, over),
			// The day's list. A reservation that moves to another day stays in the old list, and Limits leaves it out.
			s.put(key(pkDay+r.Day, skTaken+r.ID), "", nil, nil),
		)
		if errors.Is(err, core.ErrHeld) || errors.Is(err, core.ErrSuspensionsChanged) {
			// It may be this very attempt, whose answer was lost.
			if old, _, failed := s.reservation(ctx, r.ID); failed != nil || old != nil && old.Held && old.Attempt == r.Attempt {
				return failed
			}
		}
		return err
	})
}

// errCancelled: the reservation came to the table after its call had been given up.
var errCancelled = errors.New("the attempt was cancelled")

// cancel keeps a reservation of the attempt that is still on its way from ever taking anything. A request to the table
// is refused some minutes after it was signed, so a day is more than enough.
func (s *Dynamo) cancel(ctx context.Context, attempt string) error {
	_, err := s.client.PutItem(ctx, &dynamodb.PutItemInput{TableName: s.table, Item: cancelled(attempt)})
	return err
}

func cancelled(attempt string) item {
	i := key(pkCancelled, attempt)
	i["expires"] = whole(time.Now().Add(24 * time.Hour).Unix())
	return i
}

// reservation is nil when there is none. Stored is its record as the table has it, for the condition of a change.
func (s *Dynamo) reservation(ctx context.Context, id string) (r *Reservation, stored string, _ error) {
	i, err := s.get(ctx, pkReservation, id)
	if err != nil || i == nil {
		return nil, "", err
	}
	if r, err = read[Reservation](i); err != nil {
		return nil, "", fmt.Errorf("%w: reservation %s: %w", errDamaged, id, err)
	}
	if !r.sound(id) || textOf(i, "held") != standing(r) {
		return nil, "", fmt.Errorf("%w: reservation %s", errDamaged, id)
	}
	return r, textOf(i, "record"), nil
}

// replace writes a reservation over the one that was read.
func (s *Dynamo) replace(i item, stored string) step {
	return s.put(i, "#r = :stored", item{":stored": text(stored)}, errAgain).named("#r", "record")
}

// free takes a held reservation out of its day's total.
func (s *Dynamo) free(r *Reservation, stored string) ([]step, error) {
	r.Held = false
	i, err := held(r)
	if err != nil {
		return nil, err
	}
	return []step{
		s.replace(i, stored),
		s.total(&r.Reservation, -r.Amount, "taken >= :least", item{":least": whole(r.Amount)}, func(item) error { return errDamaged }),
	}, nil
}

func (s *Dynamo) Settle(ctx context.Context, id, attempt string, o core.Outcome) error {
	fenced := false
	return retry(ctx, func() error {
		r, stored, err := s.reservation(ctx, id)
		if errors.Is(err, errDamaged) && o == core.NotDone {
			// Nobody can repair it from here, so to come back would only take the place of others. The attempt takes nothing.
			return s.cancel(ctx, attempt)
		}
		if err != nil {
			return err
		}
		if r == nil || r.Attempt != attempt {
			if o != core.NotDone || fenced {
				return nil
			}
			// Its write may still be on the way. After this it cannot come, and what came before is there to be read.
			if err := s.cancel(ctx, attempt); err != nil {
				return err
			}
			fenced = true
			return errAgain
		}
		if !r.Held {
			return nil
		}
		r.Outcome = o
		if o == core.NotDone {
			steps, err := s.free(r, stored)
			if err != nil {
				return err
			}
			// An older write of this attempt may still be on the way too.
			return s.commit(ctx, append(steps, s.put(cancelled(attempt), "", nil, nil))...)
		}
		i, err := held(r)
		if err != nil {
			return err
		}
		return s.commit(ctx, s.replace(i, stored))
	})
}

func (s *Dynamo) Earlier(ctx context.Context, id, attempt string) (bool, error) {
	r, _, err := s.reservation(ctx, id)
	return r != nil && r.Attempt != attempt && (r.Held || r.ReleasedBy != ""), err
}

func (s *Dynamo) Release(ctx context.Context, id, attempt, by, reason string) error {
	return retry(ctx, func() error {
		r, stored, err := s.reservation(ctx, id)
		if err != nil {
			return err
		}
		if r == nil {
			return ErrNotFound
		}
		if err := r.releasable(attempt, time.Now()); err != nil {
			return err
		}
		r.ReleasedBy, r.Reason = by, reason
		steps, err := s.free(r, stored)
		if err != nil {
			return err
		}
		// Whether this instance itself still has the call was asked before.
		if r.Outcome == "" && r.Instance != s.instance {
			lives, silent, err := s.lives(ctx, r.Instance)
			if err != nil || lives {
				return cmp.Or(err, ErrRunning)
			}
			steps = append(steps, silent)
		}
		return s.audited(ctx, AuditRecord{Actor: by, Action: "release", Target: ReleaseTarget(id, attempt), Result: "ok", Reason: reason}, steps...)
	})
}

func (s *Dynamo) Limits(ctx context.Context, day string) (*Limits, error) {
	out := &Limits{Totals: map[string]int64{}, Reservations: []Reservation{}}
	in := &dynamodb.QueryInput{KeyConditionExpression: aws.String("pk = :pk"), ExpressionAttributeValues: item{":pk": text(pkDay + day)}}
	var taken []string
	err := s.query(ctx, in, 0, func(i item) error {
		sk := textOf(i, "sk")
		if counter, ok := strings.CutPrefix(sk, skTotal); ok {
			sum, err := wholeOf(i, "taken")
			out.Totals[counter] = sum
			return err
		}
		if id, ok := strings.CutPrefix(sk, skTaken); ok {
			taken = append(taken, id)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, id := range taken {
		r, _, err := s.reservation(ctx, id)
		if err != nil {
			return nil, err
		}
		if r != nil && r.Day == day {
			out.Reservations = append(out.Reservations, *r)
		}
	}
	return out, nil
}

func (s *Dynamo) Close() error {
	s.stop()
	s.beating.Wait()
	return nil
}

var _ Store = (*Dynamo)(nil)
