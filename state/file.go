package state

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"go.etcd.io/bbolt"

	"github.com/contember/posel/core"
)

// File is the store of a single instance.
type File struct{ db *bbolt.DB }

var (
	bRevisions   = []byte("revisions")
	bSpecs       = []byte("specs")
	bSuspensions = []byte("suspensions")
	bAudit       = []byte("audit")
	bMeta        = []byte("meta")
	bHeld        = []byte("reservations")
	bTotals      = []byte("totals")
	kActive      = []byte("active")
	kSuspensions = []byte("suspensions-version")
)

// OpenFile creates the file when there is none. One process may have it open.
func OpenFile(path string) (*File, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{bRevisions, bSpecs, bSuspensions, bAudit, bMeta, bHeld, bTotals} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return checkTotals(tx)
	})
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", path, errors.Join(err, db.Close()))
	}
	return &File{db}, nil
}

func (s *File) Close() error { return s.db.Close() }

func (s *File) Share(func() Report) {}

func (s *File) Others(context.Context) ([]Report, error) { return nil, nil }

func number[T int | int64 | uint64](n T) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }

// readNumber takes a missing record for zero and a damaged one for an error: zero would open a limit anew.
func readNumber(b []byte) (int64, error) {
	if b == nil {
		return 0, nil
	}
	if len(b) != 8 || b[0] > 127 {
		return 0, errDamaged
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

// checkTotals compares each total with the reservations it is made of.
func checkTotals(tx *bbolt.Tx) error {
	sums := map[string]int64{}
	err := each(tx.Bucket(bHeld), func(r Reservation) error {
		if key := string(totalKey(r.Day, r.Counter)); r.Held {
			if r.Amount <= 0 || r.Amount > math.MaxInt64-sums[key] {
				return fmt.Errorf("%w: reservation %s", errDamaged, r.ID)
			}
			sums[key] += r.Amount
		}
		return nil
	})
	if err != nil {
		return err
	}
	err = tx.Bucket(bTotals).ForEach(func(key, raw []byte) error {
		total, err := readNumber(raw)
		if err != nil || total != sums[string(key)] {
			return fmt.Errorf("%w: the total %s is not the sum of its reservations", errDamaged, key)
		}
		delete(sums, string(key))
		return nil
	})
	if err == nil && len(sums) > 0 {
		return fmt.Errorf("%w: reservations of %s have no total", errDamaged, core.SortedKeys(sums)[0])
	}
	return err
}

func putJSON(b *bbolt.Bucket, key []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}

func audit(tx *bbolt.Tx, r AuditRecord) error {
	b := tx.Bucket(bAudit)
	seq, err := b.NextSequence()
	if err != nil {
		return err
	}
	r.Seq, r.At = seq, time.Now().UTC()
	return putJSON(b, number(seq), r)
}

func (s *File) Audit(_ context.Context, r AuditRecord) error {
	return s.db.Update(func(tx *bbolt.Tx) error { return audit(tx, r) })
}

func revision(tx *bbolt.Tx, n int) (*Revision, error) {
	raw := tx.Bucket(bRevisions).Get(number(n))
	if raw == nil {
		return nil, nil
	}
	r := &Revision{}
	if err := json.Unmarshal(raw, r); err != nil {
		return nil, err
	}
	// Beside it, so a list of revisions does not read all specs.
	r.Spec = bytes.Clone(tx.Bucket(bSpecs).Get(number(n)))
	return r, nil
}

func (s *File) Active(context.Context) (r *Revision, err error) {
	err = s.db.View(func(tx *bbolt.Tx) (err error) {
		active, err := readNumber(tx.Bucket(bMeta).Get(kActive))
		if err != nil || active == 0 {
			return err
		}
		if r, err = revision(tx, int(active)); err == nil && r == nil {
			err = fmt.Errorf("%w: there is no revision %d", errDamaged, active)
		}
		return err
	})
	return r, err
}

func (s *File) Revision(_ context.Context, n int) (r *Revision, err error) {
	err = s.db.View(func(tx *bbolt.Tx) (err error) {
		r, err = revision(tx, n)
		return err
	})
	return r, err
}

func (s *File) Put(_ context.Context, c Change) (*Revision, error) {
	r := c.revision()
	return r, s.db.Update(func(tx *bbolt.Tx) error {
		if active, err := readNumber(tx.Bucket(bMeta).Get(kActive)); err != nil || active != int64(c.Expected) {
			return cmp.Or(err, ErrConflict)
		}
		if version, err := readNumber(tx.Bucket(bMeta).Get(kSuspensions)); err != nil || version != c.Version {
			return cmp.Or(err, core.ErrSuspensionsChanged)
		}
		if err := putJSON(tx.Bucket(bRevisions), number(r.ID), r); err != nil {
			return err
		}
		if err := tx.Bucket(bSpecs).Put(number(r.ID), c.Spec.Canonical()); err != nil {
			return err
		}
		if err := tx.Bucket(bMeta).Put(kActive, number(r.ID)); err != nil {
			return err
		}
		if len(c.Suspensions) > 0 {
			err := changeSuspensions(tx, func(b *bbolt.Bucket) error {
				for _, x := range c.Suspensions {
					if err := putJSON(b, []byte(x.ID), x); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		return audit(tx, c.audit())
	})
}

func page[T any](s *File, bucket []byte, p Page) ([]T, error) {
	out := []T{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucket).Cursor()
		key, raw := c.Last()
		if p.Before > 0 {
			if k, _ := c.Seek(number(p.Before)); k != nil {
				key, raw = c.Prev()
			}
		}
		for ; key != nil && len(out) < p.Limit; key, raw = c.Prev() {
			var item T
			if err := json.Unmarshal(raw, &item); err != nil {
				return err
			}
			out = append(out, item)
		}
		return nil
	})
	return out, err
}

func (s *File) Revisions(_ context.Context, p Page) ([]Revision, error) {
	return page[Revision](s, bRevisions, p)
}

func (s *File) AuditLog(_ context.Context, p Page) ([]AuditRecord, error) {
	return page[AuditRecord](s, bAudit, p)
}

func eachSuspension(b *bbolt.Bucket, use func(core.Suspension)) error {
	return b.ForEach(func(_, raw []byte) error {
		var x core.Suspension
		err := core.DecodeJSON(raw, &x)
		if err := understood(err, x); err != nil {
			return err
		}
		use(x)
		return nil
	})
}

func (s *File) Suspensions(context.Context) (out []core.Suspension, version int64, err error) {
	out = []core.Suspension{}
	err = s.db.View(func(tx *bbolt.Tx) (err error) {
		if version, err = readNumber(tx.Bucket(bMeta).Get(kSuspensions)); err != nil {
			return err
		}
		return eachSuspension(tx.Bucket(bSuspensions), func(x core.Suspension) {
			if !x.Expired() {
				out = append(out, x)
			}
		})
	})
	return out, version, err
}

// changeSuspensions also drops those that have ended, so the list stays short; the audit still has them.
func changeSuspensions(tx *bbolt.Tx, change func(*bbolt.Bucket) error) error {
	b, meta := tx.Bucket(bSuspensions), tx.Bucket(bMeta)
	var ended []string
	err := eachSuspension(b, func(x core.Suspension) {
		if x.Expired() {
			ended = append(ended, x.ID)
		}
	})
	for _, id := range ended {
		err = errors.Join(err, b.Delete([]byte(id)))
	}
	version, damaged := readNumber(meta.Get(kSuspensions))
	if err := errors.Join(err, damaged, change(b)); err != nil {
		return err
	}
	return meta.Put(kSuspensions, number(version+1))
}

func (s *File) changeSuspensions(r AuditRecord, change func(*bbolt.Bucket) error) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		if err := changeSuspensions(tx, change); err != nil {
			return err
		}
		return audit(tx, r)
	})
}

func (s *File) Suspend(_ context.Context, x core.Suspension, revision int) error {
	r := AuditRecord{Actor: x.By, Action: "suspend", Target: x.Kind + "/" + x.Target + " as " + x.ID, Result: "ok", Reason: x.Reason, Stated: x.Stated}
	return s.changeSuspensions(r, func(b *bbolt.Bucket) error {
		if active, err := readNumber(b.Tx().Bucket(bMeta).Get(kActive)); err != nil || active != int64(revision) {
			return cmp.Or(err, ErrConflict)
		}
		stated := 0
		err := eachSuspension(b, func(other core.Suspension) {
			if other.Stated != nil {
				stated++
			}
		})
		if err = cmp.Or(err, roomFor(x, stated)); err != nil {
			return err
		}
		return putJSON(b, []byte(x.ID), x)
	})
}

func (s *File) Resume(_ context.Context, id, by string, stated *core.Stated) error {
	return s.changeSuspensions(AuditRecord{Actor: by, Action: "resume", Target: id, Result: "ok", Stated: stated}, func(b *bbolt.Bucket) error {
		if b.Get([]byte(id)) == nil {
			return ErrNotFound
		}
		return b.Delete([]byte(id))
	})
}

func totalKey(day, counter string) []byte { return []byte(day + "/" + counter) }

func reservation(tx *bbolt.Tx, id string) (*Reservation, error) {
	raw := tx.Bucket(bHeld).Get([]byte(id))
	if raw == nil {
		return nil, nil
	}
	r := &Reservation{}
	if err := json.Unmarshal(raw, r); err != nil {
		return nil, fmt.Errorf("%w: reservation %s: %w", errDamaged, id, err)
	}
	if !r.sound(id) {
		return nil, fmt.Errorf("%w: reservation %s", errDamaged, id)
	}
	return r, nil
}

func (s *File) Reserve(_ context.Context, r core.Reservation, limit, suspensions int64) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		old, err := reservation(tx, r.ID)
		if err != nil {
			return err
		}
		if old != nil && old.Held && old.Attempt == r.Attempt {
			return nil
		}
		if version, err := readNumber(tx.Bucket(bMeta).Get(kSuspensions)); err != nil || version != suspensions {
			return cmp.Or(err, core.ErrSuspensionsChanged)
		}
		if old != nil && (old.Held || old.ReleasedBy != "") {
			return core.ErrHeld
		}
		totals, key := tx.Bucket(bTotals), totalKey(r.Day, r.Counter)
		total, err := readNumber(totals.Get(key))
		if err != nil {
			return err
		}
		// Subtracted, not added: a sum could overflow.
		if r.Amount <= 0 || r.Amount > limit-total {
			return core.ErrOverLimit
		}
		if err := totals.Put(key, number(total+r.Amount)); err != nil {
			return err
		}
		return putJSON(tx.Bucket(bHeld), []byte(r.ID), Reservation{Reservation: r, Held: true})
	})
}

// free takes a held reservation out of its day's total.
func free(tx *bbolt.Tx, r *Reservation) error {
	r.Held = false
	totals, key := tx.Bucket(bTotals), totalKey(r.Day, r.Counter)
	total, err := readNumber(totals.Get(key))
	if err != nil || total < r.Amount {
		return cmp.Or(err, errDamaged)
	}
	if err := totals.Put(key, number(total-r.Amount)); err != nil {
		return err
	}
	return putJSON(tx.Bucket(bHeld), []byte(r.ID), r)
}

func (s *File) Settle(_ context.Context, id, attempt string, o core.Outcome) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		r, err := reservation(tx, id)
		if errors.Is(err, errDamaged) && o == core.NotDone {
			return nil // it is not repaired by coming back
		}
		if err != nil || r == nil || !r.Held || r.Attempt != attempt {
			return err
		}
		r.Outcome = o
		if o == core.NotDone {
			return free(tx, r)
		}
		return putJSON(tx.Bucket(bHeld), []byte(id), r)
	})
}

func (s *File) Earlier(_ context.Context, id, attempt string) (earlier bool, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		r, err := reservation(tx, id)
		earlier = r != nil && r.Attempt != attempt && (r.Held || r.ReleasedBy != "")
		return err
	})
	return earlier, err
}

func (s *File) Release(_ context.Context, id, attempt, by, reason string) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		r, err := reservation(tx, id)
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
		if err := free(tx, r); err != nil {
			return err
		}
		return audit(tx, AuditRecord{Actor: by, Action: "release", Target: ReleaseTarget(id, attempt), Result: "ok", Reason: reason})
	})
}

func (s *File) Limits(_ context.Context, day string) (*Limits, error) {
	out := &Limits{Totals: map[string]int64{}, Reservations: []Reservation{}}
	err := s.db.View(func(tx *bbolt.Tx) error {
		c, prefix := tx.Bucket(bTotals).Cursor(), totalKey(day, "")
		for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
			total, err := readNumber(v)
			if err != nil {
				return err
			}
			out.Totals[string(k[len(prefix):])] = total
		}
		return each(tx.Bucket(bHeld), func(r Reservation) error {
			if r.Day == day {
				out.Reservations = append(out.Reservations, r)
			}
			return nil
		})
	})
	return out, err
}

func each[T any](b *bbolt.Bucket, use func(T) error) error {
	return b.ForEach(func(_, raw []byte) error {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		return use(v)
	})
}

var _ Store = (*File)(nil)
