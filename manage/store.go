package manage

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.etcd.io/bbolt"

	"github.com/contember/posel/core"
)

// Store keeps revisions, suspensions and the audit in one file. A change and its audit record are one transaction.
type Store struct{ db *bbolt.DB }

var (
	bRevisions   = []byte("revisions")
	bSpecs       = []byte("specs")
	bSuspensions = []byte("suspensions")
	bAudit       = []byte("audit")
	bMeta        = []byte("meta")
	kActive      = []byte("active")
)

var errConflict = errors.New("another revision is active")

// Revision is one applied spec. A rollback is a new one with the old content. The spec is stored beside it, so a list
// of revisions does not read them all.
type Revision struct {
	ID         int             `json:"revision"`
	Hash       string          `json:"hash"`
	By         string          `json:"by"`
	At         time.Time       `json:"at"`
	RollbackOf int             `json:"rollbackOf,omitempty"`
	Spec       json.RawMessage `json:"spec,omitempty"`
}

// AuditRecord says who asked for what and how it ended.
type AuditRecord struct {
	Seq      uint64    `json:"seq"`
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Target   string    `json:"target,omitempty"`
	Revision int       `json:"revision,omitempty"`
	Result   string    `json:"result"`
	Reason   string    `json:"reason,omitempty"`
}

// OpenStore creates the file when there is none. One process may have it open.
func OpenStore(path string) (*Store, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{bRevisions, bSpecs, bSuspensions, bAudit, bMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func number(n int) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }

func readNumber(b []byte) int {
	if len(b) != 8 {
		return 0
	}
	return int(binary.BigEndian.Uint64(b))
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
	return putJSON(b, number(int(seq)), r)
}

func (s *Store) Audit(r AuditRecord) error {
	return s.db.Update(func(tx *bbolt.Tx) error { return audit(tx, r) })
}

// Active is the number of the current revision, 0 before the first apply.
func (s *Store) Active() (n int, err error) {
	err = s.db.View(func(tx *bbolt.Tx) error {
		n = readNumber(tx.Bucket(bMeta).Get(kActive))
		return nil
	})
	return n, err
}

// Current is the current revision with its spec.
func (s *Store) Current() (int, *core.Spec, error) {
	n, err := s.Active()
	if err != nil {
		return 0, nil, err
	}
	spec, err := s.SpecOf(n)
	return n, spec, err
}

func (s *Store) Revision(n int) (*Revision, error) {
	var r *Revision
	err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket(bRevisions).Get(number(n))
		if raw == nil {
			return nil
		}
		r = &Revision{}
		if err := json.Unmarshal(raw, r); err != nil {
			return err
		}
		r.Spec = bytes.Clone(tx.Bucket(bSpecs).Get(number(n)))
		return nil
	})
	return r, err
}

var (
	errNoRevision = errors.New("no such revision")
	// errUnreadable: the revision is there, but this binary does not accept its spec.
	errUnreadable = errors.New("the stored spec is not valid here")
)

// SpecOf reads the spec of a revision; an empty one for revision 0.
func (s *Store) SpecOf(n int) (*core.Spec, error) {
	r, err := s.Revision(n)
	if err != nil {
		return nil, err
	}
	if r == nil {
		if n == 0 {
			return &core.Spec{APIVersion: core.APIVersion}, nil
		}
		return nil, fmt.Errorf("%w: %d", errNoRevision, n)
	}
	spec, err := core.ReadStored(r.Spec)
	if err != nil {
		return nil, fmt.Errorf("%w: revision %d: %w", errUnreadable, n, err)
	}
	return spec, nil
}

func actionOf(rollbackOf int) string {
	if rollbackOf > 0 {
		return "rollback"
	}
	return "apply"
}

// Put stores a spec as the next revision if `expected` is still the active one. The suspensions are those that already
// follow the new spec: a crash must not leave a revision whose stops know only the old names.
func (s *Store) Put(spec *core.Spec, suspensions []core.Suspension, expected int, by string, rollbackOf int) (r Revision, err error) {
	err = s.db.Update(func(tx *bbolt.Tx) error {
		active := readNumber(tx.Bucket(bMeta).Get(kActive))
		if active != expected {
			return errConflict
		}
		r = Revision{ID: active + 1, Hash: spec.Hash(), By: by, At: time.Now().UTC(), RollbackOf: rollbackOf}
		if err := putJSON(tx.Bucket(bRevisions), number(r.ID), r); err != nil {
			return err
		}
		if err := tx.Bucket(bSpecs).Put(number(r.ID), spec.Canonical()); err != nil {
			return err
		}
		if err := tx.Bucket(bMeta).Put(kActive, number(r.ID)); err != nil {
			return err
		}
		for _, x := range suspensions {
			if err := putJSON(tx.Bucket(bSuspensions), []byte(x.ID), x); err != nil {
				return err
			}
		}
		return audit(tx, AuditRecord{Actor: by, Action: actionOf(rollbackOf), Revision: r.ID, Result: "ok"})
	})
	return r, err
}

// Page asks for a part of a list, the newest first. Before 0 starts at the end.
type Page struct {
	Before uint64
	Limit  int
}

func page[T any](s *Store, bucket []byte, p Page) ([]T, error) {
	out := []T{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucket).Cursor()
		key, raw := c.Last()
		if p.Before > 0 {
			if k, _ := c.Seek(number(int(p.Before))); k != nil {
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

func (s *Store) Revisions(p Page) ([]Revision, error) { return page[Revision](s, bRevisions, p) }

func (s *Store) AuditLog(p Page) ([]AuditRecord, error) { return page[AuditRecord](s, bAudit, p) }

// readSuspension refuses a stop it does not understand. A stop that is listed and stops nothing would be worse than an
// instance that does not start.
func readSuspension(raw []byte) (x core.Suspension, err error) {
	err = core.DecodeJSON(raw, &x)
	switch {
	case err != nil:
	case !slices.Contains(core.Kinds, x.Kind):
		err = fmt.Errorf("its kind is %q", x.Kind)
	case len(x.Forms) == 0 || x.Forms[0].Name == "":
		err = errors.New("it names nothing")
	}
	if err != nil {
		return x, fmt.Errorf("a stored suspension cannot be read: %w", err)
	}
	return x, nil
}

// Suspensions are those in force.
func (s *Store) Suspensions() ([]core.Suspension, error) {
	out := []core.Suspension{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bSuspensions).ForEach(func(_, raw []byte) error {
			x, err := readSuspension(raw)
			if err != nil {
				return err
			}
			if !x.Expired() {
				out = append(out, x)
			}
			return nil
		})
	})
	return out, err
}

// dropExpired keeps the list short; the audit still has them.
func dropExpired(b *bbolt.Bucket) error {
	var ended [][]byte
	err := b.ForEach(func(key, raw []byte) error {
		x, err := readSuspension(raw)
		if err != nil {
			return err
		}
		if x.Expired() {
			ended = append(ended, bytes.Clone(key))
		}
		return nil
	})
	for _, key := range ended {
		err = errors.Join(err, b.Delete(key))
	}
	return err
}

func (s *Store) changeSuspensions(r AuditRecord, change func(*bbolt.Bucket) error) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bSuspensions)
		if err := errors.Join(dropExpired(b), change(b)); err != nil {
			return err
		}
		return audit(tx, r)
	})
}

func (s *Store) Suspend(x core.Suspension) error {
	r := AuditRecord{Actor: x.By, Action: "suspend", Target: x.Kind + "/" + x.Target + " as " + x.ID, Result: "ok", Reason: x.Reason}
	return s.changeSuspensions(r, func(b *bbolt.Bucket) error { return putJSON(b, []byte(x.ID), x) })
}

var errNoSuspension = errors.New("no such suspension")

func (s *Store) Resume(id, by string) error {
	return s.changeSuspensions(AuditRecord{Actor: by, Action: "resume", Target: id, Result: "ok"}, func(b *bbolt.Bucket) error {
		if b.Get([]byte(id)) == nil {
			return errNoSuspension
		}
		return b.Delete([]byte(id))
	})
}
