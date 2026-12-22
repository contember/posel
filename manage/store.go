package manage

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.etcd.io/bbolt"

	"github.com/contember/posel/core"
)

// Store keeps revisions, suspensions and the audit in one file. A change and its audit record are one transaction.
type Store struct {
	db *bbolt.DB
	// changes makes check, store and activation of one change a single step. It is here and not in the controller,
	// because during a reload two controllers share one store.
	changes sync.Mutex
	live    map[*core.App]bool
}

var (
	bRevisions   = []byte("revisions")
	bSuspensions = []byte("suspensions")
	bAudit       = []byte("audit")
	bMeta        = []byte("meta")
	kActive      = []byte("active")
	kSuspensions = []byte("suspensionsRevision")
)

var errConflict = errors.New("another revision is active")

// Revision is one applied spec. A rollback is a new one with the old content.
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

func OpenStore(path string) (*Store, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		for _, b := range [][]byte{bRevisions, bSuspensions, bAudit, bMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	return &Store{db: db, live: map[*core.App]bool{}}, err
}

// Destruct closes the file when the last user is gone.
func (s *Store) Destruct() error { return s.db.Close() }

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
func (s *Store) Active() (n int) {
	_ = s.db.View(func(tx *bbolt.Tx) error {
		n = readNumber(tx.Bucket(bMeta).Get(kActive))
		return nil
	})
	return n
}

func (s *Store) Revision(n int) (*Revision, error) {
	var r *Revision
	err := s.db.View(func(tx *bbolt.Tx) error {
		if raw := tx.Bucket(bRevisions).Get(number(n)); raw != nil {
			r = &Revision{}
			return json.Unmarshal(raw, r)
		}
		return nil
	})
	return r, err
}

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
		return nil, fmt.Errorf("no revision %d", n)
	}
	return core.ParseSpec(r.Spec)
}

// Put stores a spec as the next revision if `expected` is still the active one.
func (s *Store) Put(spec *core.Spec, expected int, by string, rollbackOf int) (r Revision, err error) {
	action := "apply"
	if rollbackOf > 0 {
		action = "rollback"
	}
	err = s.db.Update(func(tx *bbolt.Tx) error {
		active := readNumber(tx.Bucket(bMeta).Get(kActive))
		if active != expected {
			return errConflict
		}
		r = Revision{ID: active + 1, Hash: spec.Hash(), By: by, At: time.Now().UTC(), RollbackOf: rollbackOf, Spec: spec.Canonical()}
		if err := putJSON(tx.Bucket(bRevisions), number(r.ID), r); err != nil {
			return err
		}
		if err := tx.Bucket(bMeta).Put(kActive, number(r.ID)); err != nil {
			return err
		}
		return audit(tx, AuditRecord{Actor: by, Action: action, Revision: r.ID, Result: "ok"})
	})
	return r, err
}

func (s *Store) Revisions() ([]Revision, error) {
	out := []Revision{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bRevisions).ForEach(func(_, raw []byte) error {
			var r Revision
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			r.Spec = nil
			out = append(out, r)
			return nil
		})
	})
	return out, err
}

func (s *Store) Suspensions() ([]core.Suspension, int, error) {
	out, revision := []core.Suspension{}, 0
	err := s.db.View(func(tx *bbolt.Tx) error {
		revision = readNumber(tx.Bucket(bMeta).Get(kSuspensions))
		return tx.Bucket(bSuspensions).ForEach(func(_, raw []byte) error {
			var x core.Suspension
			if err := json.Unmarshal(raw, &x); err != nil {
				return err
			}
			out = append(out, x)
			return nil
		})
	})
	return out, revision, err
}

func (s *Store) changeSuspensions(r AuditRecord, change func(*bbolt.Bucket) error) error {
	return s.db.Update(func(tx *bbolt.Tx) error {
		if err := change(tx.Bucket(bSuspensions)); err != nil {
			return err
		}
		meta := tx.Bucket(bMeta)
		if err := meta.Put(kSuspensions, number(readNumber(meta.Get(kSuspensions))+1)); err != nil {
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

func (s *Store) AuditLog() ([]AuditRecord, error) {
	out := []AuditRecord{}
	err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bAudit).ForEach(func(_, raw []byte) error {
			var r AuditRecord
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}
