// Package state keeps what must outlive the process: revisions of the spec, suspensions, the audit and the amounts
// taken from daily limits.
package state

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/contember/posel/core"
)

// Store is the one way to the state. Each method is one transaction, so another store has to offer no more than a
// conditional write over a few records. A change and its audit record are never apart.
type Store interface {
	core.Ledger

	// Active is the current revision, nil before the first apply.
	Active(ctx context.Context) (*Revision, error)
	// Revision is nil when there is none of that number.
	Revision(ctx context.Context, id int) (*Revision, error)
	// Revisions lists them without their specs.
	Revisions(ctx context.Context, p Page) ([]Revision, error)
	// Put stores a spec as the next revision, or returns ErrConflict when `expected` is no longer the active one. With it
	// go the suspensions that follow the new spec: a crash must not leave a revision whose stops know only old names.
	Put(ctx context.Context, spec *core.Spec, changed []core.Suspension, expected int, by string, rollbackOf int) (*Revision, error)

	// Suspensions are those in force. They come with their version, which every change raises.
	Suspensions(ctx context.Context) ([]core.Suspension, int64, error)
	Suspend(ctx context.Context, s core.Suspension) error
	// Resume returns ErrNotFound when there is no such suspension.
	Resume(ctx context.Context, id, by string) error

	// Limits lists a day's reservations and totals.
	Limits(ctx context.Context, day string) (*Limits, error)
	// Release takes a reservation out of its day's total on a person's word. Its operation still cannot go out again. It
	// returns ErrNotFound when the reservation is not held.
	Release(ctx context.Context, id, by, reason string) error

	Audit(ctx context.Context, r AuditRecord) error
	AuditLog(ctx context.Context, p Page) ([]AuditRecord, error)
}

// Page asks for a part of a list, the newest first. Before 0 starts at the end.
type Page struct {
	Before uint64
	Limit  int
}

var (
	ErrConflict = errors.New("another revision is active")
	ErrNotFound = errors.New("not found")
)

// Revision is one applied spec. A rollback is a new one with the old content.
type Revision struct {
	ID         int             `json:"revision"`
	Hash       string          `json:"hash"`
	By         string          `json:"by"`
	At         time.Time       `json:"at"`
	RollbackOf int             `json:"rollbackOf,omitempty"`
	Spec       json.RawMessage `json:"spec,omitempty"`
}

// ActionOf names a change of the spec in the audit.
func ActionOf(rollbackOf int) string {
	if rollbackOf > 0 {
		return "rollback"
	}
	return "apply"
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

// Limits is what one day's calls took. Totals are by counter.
type Limits struct {
	Totals       map[string]int64 `json:"totals"`
	Reservations []Reservation    `json:"reservations"`
}

// Reservation is held until it is returned by its call or released by a person.
type Reservation struct {
	core.Reservation
	Held       bool   `json:"held"`
	ReleasedBy string `json:"releasedBy,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
