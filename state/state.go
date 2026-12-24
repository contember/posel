// Package state keeps what must outlive the process: revisions of the spec, suspensions, the audit and the amounts
// taken from daily limits.
package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/contember/posel/core"
)

// Store is the one way to the state. Each method is one transaction. A change and its audit record are never apart.
//
// Several instances may share one. A Put or a Suspend derived from what another instance has changed since is refused.
// An instance learns of the others' changes when it next looks. Until then:
//   - a stop holds there only for calls with a daily limit, as Reserve checks the version of the suspensions;
//   - a call may still be judged by the revision before, with its max.
//
// The clocks of the instances decide the Day, the end of a suspension and Until, so they must agree.
type Store interface {
	core.Ledger

	// Active is the current revision, nil before the first apply.
	Active(ctx context.Context) (*Revision, error)
	// Revision is nil when there is none of that number.
	Revision(ctx context.Context, id int) (*Revision, error)
	// Revisions lists them without their specs.
	Revisions(ctx context.Context, p Page) ([]Revision, error)
	// Put stores a spec as the next revision. It returns ErrConflict when another one is active than the change expects,
	// and core.ErrSuspensionsChanged when the suspensions are not those the change was made for.
	Put(ctx context.Context, c Change) (*Revision, error)

	// Suspensions are those in force. One that this binary does not understand is an error. They come with their version, which every change raises.
	Suspensions(ctx context.Context) ([]core.Suspension, int64, error)
	// Suspend returns ErrConflict when another revision is active than the one whose names the suspension knows, and
	// ErrFull when it is an application's and there are MaxStated of these.
	Suspend(ctx context.Context, s core.Suspension, revision int) error
	// Resume returns ErrNotFound when there is no such suspension. Stated is nil when a person ends it.
	Resume(ctx context.Context, id, by string, stated *core.Stated) error

	// Limits lists a day's reservations and totals.
	Limits(ctx context.Context, day string) (*Limits, error)
	// Release takes a reservation out of its day's total on a person's word about that one attempt. Its operation still
	// cannot go out again. It returns ErrNotFound or why this attempt has nothing to release: ErrOtherAttempt, ErrDone,
	// ErrRunning. The store knows a call of this process by the clock alone, so ask App.Holds first.
	Release(ctx context.Context, id, attempt, by, reason string) error

	Audit(ctx context.Context, r AuditRecord) error
	AuditLog(ctx context.Context, p Page) ([]AuditRecord, error)

	// Share sets what this instance tells the others about itself from now on.
	Share(report func() Report)
	// Others are the last reports of the other instances that live. A store of a single instance has none.
	Others(ctx context.Context) ([]Report, error)

	Close() error
}

// Report is what one instance knows about its own work.
type Report struct {
	Binary   string    `json:"binary"`
	Revision int       `json:"revision"`
	Seen     time.Time `json:"seen"`
	// Calls are by the origin of the vendor and count from Since.
	Since time.Time               `json:"since"`
	Calls map[string]core.Traffic `json:"calls"`
}

// Change is a new revision. With it go the suspensions that follow the new spec: neither a crash nor another instance
// may leave a revision whose stops know only old names.
type Change struct {
	Spec     *core.Spec
	Expected int
	// Suspensions are those with new forms, Version that of the list they come from.
	Suspensions []core.Suspension
	Version     int64
	By          string
	RollbackOf  int
}

func (c *Change) revision() *Revision {
	return &Revision{ID: c.Expected + 1, Hash: c.Spec.Hash(), By: c.By, At: time.Now().UTC(), RollbackOf: c.RollbackOf}
}

func (c *Change) audit() AuditRecord {
	return AuditRecord{Actor: c.By, Action: ActionOf(c.RollbackOf), Revision: c.Expected + 1, Result: "ok"}
}

// MaxStated bounds the suspensions of all applications together. All suspensions are one record, which a table limits to
// 400 KB, and applications must not take the room that people need to stop something.
const MaxStated = 20

// roomFor refuses one more suspension of an application. The store asks inside the change, so instances cannot pass the
// limit together.
func roomFor(x core.Suspension, stated int) error {
	if x.Stated != nil && stated >= MaxStated {
		return ErrFull
	}
	return nil
}

// Page asks for a part of a list, the newest first. Before 0 starts at the end.
type Page struct {
	Before uint64
	Limit  int
}

var (
	ErrConflict = errors.New("another revision is active")
	ErrNotFound = errors.New("not found")
	ErrFull     = fmt.Errorf("applications already hold %d suspensions together", MaxStated)

	ErrOtherAttempt = errors.New("this attempt no longer holds the reservation")
	ErrDone         = errors.New("the vendor confirmed that it carried the operation out")
	ErrRunning      = errors.New("the call may still be running, or how it ended is not written down yet")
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

// ReleaseTarget names one attempt at an operation in the audit.
func ReleaseTarget(id, attempt string) string { return "reservation/" + id + "/" + attempt }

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
	// Stated is what an application said about the person it acted for. Actor is the application, which has proved itself.
	Stated *core.Stated `json:"stated,omitempty"`
}

// Limits is what one day's calls took. Totals are by counter.
type Limits struct {
	Totals       map[string]int64 `json:"totals"`
	Reservations []Reservation    `json:"reservations"`
}

// Reservation is held until its call is proven not to have happened or a person releases it.
type Reservation struct {
	core.Reservation
	Held bool `json:"held"`
	// Instance is the one that sends the call, where several share the state.
	Instance string `json:"instance,omitempty"`
	// Outcome is empty while the call runs, and stays so when its instance died.
	Outcome    core.Outcome `json:"outcome,omitempty"`
	ReleasedBy string       `json:"releasedBy,omitempty"`
	Reason     string       `json:"reason,omitempty"`
}

// sound says whether a stored reservation can be the one of this ID. One that lost its content would look free.
func (r *Reservation) sound(id string) bool {
	return r.ID == id && r.Attempt != "" && r.Amount > 0 && !(r.Held && r.ReleasedBy != "")
}

// releasable says why a person cannot release this attempt, nil when they can.
func (r *Reservation) releasable(attempt string, now time.Time) error {
	switch {
	case !r.Held || r.Attempt != attempt:
		return ErrOtherAttempt
	case r.Outcome == core.Done:
		return ErrDone
	case r.Outcome == "" && now.Before(r.Until):
		return ErrRunning
	}
	return nil
}

// understood refuses a stop of an unknown form. One that is listed and stops nothing would be worse than an instance
// that does not start.
func understood(err error, stops ...core.Suspension) error {
	for _, x := range stops {
		switch {
		case err != nil:
		case !slices.Contains(core.Kinds, x.Kind):
			err = fmt.Errorf("its kind is %q", x.Kind)
		case len(x.Forms) == 0 || x.Forms[0].Name == "":
			err = errors.New("it names nothing")
		}
	}
	if err != nil {
		return fmt.Errorf("a stored suspension cannot be read: %w", err)
	}
	return nil
}

// errDamaged stands for a number that is not one. Zero would open a limit anew.
var errDamaged = errors.New("the state is damaged")
