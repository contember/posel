package core

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// settler writes down how reserved calls ended. What the store does not take is kept and written again: a confirmed
// operation without its outcome looks as if its process had died, and one that never left would stay blocked.
type settler struct {
	ledger Ledger
	log    *slog.Logger
	// pause is the first one between two tries. It grows up to longestPause.
	pause time.Duration
	// patience is how long close may go on writing.
	patience time.Duration

	mu sync.Mutex
	// open are the attempts whose end the store does not have from us yet, running or waiting.
	open    map[string]bool
	waiting []settlement
	closed  bool
	// ctx ends with the app, done is closed when nobody repeats a write any more; nil while nothing waits.
	ctx  context.Context
	stop context.CancelFunc
	done chan struct{}
}

type settlement struct {
	Reservation
	outcome Outcome
}

const (
	longestPause = 30 * time.Second
	// maxOpen bounds the memory while the store is down. At 10 ms for a write they all fit into the patience of close.
	maxOpen = 500
)

func newSettler(ledger Ledger, log *slog.Logger) *settler {
	s := &settler{ledger: ledger, log: log, pause: time.Second, patience: ledgerTimeout, open: map[string]bool{}}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s
}

// begin says whether there is room for one more attempt.
func (s *settler) begin(attempt string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) >= maxOpen {
		return false
	}
	s.open[attempt] = true
	return true
}

// drop is for an attempt that the store refused, so it holds nothing.
func (s *settler) drop(attempt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, attempt)
}

func (s *settler) end(r Reservation, o Outcome) {
	x := settlement{r, o}
	// The caller may be gone; the total must still be put right.
	err := s.write(context.Background(), x)
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.lost(x, err)
		return
	}
	s.log.Error("the end of a call was not written down; its amount stays in the day's total until that succeeds", "reservation", r.ID, "attempt", r.Attempt, "call", r.Call, "outcome", o, "error", err)
	if s.waiting = append(s.waiting, x); s.done == nil && s.ctx.Err() == nil {
		s.done = make(chan struct{})
		go s.repeat(s.done)
	}
}

// repeat goes through what waits, one after another: a store that has just come back is not to be flooded.
func (s *settler) repeat(done chan struct{}) {
	defer close(done)
	for pause := s.pause; ; {
		select {
		case <-time.After(pause):
		case <-s.ctx.Done():
			return
		}
		for {
			if s.ctx.Err() != nil {
				return // close has the rest
			}
			s.mu.Lock()
			if len(s.waiting) == 0 {
				s.done = nil
				s.mu.Unlock()
				return
			}
			x := s.waiting[0]
			s.mu.Unlock()
			err := s.write(context.Background(), x)
			s.mu.Lock()
			s.waiting = s.waiting[1:]
			if err != nil {
				// To the end, so one that never succeeds does not hold up the others.
				s.waiting = append(s.waiting, x)
			}
			s.mu.Unlock()
			if err != nil {
				pause = min(2*pause, longestPause)
				break
			}
			pause = s.pause
			s.log.Info("the end of a call is written down after all", "reservation", x.ID, "attempt", x.Attempt, "call", x.Call, "outcome", x.outcome)
		}
	}
}

func (s *settler) write(ctx context.Context, x settlement) error {
	ctx, cancel := context.WithTimeout(ctx, ledgerTimeout)
	defer cancel()
	if err := s.ledger.Settle(ctx, x.ID, x.Attempt, x.outcome); err != nil {
		return err
	}
	s.drop(x.Attempt)
	return nil
}

func (s *settler) lost(x settlement, err error) {
	s.log.Error("the end of a call is lost; look it up at the vendor", "reservation", x.ID, "attempt", x.Attempt, "call", x.Call, "outcome", x.outcome, "error", err)
}

// close tries once more what still waits. It starts no write after its patience, and waits for one that runs: a file
// cannot give up in the middle of one.
func (s *settler) close() {
	deadline := time.Now().Add(s.patience)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	s.stop()
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
	s.mu.Lock()
	waiting := s.waiting
	s.waiting, s.closed = nil, true
	s.mu.Unlock()
	for _, x := range waiting {
		// By the clock: on a busy machine the context may learn of its end late.
		err := context.DeadlineExceeded
		if time.Now().Before(deadline) {
			err = s.write(ctx, x)
		}
		if err != nil {
			s.lost(x, err)
		}
	}
}

// Holds says whether the attempt is a call of this process whose end the store does not have. A person must not
// release its amount, whatever the clock says.
func (a *App) Holds(attempt string) bool {
	a.settler.mu.Lock()
	defer a.settler.mu.Unlock()
	return a.settler.open[attempt]
}

// Unwritten is how many calls have ended without the store knowing it yet.
func (a *App) Unwritten() int {
	a.settler.mu.Lock()
	defer a.settler.mu.Unlock()
	return len(a.settler.waiting)
}
