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

	mu sync.Mutex
	// open are the attempts whose end the store does not have from us yet.
	open    map[string]bool
	waiting []settlement
	// ctx ends with the app, done is closed when nobody repeats a write any more; nil while nothing waits.
	ctx  context.Context
	stop context.CancelFunc
	done chan struct{}
}

type settlement struct {
	Reservation
	outcome Outcome
}

const longestPause = 30 * time.Second

func newSettler(ledger Ledger, log *slog.Logger) *settler {
	s := &settler{ledger: ledger, log: log, pause: time.Second, open: map[string]bool{}}
	s.ctx, s.stop = context.WithCancel(context.Background())
	return s
}

func (s *settler) begin(attempt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open[attempt] = true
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
	s.log.Error("the end of a call was not written down; its amount stays in the day's total until that succeeds", "reservation", r.ID, "attempt", r.Attempt, "call", r.Call, "outcome", o, "error", err)
	s.mu.Lock()
	defer s.mu.Unlock()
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

// close tries once more what still waits.
func (s *settler) close() {
	s.stop()
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
	ctx, cancel := context.WithTimeout(context.Background(), ledgerTimeout)
	defer cancel()
	s.mu.Lock()
	waiting := s.waiting
	s.waiting = nil
	s.mu.Unlock()
	for _, x := range waiting {
		if err := s.write(ctx, x); err != nil {
			s.log.Error("the end of a call is lost; look it up at the vendor", "reservation", x.ID, "attempt", x.Attempt, "call", x.Call, "outcome", x.outcome, "error", err)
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
