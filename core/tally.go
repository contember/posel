package core

import (
	"strings"
	"sync"
	"time"
)

// Traffic says how the calls of one upstream ended. The counts are those of the last hour, the last two fields are not
// bound to it.
type Traffic struct {
	Answered int64 `json:"answered"`
	// VendorErrors are those of the answered that came with the status 400 or higher.
	VendorErrors int64 `json:"vendorErrors"`
	Refused      int64 `json:"refused"`
	NotSent      int64 `json:"notSent"`
	MaybeSent    int64 `json:"maybeSent"`

	LastAnswered *time.Time   `json:"lastAnswered"`
	LastFailure  *LastFailure `json:"lastFailure"`
}

// LastFailure is the last call of a known caller that did not get a whole answer.
type LastFailure struct {
	At     time.Time `json:"at"`
	Result Result    `json:"result"`
	Reason string    `json:"reason"`
	// Call is its ID in the log.
	Call string `json:"call"`
}

// Add joins what two instances, or two parts of an hour, have counted.
func (c Traffic) Add(o Traffic) Traffic {
	c.Answered += o.Answered
	c.VendorErrors += o.VendorErrors
	c.Refused += o.Refused
	c.NotSent += o.NotSent
	c.MaybeSent += o.MaybeSent
	if o.LastAnswered != nil && (c.LastAnswered == nil || o.LastAnswered.After(*c.LastAnswered)) {
		c.LastAnswered = o.LastAnswered
	}
	if o.LastFailure != nil && (c.LastFailure == nil || o.LastFailure.At.After(c.LastFailure.At)) {
		c.LastFailure = o.LastFailure
	}
	return c
}

const (
	tallyStep  = 5 * time.Minute
	tallySteps = 12
)

// tally counts the calls by origin, so a new name in the spec does not start anew. It has as many entries as the
// applied specs had origins: a call for an unknown host is not in it.
type tally struct {
	mu      sync.Mutex
	started time.Time
	origins map[string]*tallied
}

type tallied struct {
	steps [tallySteps]struct {
		start time.Time
		Traffic
	}
	last Traffic
}

func newTally(now time.Time) *tally { return &tally{started: now, origins: map[string]*tallied{}} }

func (t *tally) count(origin string, result Result, reason string, status int, call string, now time.Time) {
	if origin == "" {
		return
	}
	now = now.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.origins[origin]
	if o == nil {
		o = &tallied{}
		t.origins[origin] = o
	}
	start := now.Truncate(tallyStep)
	step := &o.steps[start.Unix()/int64(tallyStep/time.Second)%tallySteps]
	if !step.start.Equal(start) {
		step.start, step.Traffic = start, Traffic{}
	}
	switch result {
	case Answered:
		step.Answered++
		if status >= 400 {
			step.VendorErrors++
		}
	case Refused:
		step.Refused++
	case NotSent:
		step.NotSent++
	case MaybeSent:
		step.MaybeSent++
	}
	switch {
	case reason == "":
		o.last.LastAnswered = &now
	case strings.HasPrefix(reason, "identity-") && reason != "identity-unavailable":
		// Whoever reaches the port can cause one, and would hide the last failure of a known caller.
	default:
		o.last.LastFailure = &LastFailure{At: now, Result: result, Reason: reason, Call: call}
	}
}

func (t *tally) read(now time.Time) (since time.Time, calls map[string]Traffic) {
	t.mu.Lock()
	defer t.mu.Unlock()
	since = now.UTC().Truncate(tallyStep).Add(-(tallySteps - 1) * tallyStep)
	calls = map[string]Traffic{}
	for origin, o := range t.origins {
		sum := o.last
		for _, step := range o.steps {
			if !step.start.Before(since) {
				sum = sum.Add(step.Traffic)
			}
		}
		calls[origin] = sum
	}
	if t.started.After(since) {
		since = t.started.UTC()
	}
	return since, calls
}

// Traffic says how the calls of each origin ended since the given time, at most about an hour ago.
func (a *App) Traffic() (since time.Time, byOrigin map[string]Traffic) {
	return a.tally.read(time.Now())
}
