package manage

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

// maxStated keeps each text an application states small beside the record it goes into.
const maxStated = 200

type applicationSuspendRequest struct {
	Reason  string        `json:"reason"`
	Expires core.Duration `json:"for,omitempty"`
	Stated  *core.Stated  `json:"stated"`
}

type applicationResumeRequest struct {
	Stated *core.Stated `json:"stated"`
}

// checkStated wants all of it. A change without a person could not be told from one that the application made itself.
func checkStated(s *core.Stated) error {
	if s == nil {
		return &problem{http.StatusBadRequest, "stated is required: operation, operator.id and operator.name"}
	}
	for _, x := range []struct{ name, text string }{{"operation", s.Operation}, {"operator.id", s.Operator.ID}, {"operator.name", s.Operator.Name}} {
		if strings.TrimSpace(x.text) == "" || len(x.text) > maxStated {
			return &problem{http.StatusBadRequest, fmt.Sprintf("stated.%s is required and may have %d bytes", x.name, maxStated)}
		}
	}
	return nil
}

// act is begin for an application, for all that writes to the state. Many requests of a program in wrong hands must not stand in line before a person's.
func (c *Controller) act(ctx context.Context) (context.Context, func(), error) {
	if !c.acting.TryLock() {
		return nil, nil, &problem{http.StatusTooManyRequests, "another request of an application is being handled; nothing was changed"}
	}
	ctx, end := c.begin(ctx)
	return ctx, func() { end(); c.acting.Unlock() }, nil
}

// forbid refuses a request without the needed role. The record of it competes with a person's change like any other write.
func (c *Controller) forbid(r *http.Request, by, route, role string) error {
	ctx := r.Context()
	if subject(r) == "" {
		held, end, err := c.act(ctx)
		if err != nil {
			return err
		}
		defer end()
		ctx = held
	}
	return c.reject(ctx, state.AuditRecord{Actor: by, Action: route, Result: "forbidden"}, http.StatusForbidden, "the role "+role+" is required")
}

// suspendAs stops a whole upstream for an application, which states the person it acts for.
func (c *Controller) suspendAs(ctx context.Context, upstream string, q applicationSuspendRequest, by string) (*suspended, error) {
	if err := checkStated(q.Stated); err != nil {
		return nil, err
	}
	// Without a readable spec any name is taken, and a long one would fill the state.
	if !core.IsID(upstream) {
		return nil, &problem{http.StatusBadRequest, "this cannot be the name of an upstream"}
	}
	x, err := newStop(suspendRequest{Kind: "upstream", Target: upstream, Reason: q.Reason, Expires: q.Expires}, by, q.Stated)
	if err != nil {
		return nil, err
	}
	ctx, end, err := c.act(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	uncertain, err := c.storeStop(ctx, x)
	switch {
	case errors.Is(err, state.ErrFull):
		return nil, c.reject(ctx, stopRecord(x, "conflict"), http.StatusConflict, err.Error()+"; nothing was stopped")
	case err == nil:
		c.announce("suspend", x.Suspension, by, "ok")
	case uncertain:
		c.announce("suspend", x.Suspension, by, "unknown")
	}
	if err != nil {
		return nil, err
	}
	return x, c.publish(ctx)
}

// resumeAs ends only what the same application has suspended, so a program in wrong hands cannot lift a stop against it.
func (c *Controller) resumeAs(ctx context.Context, id string, stated *core.Stated, by string) error {
	if err := checkStated(stated); err != nil {
		return err
	}
	ctx, end, err := c.act(ctx)
	if err != nil {
		return err
	}
	defer end()
	list, _, err := c.store.Suspensions(ctx)
	if err != nil {
		return err
	}
	for _, x := range list {
		if x.ID != id {
			continue
		}
		if x.Stated == nil || x.By != by {
			record := state.AuditRecord{Actor: by, Action: "resume", Target: id, Result: "forbidden", Stated: stated}
			return c.reject(ctx, record, http.StatusForbidden, "an application can end only its own suspensions")
		}
		switch err := c.endStop(ctx, id, by, stated); {
		case errors.Is(err, errNoSuspension):
			return err
		case err != nil:
			c.announce("resume", x, by, "unknown")
			return err
		}
		c.announce("resume", x, by, "ok")
		return c.publish(ctx)
	}
	return errNoSuspension
}

// announce tells the log about a change by an application, for an alarm that the application cannot reach. The result is
// `unknown` when the state may hold the change. What the application states stays in the audit.
func (c *Controller) announce(action string, x core.Suspension, by, result string) {
	c.log.Warn("an application changed a suspension", "action", action, "target", x.Kind+"/"+x.Target, "suspension", x.ID, "expires", x.Expires, "actor", by, "result", result)
}
