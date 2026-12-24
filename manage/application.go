package manage

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

const (
	// maxStated keeps each text an application states small beside the record it goes into.
	maxStated = 200
	// maxHeld bounds the suspensions of one application. All of them are one record of the state, and an application that
	// filled it would keep people from stopping anything.
	maxHeld = 20
)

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
	for name, text := range map[string]string{"operation": s.Operation, "operator.id": s.Operator.ID, "operator.name": s.Operator.Name} {
		if strings.TrimSpace(text) == "" || len(text) > maxStated || !utf8.ValidString(text) {
			return &problem{http.StatusBadRequest, fmt.Sprintf("stated.%s is required and may have %d bytes", name, maxStated)}
		}
	}
	return nil
}

// suspendAs stops a whole upstream for an application, which states the person it acts for.
func (c *Controller) suspendAs(ctx context.Context, upstream string, q applicationSuspendRequest, by string) (*suspended, error) {
	if err := checkStated(q.Stated); err != nil {
		return nil, err
	}
	x, err := newStop(suspendRequest{Kind: "upstream", Target: upstream, Reason: q.Reason, Expires: q.Expires}, by, q.Stated)
	if err != nil {
		return nil, err
	}
	ctx, end := c.begin(ctx)
	defer end()
	list, _, err := c.store.Suspensions(ctx)
	if err != nil {
		return nil, err
	}
	held := 0
	for _, other := range list {
		if other.Stated != nil && other.By == by {
			held++
		}
	}
	if held >= maxHeld {
		return nil, c.reject(ctx, stopRecord(x, "conflict"), http.StatusConflict, fmt.Sprintf("this application holds %d suspensions, no more are possible", held))
	}
	err = c.storeStop(ctx, x)
	c.announce("suspend", x.Suspension, by, q.Stated, err)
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
	ctx, end := c.begin(ctx)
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
		err := c.endStop(ctx, id, by, stated)
		c.announce("resume", x, by, stated, err)
		if err != nil {
			return err
		}
		return c.publish(ctx)
	}
	return errNoSuspension
}

// announce tells the log about a change by an application, for an alarm that the application cannot reach. A change whose
// fate is not known is there too. What the application states stays in the audit.
func (c *Controller) announce(action string, x core.Suspension, by string, stated *core.Stated, err error) {
	result := "ok"
	var p *problem
	switch {
	case errors.As(err, &p):
		return
	case err != nil:
		result = "unknown"
	}
	c.log.Warn("an application changed a suspension", "action", action, "target", x.Kind+"/"+x.Target, "suspension", x.ID, "actor", by, "result", result)
}
