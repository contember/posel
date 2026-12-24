package manage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

type planRequest struct {
	Spec string `json:"spec"`
}

type applyRequest struct {
	Spec       string `json:"spec"`
	IfRevision *int   `json:"ifRevision"`
}

type rollbackRequest struct {
	To         int  `json:"to"`
	IfRevision *int `json:"ifRevision"`
}

type releaseRequest struct {
	Attempt string `json:"attempt"`
	Reason  string `json:"reason"`
}

type refreshRequest struct {
	Upstream string `json:"upstream"`
}

// ExplainRequest describes a call to judge.
type ExplainRequest struct {
	Principal   string  `json:"principal"`
	Upstream    string  `json:"upstream"`
	Method      string  `json:"method"`
	Path        string  `json:"path"`
	ContentType string  `json:"contentType,omitempty"`
	Body        *string `json:"body,omitempty"`
}

type refreshed struct {
	OK      bool              `json:"ok"`
	Secrets map[string]string `json:"secrets"`
}

// stored is the revision that should run. Active is false when this instance could not take it.
type stored struct {
	*state.Revision
	Active bool `json:"active"`
}

type explained struct {
	Allowed bool `json:"allowed"`
	core.Verdict
}

// changesSpec guards the routes that a spec from a file closes.
func changesSpec(run func(c *Controller, r *http.Request, by string) (any, error)) func(c *Controller, r *http.Request, by string) (any, error) {
	return func(c *Controller, r *http.Request, by string) (any, error) {
		if c.fixed {
			return nil, &problem{http.StatusConflict, "this instance takes its spec from a file named in the bootstrap"}
		}
		return run(c, r, by)
	}
}

type route struct {
	role string
	run  func(c *Controller, r *http.Request, by string) (any, error)
}

var routes = map[string]route{
	"GET /v1/spec": {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) {
		desired, err := c.store.Active(r.Context())
		if err != nil {
			return nil, err
		}
		if desired == nil {
			return nil, &problem{http.StatusNotFound, "nothing applied yet"}
		}
		running, _ := c.app.Active()
		return stored{desired, running == desired.ID}, nil
	}},
	"GET /v1/integrations": {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) { return c.integrations(r.Context()) }},
	"GET /v1/status":       {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) { return c.status(r.Context()) }},
	"GET /v1/revisions":    {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) { return list(r, c.store.Revisions) }},
	"GET /v1/suspensions": {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) {
		list, _, err := c.store.Suspensions(r.Context())
		return list, err
	}},
	"GET /v1/limits/{day}": {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) {
		if _, err := time.Parse(time.DateOnly, r.PathValue("day")); err != nil {
			return nil, &problem{http.StatusBadRequest, "a day is written as 2026-03-01"}
		}
		return c.store.Limits(r.Context(), r.PathValue("day"))
	}},
	"POST /v1/reservations/{id}/release": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		var q releaseRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.Reason == "" || q.Attempt == "" {
			return nil, &problem{http.StatusBadRequest, "attempt and reason are required"}
		}
		if len(q.Reason) > maxReason {
			return nil, errLongReason
		}
		return map[string]bool{"released": true}, c.release(r.Context(), r.PathValue("id"), q.Attempt, by, q.Reason)
	}},
	"POST /v1/explain": {Viewer, func(c *Controller, r *http.Request, _ string) (any, error) {
		var q ExplainRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		target, f := core.ParseTarget(q.Path)
		if f != nil {
			return explained{false, core.Verdict{Reason: f.Reason}}, nil
		}
		var body []byte
		if q.Body != nil {
			body = []byte(*q.Body)
		}
		v, err := c.app.Explain(&core.Request{Principal: q.Principal, Upstream: q.Upstream, Method: q.Method, Target: target}, q.ContentType, body)
		if err != nil {
			return nil, &problem{http.StatusServiceUnavailable, err.Error()}
		}
		return explained{v.Allowed(), v}, nil
	}},
	"POST /v1/validate": {Deployer, func(c *Controller, r *http.Request, _ string) (any, error) {
		_, _, err := c.readSpec(r)
		return map[string]bool{"valid": err == nil}, err
	}},
	"POST /v1/plan": {Deployer, func(c *Controller, r *http.Request, _ string) (any, error) {
		spec, refs, err := c.readSpec(r)
		if err != nil {
			return nil, err
		}
		active, _, unchanged, changes, err := c.changesTo(r.Context(), spec)
		if err != nil {
			return nil, err
		}
		missing, err := c.app.Unreadable(r.Context(), refs)
		if err != nil {
			return nil, err
		}
		out := applied{Revision: active, Unchanged: unchanged, Changes: changes}
		for _, ref := range missing {
			out.Changes = append(out.Changes, "! secret "+ref+" cannot be read")
		}
		return out, nil
	}},
	"POST /v1/apply": {Deployer, changesSpec(func(c *Controller, r *http.Request, by string) (any, error) {
		var q applyRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil {
			return nil, &problem{http.StatusBadRequest, "ifRevision is required"}
		}
		spec, err := core.ParseSpec([]byte(q.Spec))
		if err != nil {
			return nil, c.reject(r.Context(), state.AuditRecord{Actor: by, Action: "apply", Revision: *q.IfRevision, Result: "invalid"}, http.StatusUnprocessableEntity, err.Error())
		}
		return c.apply(r.Context(), spec, *q.IfRevision, by, 0)
	})},
	"POST /v1/rollback": {Deployer, changesSpec(func(c *Controller, r *http.Request, by string) (any, error) {
		var q rollbackRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil || q.To < 1 {
			return nil, &problem{http.StatusBadRequest, "to and ifRevision are required"}
		}
		old, err := c.store.Revision(r.Context(), q.To)
		if err != nil {
			return nil, err
		}
		rejected := state.AuditRecord{Actor: by, Action: "rollback", Revision: *q.IfRevision}
		if old == nil {
			rejected.Result = "unknown"
			return nil, c.reject(r.Context(), rejected, http.StatusNotFound, fmt.Sprintf("no revision %d", q.To))
		}
		spec, err := readRevision(old)
		if err != nil {
			rejected.Result = "invalid"
			return nil, c.reject(r.Context(), rejected, http.StatusUnprocessableEntity, err.Error())
		}
		return c.apply(r.Context(), spec, *q.IfRevision, by, q.To)
	})},
	"POST /v1/suspensions": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		var q suspendRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		return c.suspend(r.Context(), q, by)
	}},
	"DELETE /v1/suspensions/{id}": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		return map[string]bool{"resumed": true}, c.resume(r.Context(), r.PathValue("id"), by)
	}},
	"POST /v1/integrations/{upstream}/suspend": {Suspender, func(c *Controller, r *http.Request, by string) (any, error) {
		var q applicationSuspendRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		return c.suspendAs(r.Context(), r.PathValue("upstream"), q, by)
	}},
	"POST /v1/suspensions/{id}/resume": {Suspender, func(c *Controller, r *http.Request, by string) (any, error) {
		var q applicationResumeRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		return map[string]bool{"resumed": true}, c.resumeAs(r.Context(), r.PathValue("id"), q.Stated, by)
	}},
	"POST /v1/refresh": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		var q refreshRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		outcome, err := c.app.RefreshUpstream(r.Context(), q.Upstream)
		if err != nil {
			return nil, &problem{http.StatusServiceUnavailable, err.Error()}
		}
		record := state.AuditRecord{Actor: by, Action: "refresh", Target: "upstream/" + q.Upstream, Result: "ok"}
		if outcome == nil {
			record.Result = "unknown"
			return nil, c.reject(r.Context(), record, http.StatusNotFound, fmt.Sprintf("no active upstream %q", q.Upstream))
		}
		out := refreshed{OK: true, Secrets: outcome}
		for _, how := range outcome {
			if how != "ok" {
				out.OK, record.Result = false, "failed"
			}
		}
		return out, c.store.Audit(r.Context(), record)
	}},
	"GET /v1/audit": {Auditor, func(c *Controller, r *http.Request, _ string) (any, error) { return list(r, c.store.AuditLog) }},
}

const (
	defaultPage = 100
	maxPage     = 1000
)

// list answers with one page: `limit` items before the one numbered `before`.
func list[T any](r *http.Request, read func(context.Context, state.Page) ([]T, error)) (any, error) {
	p := state.Page{Limit: defaultPage}
	for name, set := range map[string]func(uint64){"before": func(n uint64) { p.Before = n }, "limit": func(n uint64) { p.Limit = int(min(n, maxPage)) }} {
		if text := r.URL.Query().Get(name); text != "" {
			n, err := strconv.ParseUint(text, 10, 63)
			if err != nil || n == 0 {
				return nil, &problem{http.StatusBadRequest, name + " must be a positive number"}
			}
			set(n)
		}
	}
	return read(r.Context(), p)
}

func (c *Controller) readSpec(r *http.Request) (*core.Spec, []core.Ref, error) {
	var q planRequest
	if err := readJSON(r, &q); err != nil {
		return nil, nil, err
	}
	var refs []core.Ref
	spec, err := core.ParseSpec([]byte(q.Spec))
	if err == nil {
		refs, err = c.app.Check(spec)
	}
	if err != nil {
		return nil, nil, &problem{http.StatusUnprocessableEntity, err.Error()}
	}
	return spec, refs, nil
}

const maxRequest = 4 << 20

func readJSON(r *http.Request, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	if len(raw) > maxRequest {
		return &problem{http.StatusRequestEntityTooLarge, "the request is too large"}
	}
	if err == nil {
		err = core.DecodeJSON(raw, v)
	}
	if err != nil {
		return &problem{http.StatusBadRequest, err.Error()}
	}
	return nil
}

// Handler serves the management API. Its listener must have verified the client's certificate, if there is one.
func (c *Controller) Handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, rt := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			var out any
			by, roles, err := c.caller(r)
			if err == nil && slices.Contains(roles, rt.role) {
				out, err = rt.run(c, r, by)
			} else if err == nil {
				err = c.reject(r.Context(), state.AuditRecord{Actor: by, Action: pattern, Result: "forbidden"}, http.StatusForbidden, "the role "+rt.role+" is required")
			}
			// The server's limit counts from the request. A change that took longer is made, and its author must learn that.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(core.DefaultCallerTimeout))
			var p *problem
			switch {
			case errors.As(err, &p):
				reply(w, p.status, map[string]string{"error": p.text})
			case errors.Is(err, context.DeadlineExceeded):
				c.log.Error("management request failed", "route", pattern, "error", err)
				reply(w, http.StatusGatewayTimeout, map[string]string{"error": "the state did not answer in time; look whether the change was made"})
			case err != nil:
				c.log.Error("management request failed", "route", pattern, "error", err)
				reply(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
			default:
				reply(w, http.StatusOK, out)
			}
		})
	}
	return mux
}

// caller proves who asks and says what they may do.
func (c *Controller) caller(r *http.Request) (by string, roles []string, err error) {
	if by = subject(r); by != "" && r.Header.Get("Authorization") == "" {
		return by, c.roles[by], nil
	}
	if by == "" && c.identity != nil {
		by, err = c.identity.Identify(r)
		if errors.Is(err, core.ErrIdentityUnavailable) {
			return "", nil, &problem{http.StatusServiceUnavailable, err.Error()}
		}
		// Not in the audit: a program with a wrong setting would fill it.
		if roles = c.callers[by]; err == nil && by != "" && len(roles) > 0 {
			return by, roles, nil
		}
	}
	return "", nil, &problem{http.StatusUnauthorized, "one proof is required: a client certificate with one URI SAN or the token of a known caller"}
}

// subject is the one URI SAN of a verified client certificate.
func subject(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 {
		return ""
	}
	return r.TLS.PeerCertificates[0].URIs[0].String()
}

func reply(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		code, raw = http.StatusInternalServerError, []byte(`{"error":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}
