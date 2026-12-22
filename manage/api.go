package manage

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"

	"github.com/contember/posel/core"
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

type explained struct {
	Allowed bool `json:"allowed"`
	core.Verdict
}

type route struct {
	role string
	run  func(c *Controller, r *http.Request, by string) (any, error)
}

var routes = map[string]route{
	"GET /v1/spec": {Viewer, func(c *Controller, _ *http.Request, _ string) (any, error) {
		active, err := c.store.Active()
		if err != nil {
			return nil, err
		}
		r, err := c.store.Revision(active)
		if r == nil && err == nil {
			return nil, &problem{http.StatusNotFound, "nothing applied yet"}
		}
		return r, err
	}},
	"GET /v1/status":      {Viewer, func(c *Controller, _ *http.Request, _ string) (any, error) { return c.status() }},
	"GET /v1/revisions":   {Viewer, func(c *Controller, _ *http.Request, _ string) (any, error) { return c.store.Revisions() }},
	"GET /v1/suspensions": {Viewer, func(c *Controller, _ *http.Request, _ string) (any, error) { return c.store.Suspensions() }},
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
		_, err := c.readSpec(r)
		return map[string]bool{"valid": err == nil}, err
	}},
	"POST /v1/plan": {Deployer, func(c *Controller, r *http.Request, _ string) (any, error) {
		spec, err := c.readSpec(r)
		if err != nil {
			return nil, err
		}
		active, current, err := c.store.Current()
		if err != nil {
			return nil, err
		}
		changes := Diff(current, spec)
		missing, err := c.app.Unreadable(r.Context(), spec)
		if err != nil {
			return nil, err
		}
		out := applied{Revision: active, Unchanged: len(changes) == 0, Changes: changes}
		for _, ref := range missing {
			out.Changes = append(out.Changes, "! secret "+ref+" cannot be read")
		}
		return out, nil
	}},
	"POST /v1/apply": {Deployer, func(c *Controller, r *http.Request, by string) (any, error) {
		var q applyRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil {
			return nil, &problem{http.StatusBadRequest, "ifRevision is required"}
		}
		spec, err := core.ParseSpec([]byte(q.Spec))
		if err != nil {
			return nil, &problem{http.StatusUnprocessableEntity, err.Error()}
		}
		return c.apply(spec, *q.IfRevision, by, 0)
	}},
	"POST /v1/rollback": {Deployer, func(c *Controller, r *http.Request, by string) (any, error) {
		var q rollbackRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		if q.IfRevision == nil || q.To < 1 {
			return nil, &problem{http.StatusBadRequest, "to and ifRevision are required"}
		}
		spec, err := c.store.SpecOf(q.To)
		if err != nil {
			return nil, &problem{http.StatusNotFound, err.Error()}
		}
		return c.apply(spec, *q.IfRevision, by, q.To)
	}},
	"POST /v1/suspensions": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		var q suspendRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		return c.suspend(q, by)
	}},
	"DELETE /v1/suspensions/{id}": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		return map[string]bool{"resumed": true}, c.resume(r.PathValue("id"), by)
	}},
	"POST /v1/refresh": {Operator, func(c *Controller, r *http.Request, by string) (any, error) {
		var q refreshRequest
		if err := readJSON(r, &q); err != nil {
			return nil, err
		}
		out, err := c.app.RefreshUpstream(r.Context(), q.Upstream)
		if err != nil {
			return nil, &problem{http.StatusNotFound, err.Error()}
		}
		return out, c.store.Audit(AuditRecord{Actor: by, Action: "refresh", Target: "upstream/" + q.Upstream, Result: "ok"})
	}},
	"GET /v1/audit": {Auditor, func(c *Controller, _ *http.Request, _ string) (any, error) { return c.store.AuditLog() }},
}

func (c *Controller) readSpec(r *http.Request) (*core.Spec, error) {
	var q planRequest
	if err := readJSON(r, &q); err != nil {
		return nil, err
	}
	spec, err := core.ParseSpec([]byte(q.Spec))
	if err == nil {
		err = c.app.Check(spec)
	}
	if err != nil {
		return nil, &problem{http.StatusUnprocessableEntity, err.Error()}
	}
	return spec, nil
}

func readJSON(r *http.Request, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err == nil {
		err = core.DecodeJSON(raw, v)
	}
	if err != nil {
		return &problem{http.StatusBadRequest, err.Error()}
	}
	return nil
}

// Handler serves the management API. Its listener must have verified the client's certificate.
func (c *Controller) Handler() http.Handler {
	mux := http.NewServeMux()
	for pattern, rt := range routes {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			by := subject(r)
			if by == "" {
				reply(w, http.StatusUnauthorized, map[string]string{"error": "a client certificate with one URI SAN is required"})
				return
			}
			if !slices.Contains(c.roles[by], rt.role) {
				if err := c.store.Audit(AuditRecord{Actor: by, Action: pattern, Result: "forbidden"}); err != nil {
					c.log.Error("a refusal is not in the audit", "actor", by, "route", pattern, "error", err)
				}
				reply(w, http.StatusForbidden, map[string]string{"error": "the role " + rt.role + " is required"})
				return
			}
			out, err := rt.run(c, r, by)
			var p *problem
			switch {
			case errors.As(err, &p):
				reply(w, p.status, map[string]string{"error": p.text})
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
