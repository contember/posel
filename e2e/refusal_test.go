package e2e

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type loggedCall struct {
	Call, Grant, Result, Reason string
	RefusedBy                   []string
}

// logged finds the one line about a call.
func (p *posel) logged(t *testing.T, id string) (out loggedCall) {
	t.Helper()
	eventually(t, "the call is in the log", func() bool {
		for line := range strings.SplitSeq(p.log.String(), "\n") {
			var c loggedCall
			if strings.Contains(line, `"msg":"call"`) && json.Unmarshal([]byte(line), &c) == nil && c.Call == id {
				out = c
				return true
			}
		}
		return false
	})
	return out
}

// Grants that share an address are told apart by the body. A call refused by its body has none, so its line must not name
// one that had nothing to do with it, whatever the order of the names.
func TestLogOfRefusedOperation(t *testing.T) {
	w := newWorld(t)
	v, _ := w.gateway()
	spec := w.cardSpec("")
	other := strings.Replace(spec[strings.Index(spec, "  refund:"):strings.Index(spec, "  lookup:")], "  refund:", "  refund-other:", 1)
	spec += strings.Replace(other, "MERCHANT-A", "MERCHANT-B", 1)
	p := w.start(options{spec: spec})
	for name, c := range map[string]struct {
		body, reason string
		refusedBy    []string
	}{
		"refund over the limit":  {refundXML(message(2), "100001"), "field-refused", []string{"refund", "refund-other"}},
		"lookup of another bank": {strings.Replace(lookupXML(message(1)), ">0100<", ">0200<", 1), "field-refused", []string{"lookup"}},
		"unknown operation":      {strings.ReplaceAll(refundXML(message(3), "1"), "processRefund", "processCapture"), "body-unreadable", nil},
		"no XML":                 {"<", "body-unreadable", nil},
	} {
		a := p.soap(c.body)
		if a.result != "refused" || a.reason != c.reason {
			t.Errorf("%s: %s", name, a)
		}
		got := p.logged(t, a.header.Get("X-Posel-Call"))
		if got.Grant != "" || got.Reason != c.reason || !slices.Equal(got.RefusedBy, c.refusedBy) {
			t.Errorf("%s: the log says %+v", name, got)
		}
	}
	v.expect(t, 0)
	if got := p.logged(t, p.soap(lookupXML(message(4))).header.Get("X-Posel-Call")); got.Grant != "lookup" || got.RefusedBy != nil {
		t.Errorf("an allowed call: the log says %+v", got)
	}

	// The operation is known, but no grant allows it.
	p = w.start(options{name: "refunds-only", spec: w.cardSpec("")[:strings.Index(w.cardSpec(""), "  lookup:")]})
	a := p.soap(lookupXML(message(5)))
	a.refused(t, "operation-refused")
	if got := p.logged(t, a.header.Get("X-Posel-Call")); got.Grant != "" || got.RefusedBy != nil {
		t.Errorf("an operation without a grant: the log says %+v", got)
	}
}
