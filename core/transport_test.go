package core

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestClassifyARefusedCertificate(t *testing.T) {
	const unknownAuthority, badRecord = 48, 20
	remote := func(alert tls.AlertError) error { return &net.OpError{Op: "remote error", Err: alert} }
	for name, c := range map[string]struct {
		presents, connected bool
		err                 error
		result              Result
		reason              string
	}{
		"before the request":        {true, false, remote(unknownAuthority), NotSent, "client-certificate"},
		"after the request":         {true, true, remote(unknownAuthority), MaybeSent, "client-certificate"},
		"another alert":             {true, true, remote(badRecord), MaybeSent, "connection"},
		"Posel's own alert":         {true, false, &net.OpError{Op: "local error", Err: tls.AlertError(unknownAuthority)}, NotSent, "connection"},
		"no certificate to present": {false, false, remote(unknownAuthority), NotSent, "connection"},
	} {
		t.Run(name, func(t *testing.T) {
			failure := (&transport{presents: c.presents}).classify(t.Context(), c.err, c.connected)
			if failure.Result != c.result || failure.Reason != c.reason {
				t.Errorf("got %s %s; want %s %s", failure.Result, failure.Reason, c.result, c.reason)
			}
		})
	}
}
