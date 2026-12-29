// Package clientcert proves Posel to a vendor by a client certificate in the TLS handshake.
package clientcert

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"sync"

	"github.com/contember/posel/core"
)

func init() { core.Register("auth.client_certificate", func() any { return new(Certificate) }) }

type Certificate struct {
	// Certificate and Key are references to secrets in PEM, the certificate first in its chain.
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	// Renegotiation is for a vendor that asks for the certificate only after it has read the request, which TLS 1.2 allows.
	Renegotiation bool `json:"renegotiation,omitempty"`

	certificate, key *core.Secret

	mu   sync.Mutex
	from []string
	pair *tls.Certificate
}

func (c *Certificate) Provision(ctx *core.Context) (err error) {
	if c.certificate, err = ctx.Secret(c.Certificate); err != nil {
		return err
	}
	c.key, err = ctx.Secret(c.Key)
	return err
}

func (c *Certificate) Owns() []string { return nil }

// Apply makes the pair ready, so a call without a usable one ends before anything is sent.
func (c *Certificate) Apply(ctx context.Context, call *core.Call) error {
	// Held over the read too, or a call that read before a change could put the old pair back after another took the new one.
	c.mu.Lock()
	defer c.mu.Unlock()
	values, _, err := core.GetTogether(ctx, c.certificate, c.key)
	if err != nil {
		return err
	}
	if slices.Equal(values, c.from) {
		return nil
	}
	pair, err := tls.X509KeyPair([]byte(values[0]), []byte(values[1]))
	if err != nil {
		// The library's text may quote the key.
		return errors.New("the client certificate and its key are not a pair")
	}
	c.from, c.pair = values, &pair
	return nil
}

func (c *Certificate) ConfigureTLS(config *tls.Config) {
	if c.Renegotiation {
		config.Renegotiation = tls.RenegotiateOnceAsClient
	}
	// Go's own choice would send none when the vendor does not name the certificate's issuer, and the call would go on.
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pair == nil {
			return nil, errors.New("no client certificate")
		}
		return c.pair, nil
	}
}

var (
	_ core.Auth        = (*Certificate)(nil)
	_ core.Provisioner = (*Certificate)(nil)
	_ core.TLSAuth     = (*Certificate)(nil)
)
