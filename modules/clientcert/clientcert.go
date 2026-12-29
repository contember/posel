// Package clientcert proves Posel to a vendor by a client certificate in the TLS handshake.
package clientcert

import (
	"context"
	"crypto/tls"
	"errors"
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

	mu      sync.Mutex
	version int
	pair    *tls.Certificate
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
	values, version, err := core.GetTogether(ctx, c.certificate, c.key)
	if err != nil {
		return err
	}
	return c.take(values[0], values[1], version)
}

func (c *Certificate) take(certificate, key string, version int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// A call that read the secret before a change must not put the old pair back.
	if version <= c.version {
		return nil
	}
	pair, err := tls.X509KeyPair([]byte(certificate), []byte(key))
	if err != nil {
		// The library's text may quote the key.
		return errors.New("the client certificate and its key are not a pair")
	}
	c.version, c.pair = version, &pair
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
