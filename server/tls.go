package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/contember/posel/core"
)

// certificate keeps a listener's TLS settings current: every handshake uses the latest material that is whole.
type certificate struct {
	pair []*core.Secret
	// ca is nil on the listener for applications.
	ca *core.Secret
	// certified: a client without a certificate is not let in.
	certified bool
	log       *slog.Logger

	mu     sync.Mutex
	tried  []string // the last material seen, good or bad
	config *tls.Config
}

// clients says who may open a connection.
type clients struct {
	// ca refers to the CA of their certificates.
	ca string
	// certified: one without a certificate is not let in.
	certified bool
}

const materialTimeout = 10 * time.Second

func newCertificate(secrets *core.Secrets, pair KeyPair, who *clients, log *slog.Logger) (*certificate, error) {
	c := &certificate{log: log}
	for _, ref := range []string{pair.Certificate, pair.Key} {
		s, err := secrets.Open(ref)
		if err != nil {
			c.close()
			return nil, err
		}
		c.pair = append(c.pair, s)
	}
	if who != nil {
		var err error
		c.certified = who.certified
		if c.ca, err = secrets.Open(who.ca); err != nil {
			c.close()
			return nil, err
		}
	}
	return c, nil
}

func (c *certificate) close() {
	for _, s := range c.pair {
		s.Close()
	}
	if c.ca != nil {
		c.ca.Close()
	}
}

// load reads the pair and keeps the last good one when the new one is missing or does not fit together, as in the
// middle of a change of two secrets. An outage of the store must not take the listener down with it.
func (c *certificate) load(ctx context.Context) (*tls.Config, error) {
	ctx, cancel := context.WithTimeout(ctx, materialTimeout)
	defer cancel()
	// Read under the lock: of two handshakes at once, the one with the older pair must not come last.
	c.mu.Lock()
	defer c.mu.Unlock()
	values, _, err := core.GetTogether(ctx, c.pair...)
	if err == nil && !slices.Equal(values, c.tried) {
		var pair tls.Certificate
		if pair, err = tls.X509KeyPair([]byte(values[0]), []byte(values[1])); err == nil {
			c.config = &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{pair},
				NextProtos:   []string{"http/1.1"},
				// A resumed session would skip the check of a client's certificate against the current CA.
				SessionTicketsDisabled: true,
			}
			c.log.Info("server certificate loaded", "serial", pair.Leaf.SerialNumber.String(), "expires", pair.Leaf.NotAfter)
		} else {
			// The library's text may quote the key.
			err = errors.New("the certificate and the key are not a pair")
			c.log.Error("the new server certificate is not usable; the last one stays", "error", err)
		}
		c.tried = values
	}
	if c.config == nil {
		return nil, fmt.Errorf("no server certificate: %w", err)
	}
	return c.config, nil
}

// handshake is tls.Config.GetConfigForClient.
func (c *certificate) handshake(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	config, err := c.load(hello.Context())
	if err != nil || c.ca == nil {
		return config, err
	}
	// Unlike our own certificate, the CA decides who gets in, so there is no last good one.
	pem, _, err := c.ca.Get(hello.Context())
	if err != nil {
		return nil, err
	}
	config = config.Clone()
	config.ClientAuth, config.ClientCAs = tls.RequireAndVerifyClientCert, x509.NewCertPool()
	if !c.certified {
		config.ClientAuth = tls.VerifyClientCertIfGiven
	}
	if !config.ClientCAs.AppendCertsFromPEM([]byte(pem)) {
		return nil, errors.New("no client CA")
	}
	return config, nil
}
