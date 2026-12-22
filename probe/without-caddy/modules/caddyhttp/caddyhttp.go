// Package caddyhttp stands in for Caddy's HTTP servers and its reverse_proxy.
package caddyhttp

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httputil"
	"os"
	"time"

	"github.com/caddyserver/caddy/v2"
)

type (
	Handler interface {
		ServeHTTP(http.ResponseWriter, *http.Request) error
	}
	MiddlewareHandler interface {
		ServeHTTP(http.ResponseWriter, *http.Request, Handler) error
	}
	HandlerError struct{ Err error }
)

func (e HandlerError) Error() string { return e.Err.Error() }

func init() { caddy.RegisterModule(ReverseProxy{}) }

// ReverseProxy is httputil's, with the transport as a module.
type ReverseProxy struct {
	Transport map[string]json.RawMessage `json:"transport"`
	Upstreams []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	proxy *httputil.ReverseProxy
}

func (ReverseProxy) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.reverse_proxy", New: func() caddy.Module { return new(ReverseProxy) }}
}

type failureKey struct{}

func (p *ReverseProxy) Provision(ctx caddy.Context) error {
	var name string
	if err := json.Unmarshal(p.Transport["protocol"], &name); err != nil {
		return err
	}
	delete(p.Transport, "protocol")
	raw, err := json.Marshal(p.Transport)
	if err != nil {
		return err
	}
	m, err := ctx.LoadModuleByID("http.reverse_proxy.transport."+name, raw)
	if err != nil {
		return err
	}
	p.proxy = &httputil.ReverseProxy{
		Rewrite:       func(*httputil.ProxyRequest) {},
		Transport:     m.(http.RoundTripper),
		FlushInterval: -1,
		ErrorLog:      log.New(discard{}, "", 0), // it would print the URL
		ErrorHandler:  func(w http.ResponseWriter, _ *http.Request, err error) { w.(*failing).err = err },
	}
	return nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

type failing struct {
	http.ResponseWriter
	err error
}

func (f *failing) Unwrap() http.ResponseWriter { return f.ResponseWriter }

func (p *ReverseProxy) ServeHTTP(w http.ResponseWriter, r *http.Request, _ Handler) error {
	f := &failing{ResponseWriter: w}
	p.proxy.ServeHTTP(f, r)
	if f.err != nil {
		return HandlerError{f.err}
	}
	return nil
}

// Server is one listener of the configuration Posel's adapter writes.
type Server struct {
	Listen            []string        `json:"listen"`
	Protocols         []string        `json:"protocols"`
	AutomaticHTTPS    json.RawMessage `json:"automatic_https"`
	StrictSNI         bool            `json:"strict_sni_host"`
	ReadHeaderTimeout caddy.Duration  `json:"read_header_timeout"`
	IdleTimeout       caddy.Duration  `json:"idle_timeout"`
	MaxHeaderBytes    int             `json:"max_header_bytes"`
	Policies          []struct {
		Selection struct {
			AnyTag []string `json:"any_tag"`
		} `json:"certificate_selection"`
		Client *struct {
			Mode string `json:"mode"`
			CA   struct {
				Provider string   `json:"provider"`
				Files    []string `json:"pem_files"`
			} `json:"ca"`
		} `json:"client_authentication"`
	} `json:"tls_connection_policies"`
	Routes []struct {
		Handle []map[string]json.RawMessage `json:"handle"`
	} `json:"routes"`
}

// Certificate is a pair of files under a name.
type Certificate struct {
	Certificate string   `json:"certificate"`
	Key         string   `json:"key"`
	Tags        []string `json:"tags"`
}

// Build turns the configuration into a server.
func (s *Server) Build(ctx caddy.Context, certificates []Certificate) (*http.Server, error) {
	policy := s.Policies[0]
	config := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	for _, c := range certificates {
		if c.Tags[0] == policy.Selection.AnyTag[0] {
			pair, err := tls.LoadX509KeyPair(c.Certificate, c.Key)
			if err != nil {
				return nil, err
			}
			config.Certificates = append(config.Certificates, pair)
		}
	}
	if c := policy.Client; c != nil {
		config.ClientCAs = x509.NewCertPool()
		for _, f := range c.CA.Files {
			pem, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if !config.ClientCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New(f + ": no certificate")
			}
		}
		config.ClientAuth = tls.VerifyClientCertIfGiven
		if c.Mode == "require_and_verify" {
			config.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	handle := s.Routes[0].Handle[0]
	var name string
	if err := json.Unmarshal(handle["handler"], &name); err != nil {
		return nil, err
	}
	m, err := ctx.LoadModuleByID("http.handlers."+name, nil)
	if err != nil {
		return nil, err
	}
	h := m.(MiddlewareHandler)
	return &http.Server{
		Addr: s.Listen[0], TLSConfig: config, MaxHeaderBytes: s.MaxHeaderBytes,
		ReadHeaderTimeout: time.Duration(s.ReadHeaderTimeout), IdleTimeout: time.Duration(s.IdleTimeout),
		ErrorLog: log.New(discard{}, "", 0),
		Handler:  http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = h.ServeHTTP(w, r, nil) }),
	}, nil
}
