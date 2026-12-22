package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"syscall"
	"time"
)

// Network belongs to the bootstrap: it bounds where any spec can send a request.
type Network struct {
	// AllowedHosts are patterns such as `*.example.com`. Absent means any public host.
	AllowedHosts []string `json:"allowedHosts,omitempty"`
	// AllowPrivate lists address ranges that are reachable although they are not public.
	AllowPrivate []string `json:"allowPrivate,omitempty"`
	// Addresses pins `host:port` to an address instead of asking DNS.
	Addresses map[string]string `json:"addresses,omitempty"`
	// Roots is a PEM file with the CAs for upstreams; the system's when empty.
	Roots string `json:"roots,omitempty"`

	private []netip.Prefix
	roots   *x509.CertPool
}

func (n *Network) provision() error {
	if n.AllowedHosts != nil && len(n.AllowedHosts) == 0 {
		return errors.New("allowedHosts is empty: name the hosts, or leave it out to allow every public one")
	}
	for _, cidr := range n.AllowPrivate {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("allowPrivate: %w", err)
		}
		n.private = append(n.private, p)
	}
	for _, pattern := range n.AllowedHosts {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("allowedHosts: %w", err)
		}
	}
	if n.Roots != "" {
		pem, err := os.ReadFile(n.Roots)
		if err != nil {
			return err
		}
		n.roots = x509.NewCertPool()
		if !n.roots.AppendCertsFromPEM(pem) {
			return errors.New("roots: no certificate in the file")
		}
	}
	return nil
}

// CheckOrigin says whether the bootstrap allows a target at all.
func (n *Network) CheckOrigin(origin string) error {
	u, err := ParseOrigin(origin)
	if err != nil {
		return err
	}
	if len(n.AllowedHosts) == 0 {
		return nil
	}
	for _, pattern := range n.AllowedHosts {
		if ok, _ := path.Match(pattern, u.Hostname()); ok {
			return nil
		}
	}
	return fmt.Errorf("origin %s is not among the hosts the bootstrap allows", origin)
}

// The ranges netip's own predicates leave out: this network, carrier NAT, IETF protocol assignments, documentation,
// benchmarking, reserved, and the IPv6 forms that carry an IPv4 address.
var special = func() (out []netip.Prefix) {
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/23", "2001:db8::/32", "2002::/16",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func (n *Network) allowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range n.private {
		if p.Contains(addr) {
			return true
		}
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range special {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var errAddressRefused = errors.New("address refused")

// dial checks the address the kernel is about to connect to, after DNS has answered.
func (n *Network) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !n.allowed(ap.Addr()) {
			return errAddressRefused
		}
		return nil
	}}
	if pinned, ok := n.Addresses[address]; ok {
		address = pinned
	}
	return d.DialContext(ctx, network, address)
}

// newTransport has no proxy, no compression, HTTP/1.1 only and, with reuse off, a new connection for every request.
// It has no limit of its own for the answer.
func (n *Network) newTransport(reuse bool) *http.Transport {
	return &http.Transport{
		DialContext:            n.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.roots},
		TLSHandshakeTimeout:    10 * time.Second,
		DisableCompression:     true,
		DisableKeepAlives:      !reuse,
		MaxIdleConnsPerHost:    16,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
}
