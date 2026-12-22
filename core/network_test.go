package core

import (
	"net/netip"
	"testing"
)

// Only public addresses are reachable, unless the operator says otherwise.
func TestRefusedAddresses(t *testing.T) {
	n := &Network{AllowPrivate: []string{"10.1.0.0/16"}}
	if err := n.provision(); err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "10.1.2.3": true, "::ffff:10.1.2.3": true,
		"10.2.0.1": false, "192.168.1.1": false, "172.16.0.1": false, "127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false,
		"fd00:ec2::254": false, "0.0.0.0": false, "0.1.2.3": false, "100.64.0.1": false, "192.0.0.1": false, "192.0.2.1": false, "198.18.0.1": false,
		"198.51.100.1": false, "203.0.113.1": false, "224.0.0.1": false, "240.0.0.1": false, "255.255.255.255": false, "::": false, "ff02::1": false,
		"64:ff9b::a9fe:a9fe": false, "64:ff9b:1::1": false, "2001::1": false, "2001:db8::1": false, "2002:a9fe:a9fe::1": false, "::ffff:127.0.0.1": false,
	} {
		if got := n.allowed(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}
