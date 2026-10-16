package netif

import (
	"net/netip"
	"testing"
)

func TestHosts(t *testing.T) {
	tests := []struct {
		prefix string
		want   int
	}{
		{"10.0.0.0/24", 254},
		{"10.0.0.0/23", 510},
		{"10.0.0.0/30", 2},
		{"10.0.0.0/31", 2},
		{"10.0.0.1/32", 1},
	}
	for _, tt := range tests {
		s := Subnet{Prefix: netip.MustParsePrefix(tt.prefix)}
		if got := s.Hosts(); got != tt.want {
			t.Errorf("%s: Hosts() = %d, want %d", tt.prefix, got, tt.want)
		}
	}
}

func TestVirtual(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"eth0", false},
		{"wlan0", false},
		{"enp3s0", false},
		{"docker0", true},
		{"br-1a2b3c", true},
		{"veth12ab", true},
		{"tailscale0", true},
	}
	for _, tt := range tests {
		if got := virtual(tt.name); got != tt.want {
			t.Errorf("virtual(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
