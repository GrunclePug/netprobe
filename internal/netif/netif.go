// Package netif lists the IPv4 networks this machine is attached to.
package netif

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Subnet is an IPv4 network on one of the machine's interfaces.
type Subnet struct {
	Iface  string
	Prefix netip.Prefix
}

// Hosts returns the number of usable host addresses in the subnet.
func (s Subnet) Hosts() int {
	bits := 32 - s.Prefix.Bits()
	if bits <= 1 {
		return 1 << bits
	}
	return 1<<bits - 2
}

// Local returns the IPv4 subnets of all interfaces that are up, excluding
// loopback. Physical networks come first and virtual ones, such as Docker
// bridges, last.
func Local() ([]Subnet, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var physical, virt []Subnet
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", ifc.Name, err)
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			addr, _ := netip.AddrFromSlice(ipn.IP.To4())
			bits, _ := ipn.Mask.Size()
			s := Subnet{Iface: ifc.Name, Prefix: netip.PrefixFrom(addr, bits).Masked()}
			if virtual(ifc.Name) {
				virt = append(virt, s)
			} else {
				physical = append(physical, s)
			}
		}
	}
	return append(physical, virt...), nil
}

// virtual reports whether an interface name looks like a container, VM,
// or VPN bridge rather than a physical network.
func virtual(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "podman", "cni", "flannel", "tailscale", "zt"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
