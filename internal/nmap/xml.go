package nmap

import (
	"strconv"
	"strings"
)

// Host is a scanned host from nmap's XML output.
type Host struct {
	Status struct {
		State  string `xml:"state,attr"`
		Reason string `xml:"reason,attr"`
	} `xml:"status"`
	Addresses []Address  `xml:"address"`
	Hostnames []Hostname `xml:"hostnames>hostname"`
	Ports     []Port     `xml:"ports>port"`
	OSMatches []OSMatch  `xml:"os>osmatch"`
	Scripts   []Script   `xml:"hostscript>script"`
	Distance  struct {
		Value int `xml:"value,attr"`
	} `xml:"distance"`
	Times struct {
		SRTT string `xml:"srtt,attr"`
	} `xml:"times"`
}

// Address is an IP or MAC address.
type Address struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr"`
}

// Hostname is a resolved host name.
type Hostname struct {
	Name string `xml:"name,attr"`
}

// Port is a scanned port.
type Port struct {
	Protocol string `xml:"protocol,attr"`
	ID       int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name      string `xml:"name,attr"`
		Product   string `xml:"product,attr"`
		Version   string `xml:"version,attr"`
		ExtraInfo string `xml:"extrainfo,attr"`
		Tunnel    string `xml:"tunnel,attr"`
	} `xml:"service"`
	Scripts []Script `xml:"script"`
}

// OSMatch is one OS detection guess.
type OSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy int    `xml:"accuracy,attr"`
}

// Script is the output of an NSE script.
type Script struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// IP returns the host's IPv4 or IPv6 address.
func (h Host) IP() string {
	for _, a := range h.Addresses {
		if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
			return a.Addr
		}
	}
	return ""
}

// MAC returns the host's MAC address and vendor, if nmap found them.
func (h Host) MAC() (mac, vendor string) {
	for _, a := range h.Addresses {
		if a.AddrType == "mac" {
			return a.Addr, a.Vendor
		}
	}
	return "", ""
}

// Hostname returns the first resolved host name.
func (h Host) Hostname() string {
	if len(h.Hostnames) == 0 {
		return ""
	}
	return h.Hostnames[0].Name
}

// OpenPorts returns the ports in the open state.
func (h Host) OpenPorts() []Port {
	var open []Port
	for _, p := range h.Ports {
		if p.State.State == "open" {
			open = append(open, p)
		}
	}
	return open
}

// Latency returns the smoothed round-trip time in milliseconds, or "".
func (h Host) Latency() string {
	us, err := strconv.Atoi(h.Times.SRTT)
	if err != nil {
		return ""
	}
	return strconv.FormatFloat(float64(us)/1000, 'f', 1, 64) + " ms"
}

// Label returns the port as "22/tcp".
func (p Port) Label() string {
	return strconv.Itoa(p.ID) + "/" + p.Protocol
}

// ServiceName returns the service name, prefixed by its tunnel (e.g. "ssl/http").
func (p Port) ServiceName() string {
	if p.Service.Tunnel != "" && p.Service.Name != "" {
		return p.Service.Tunnel + "/" + p.Service.Name
	}
	return p.Service.Name
}

// VersionInfo returns the detected product, version, and extra info.
func (p Port) VersionInfo() string {
	var parts []string
	for _, s := range []string{p.Service.Product, p.Service.Version} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if p.Service.ExtraInfo != "" {
		parts = append(parts, "("+p.Service.ExtraInfo+")")
	}
	return strings.Join(parts, " ")
}
