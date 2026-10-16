// Package nmap builds nmap command lines, runs nmap, and parses its XML output.
package nmap

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Profile is a predefined set of nmap flags.
type Profile struct {
	// ID is a stable name for the profile, such as "quick".
	ID   string
	Name string
	Desc string
	// Args are the scan flags.
	Args []string
	// PortArgs select the default ports. A custom port list replaces them.
	PortArgs []string
	// NoPorts marks host discovery profiles, which take no port list.
	NoPorts bool
}

// Profile IDs.
const (
	Discover = "discover"
	Quick    = "quick"
	Standard = "standard"
	AllTCP   = "all-tcp"
	Deep     = "deep"
	UDP      = "udp"
)

// profiles lists the scan profiles in menu order. The first is the default.
var profiles = []Profile{
	{
		ID:      Discover,
		Name:    "Discover hosts",
		Desc:    "Find devices on the network: IP, hostname, MAC, vendor",
		Args:    []string{"-sn", "-T4"},
		NoPorts: true,
	},
	{
		ID:       Quick,
		Name:     "Quick ports",
		Desc:     "Top 100 TCP ports",
		Args:     []string{"-T4"},
		PortArgs: []string{"-F"},
	},
	{
		ID:   Standard,
		Name: "Standard",
		Desc: "Top 1000 TCP ports with service versions",
		Args: []string{"-T4", "-sV"},
	},
	{
		ID:       AllTCP,
		Name:     "All TCP ports",
		Desc:     "All 65535 TCP ports (slow on large ranges)",
		Args:     []string{"-T4"},
		PortArgs: []string{"-p-"},
	},
	{
		ID:   Deep,
		Name: "Deep",
		Desc: "OS detection, versions, default scripts, traceroute",
		Args: []string{"-T4", "-A"},
	},
	{
		ID:       UDP,
		Name:     "UDP common",
		Desc:     "Top 50 UDP ports such as DNS, DHCP, SNMP (slow)",
		Args:     []string{"-T4", "-sU"},
		PortArgs: []string{"--top-ports", "50"},
	},
}

// Profiles returns the scan profiles in menu order. The first is the default.
func Profiles() []Profile {
	return slices.Clone(profiles)
}

// ProfileByID returns the profile with the given ID.
func ProfileByID(id string) (Profile, bool) {
	i := slices.IndexFunc(profiles, func(p Profile) bool { return p.ID == id })
	if i < 0 {
		return Profile{}, false
	}
	return profiles[i], true
}

var (
	targetRe = regexp.MustCompile(`^[A-Za-z0-9:*][A-Za-z0-9.:/_,*%-]*$`)
	portsRe  = regexp.MustCompile(`^(?:[TU]:)?\d+(?:-\d+)?(?:,(?:[TU]:)?\d+(?:-\d+)?)*$`)
)

// Scan is a validated scan request.
type Scan struct {
	Profile Profile
	Ports   string
	Targets []string
	IPv6    bool
	// SkipPing treats every target as up (-Pn), for hosts that block ping.
	SkipPing bool
}

// NewScan validates the target and port strings and returns a Scan.
// Targets are separated by whitespace. Ports is optional. skipPing adds
// -Pn and is not allowed for host discovery.
func NewScan(p Profile, targets, ports string, skipPing bool) (Scan, error) {
	s := Scan{Profile: p, Targets: strings.Fields(targets), Ports: strings.TrimSpace(ports), SkipPing: skipPing}
	if len(s.Targets) == 0 {
		return Scan{}, errors.New("enter a target")
	}
	var v4, v6 bool
	for _, t := range s.Targets {
		if !targetRe.MatchString(t) {
			return Scan{}, fmt.Errorf("invalid target %q", t)
		}
		if strings.Contains(t, ":") {
			v6 = true
		} else {
			v4 = true
		}
	}
	if v4 && v6 {
		return Scan{}, errors.New("cannot mix IPv4 and IPv6 targets in one scan")
	}
	s.IPv6 = v6
	if skipPing && p.NoPorts {
		return Scan{}, fmt.Errorf("%s cannot skip ping", p.Name)
	}
	if s.Ports != "" {
		if p.NoPorts {
			return Scan{}, fmt.Errorf("%s does not scan ports", p.Name)
		}
		if !portsRe.MatchString(s.Ports) {
			return Scan{}, fmt.Errorf("invalid port list %q (e.g. 22,80,443 or 1-1024)", s.Ports)
		}
	}
	return s, nil
}

// Args returns the nmap arguments for the scan, as a person would type them.
func (s Scan) Args() []string {
	args := append([]string{}, s.Profile.Args...)
	if s.SkipPing {
		args = append(args, "-Pn")
	}
	if s.IPv6 {
		args = append(args, "-6")
	}
	if s.Ports != "" {
		args = append(args, "-p", s.Ports)
	} else {
		args = append(args, s.Profile.PortArgs...)
	}
	return append(args, s.Targets...)
}

// String returns the equivalent nmap command line.
func (s Scan) String() string {
	return "nmap " + strings.Join(s.Args(), " ")
}
