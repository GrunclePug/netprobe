package ui

import (
	"net/netip"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/netif"
	"github.com/grunclepug/netprobe/internal/nmap"
)

func key(code rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: code} }

func text(s string) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: rune(s[0]), Text: s}
}

// keys sends each rune of s as a separate key press.
func keys(s string) []tea.Msg {
	var msgs []tea.Msg
	for _, r := range s {
		msgs = append(msgs, text(string(r)))
	}
	return msgs
}

func update(t *testing.T, m Model, msgs ...tea.Msg) Model {
	t.Helper()
	for _, msg := range msgs {
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	return m
}

func newModel(t *testing.T, target string) Model {
	t.Helper()
	m := New(Config{
		Runner:  nmap.Runner{Bin: "nmap"},
		Version: "test",
		Subnets: []netif.Subnet{{Iface: "eth0", Prefix: netip.MustParsePrefix("10.0.0.0/24")}},
		Target:  target,
	})
	return update(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})
}

func profile(t *testing.T, id string) nmap.Profile {
	t.Helper()
	p, ok := nmap.ProfileByID(id)
	if !ok {
		t.Fatalf("no profile %q", id)
	}
	return p
}

func host(ip string, ports ...nmap.Port) nmap.Host {
	var h nmap.Host
	h.Status.State = "up"
	h.Addresses = []nmap.Address{{Addr: ip, AddrType: "ipv4"}}
	h.Hostnames = []nmap.Hostname{{Name: "host" + ip[strings.LastIndex(ip, ".")+1:]}}
	h.Ports = ports
	return h
}

func port(id int, service, tunnel, state string) nmap.Port {
	var p nmap.Port
	p.Protocol, p.ID = "tcp", id
	p.Service.Name, p.Service.Tunnel = service, tunnel
	p.State.State = state
	return p
}

// startScan starts a scan from setup without running nmap.
func startScan(t *testing.T, m Model, profileID, target string) Model {
	t.Helper()
	scan, err := nmap.NewScan(profile(t, profileID), target, "", false)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := m.startScan(scanRequest{scan: scan})
	return next.(Model)
}

// finishScan feeds hosts and a Done event to the active results.
func finishScan(t *testing.T, m Model, done nmap.Done, hosts ...nmap.Host) Model {
	t.Helper()
	id := m.activeResults().id
	for _, h := range hosts {
		m = update(t, m, scanEventMsg{id: id, ev: nmap.HostFound{Host: h}})
	}
	return update(t, m, scanEventMsg{id: id, ev: done})
}

// resultsWith returns a model showing a finished discovery scan of ips.
func resultsWith(t *testing.T, ips ...string) Model {
	t.Helper()
	m := startScan(t, newModel(t, ""), nmap.Discover, "10.0.0.0/24")
	var hosts []nmap.Host
	for _, ip := range ips {
		hosts = append(hosts, host(ip))
	}
	return finishScan(t, m, nmap.Done{}, hosts...)
}

// press sends key k and follows the scan request it makes, as the program
// would. Sudo is off in tests, so the request is ready at once.
func press(t *testing.T, m Model, k tea.Msg) Model {
	t.Helper()
	next, cmd := m.Update(k)
	m = next.(Model)
	if cmd == nil {
		t.Fatal("expected a command")
	}
	msg := cmd()
	if _, ok := msg.(scanReadyMsg); !ok {
		t.Fatalf("got %T, want scanReadyMsg", msg)
	}
	return update(t, m, msg)
}

func cursor(m Model) int { return m.activeResults().table.Cursor() }
