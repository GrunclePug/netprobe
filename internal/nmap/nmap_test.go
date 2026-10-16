package nmap

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const sampleXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV 192.0.2.0/24">
<taskbegin task="SYN Stealth Scan" time="1"/>
<taskprogress task="SYN Stealth Scan" time="2" percent="42.50" remaining="12" etc="14"/>
<hosthint><status state="up"/><address addr="192.0.2.9" addrtype="ipv4"/></hosthint>
<host><status state="up" reason="arp-response"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Acme"/>
<hostnames><hostname name="printer.example" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.6" extrainfo="protocol 2.0"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="http" tunnel="ssl"/>
<script id="http-title" output="Login"/></port>
<port protocol="tcp" portid="25"><state state="filtered" reason="no-response"/><service name="smtp"/></port>
</ports>
<os><osmatch name="Linux 5.X" accuracy="96"/></os>
<times srtt="1500" rttvar="100" to="100000"/>
</host>
<host><status state="down" reason="no-response"/><address addr="192.0.2.11" addrtype="ipv4"/></host>
<runstats><finished time="3" summary="Nmap done: 256 IP addresses (1 host up) scanned in 3.00 seconds" exit="success"/><hosts up="1" down="255" total="256"/></runstats>
</nmaprun>
`

func profile(t *testing.T, id string) Profile {
	t.Helper()
	p, ok := ProfileByID(id)
	if !ok {
		t.Fatalf("no profile %q", id)
	}
	return p
}

func TestProfileIDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Profiles() {
		if p.ID == "" || seen[p.ID] {
			t.Errorf("profile %q has a missing or duplicate ID", p.Name)
		}
		seen[p.ID] = true
	}
}

func TestNewScan(t *testing.T) {
	quick, discover, all := profile(t, Quick), profile(t, Discover), profile(t, AllTCP)
	tests := []struct {
		name     string
		profile  Profile
		targets  string
		ports    string
		skipPing bool
		want     string
		wantErr  bool
	}{
		{"discover subnet", discover, "10.0.0.0/24", "", false, "nmap -sn -T4 10.0.0.0/24", false},
		{"quick default ports", quick, "10.0.0.5", "", false, "nmap -T4 -F 10.0.0.5", false},
		{"custom ports replace default", quick, "10.0.0.5", "22,80,443", false, "nmap -T4 -p 22,80,443 10.0.0.5", false},
		{"custom range", all, "host.example", "1-1024", false, "nmap -T4 -p 1-1024 host.example", false},
		{"protocol prefixed ports", quick, "10.0.0.5", "T:22,U:53", false, "nmap -T4 -p T:22,U:53 10.0.0.5", false},
		{"multiple targets", quick, " 10.0.0.1-50  10.0.1.7 ", "", false, "nmap -T4 -F 10.0.0.1-50 10.0.1.7", false},
		{"ipv6 adds -6", quick, "fe80::1%eth0", "", false, "nmap -T4 -6 -F fe80::1%eth0", false},
		{"skip ping", quick, "10.0.0.5", "", true, "nmap -T4 -Pn -F 10.0.0.5", false},
		{"skip ping on discovery", discover, "10.0.0.0/24", "", true, "", true},
		{"empty target", quick, "  ", "", false, "", true},
		{"flag injection", quick, "-iL /etc/passwd", "", false, "", true},
		{"shell metacharacters", quick, "10.0.0.1;reboot", "", false, "", true},
		{"mixed families", quick, "10.0.0.1 ::1", "", false, "", true},
		{"ports on discovery", discover, "10.0.0.0/24", "22", false, "", true},
		{"bad ports", quick, "10.0.0.1", "22,-oN x", false, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewScan(tt.profile, tt.targets, tt.ports, tt.skipPing)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NewScan() = %q, want error", s.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("NewScan() error: %v", err)
			}
			if got := s.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDecode(t *testing.T) {
	var events []Event
	fin, err := decode(strings.NewReader(sampleXML), func(ev Event) bool {
		events = append(events, ev)
		return true
	})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(fin.Summary, "1 host up") || !fin.HasHosts || fin.Up != 1 || fin.Down != 255 {
		t.Errorf("finished = %+v", fin)
	}
	if len(events) != 3 {
		t.Fatalf("got %d events, want 3: %#v", len(events), events)
	}
	if p, ok := events[1].(Progress); !ok || p.Percent != 42.5 || p.Remaining != 12*time.Second || p.Task != "SYN Stealth Scan" {
		t.Errorf("progress event = %#v", events[1])
	}
	hf, ok := events[2].(HostFound)
	if !ok {
		t.Fatalf("event 2 = %#v, want HostFound", events[2])
	}
	h := hf.Host
	mac, vendor := h.MAC()
	if h.IP() != "192.0.2.10" || mac != "00:11:22:33:44:55" || vendor != "Acme" || h.Hostname() != "printer.example" {
		t.Errorf("host = %s %s %s %s", h.IP(), mac, vendor, h.Hostname())
	}
	open := h.OpenPorts()
	if len(open) != 2 {
		t.Fatalf("open ports = %d, want 2", len(open))
	}
	if got := open[0].VersionInfo(); got != "OpenSSH 9.6 (protocol 2.0)" {
		t.Errorf("VersionInfo = %q", got)
	}
	if got := open[1].ServiceName(); got != "ssl/http" {
		t.Errorf("ServiceName = %q", got)
	}
	if len(open[1].Scripts) != 1 || open[1].Scripts[0].Output != "Login" {
		t.Errorf("scripts = %#v", open[1].Scripts)
	}
	if h.Latency() != "1.5 ms" || len(h.OSMatches) != 1 {
		t.Errorf("latency %q, os %#v", h.Latency(), h.OSMatches)
	}
}

func TestDecodeStops(t *testing.T) {
	n := 0
	if _, err := decode(strings.NewReader(sampleXML), func(Event) bool { n++; return false }); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("emit called %d times after returning false, want 1", n)
	}
}

// fakeNmap writes a shell script that stands in for nmap.
func fakeNmap(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nmap")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func collect(t *testing.T, ch <-chan Event) (hosts []string, done Done) {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				return hosts, done
			}
			switch ev := ev.(type) {
			case HostFound:
				hosts = append(hosts, ev.Host.IP())
			case Done:
				done = ev
			}
		case <-timeout:
			t.Fatal("scan did not finish")
		}
	}
}

func TestRunnerStart(t *testing.T) {
	dir := t.TempDir()
	xmlFile := filepath.Join(dir, "out.xml")
	if err := os.WriteFile(xmlFile, []byte(sampleXML), 0o644); err != nil {
		t.Fatal(err)
	}
	argsFile := filepath.Join(dir, "args")
	bin := fakeNmap(t, `echo "$@" > `+argsFile+"\ncat "+xmlFile+"\n")

	s, err := NewScan(profile(t, Quick), "192.0.2.0/24", "", false)
	if err != nil {
		t.Fatal(err)
	}
	// env stands in for a wrapper such as sudo: it runs the rest of argv.
	ch, err := Runner{Bin: bin, Wrap: []string{"env"}}.Start(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	hosts, done := collect(t, ch)
	if done.Err != nil {
		t.Fatalf("done.Err = %v", done.Err)
	}
	if !slices.Equal(hosts, []string{"192.0.2.10"}) {
		t.Errorf("hosts = %v", hosts)
	}
	args, _ := os.ReadFile(argsFile)
	if got, want := strings.TrimSpace(string(args)), "-T4 -F 192.0.2.0/24 -oX - --stats-every 2s --noninteractive"; got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
}

func TestRunnerError(t *testing.T) {
	bin := fakeNmap(t, "echo 'You requested a scan type which requires root privileges.' >&2\necho 'QUITTING!' >&2\nexit 1\n")
	s, _ := NewScan(profile(t, UDP), "192.0.2.1", "", false)
	ch, err := Runner{Bin: bin}.Start(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	_, done := collect(t, ch)
	if done.Err == nil || !strings.Contains(done.Err.Error(), "requires root privileges") {
		t.Errorf("done.Err = %v", done.Err)
	}
}

func TestRunnerWarnings(t *testing.T) {
	noTargets := `<nmaprun><runstats><finished summary="0 IP addresses (0 hosts up)" exit="success"/><hosts up="0" down="0" total="0"/></runstats></nmaprun>`
	oneDown := `<nmaprun><runstats><finished summary="1 IP address (0 hosts up)" exit="success"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>`
	tests := []struct {
		name     string
		xml      string
		stderr   string
		wantErr  string
		warnings int
	}{
		{"unresolved host is an error", noTargets, "Failed to resolve \"nope.invalid\".\nWARNING: No targets were specified, so 0 hosts scanned.\n", "Failed to resolve", 2},
		{"host down is not an error", oneDown, "", "", 0},
		{"warnings kept on success", oneDown, "Warning: giving up on port\n", "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin := fakeNmap(t, "printf '%s' '"+tt.stderr+"' >&2\necho '"+tt.xml+"'\n")
			s, _ := NewScan(profile(t, Quick), "192.0.2.1", "", false)
			ch, err := Runner{Bin: bin}.Start(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			_, done := collect(t, ch)
			if tt.wantErr == "" && done.Err != nil || tt.wantErr != "" && (done.Err == nil || !strings.Contains(done.Err.Error(), tt.wantErr)) {
				t.Errorf("Err = %v, want %q", done.Err, tt.wantErr)
			}
			if len(done.Warnings) != tt.warnings {
				t.Errorf("Warnings = %q, want %d", done.Warnings, tt.warnings)
			}
		})
	}
}

func TestRunnerCancel(t *testing.T) {
	bin := fakeNmap(t, "echo '<nmaprun>'\nexec sleep 30\n")
	s, _ := NewScan(profile(t, Quick), "192.0.2.1", "", false)
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := Runner{Bin: bin}.Start(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	cancel()
	collect(t, ch)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("cancel took %v", d)
	}
}
