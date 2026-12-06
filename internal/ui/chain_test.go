package ui

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

func isEvent[E nmap.Event](msg tea.Msg) bool {
	ev, ok := msg.(scanEventMsg)
	if !ok {
		return false
	}
	_, ok = ev.ev.(E)
	return ok
}

// enter from setup runs the whole chain: the scan request, sudo check,
// nmap start, and every event up to Done, with the spinner ticking while
// the scan runs.
func TestChainScanFromSetup(t *testing.T) {
	f := &fakeScanner{}
	f.script(
		nmap.Progress{Task: "Ping Scan", Percent: 50},
		nmap.HostFound{Host: host("10.0.0.2")},
		nmap.HostFound{Host: host("10.0.0.1")},
		nmap.Done{Summary: "Nmap done at today; 256 IP addresses (2 hosts up) scanned in 2.00 seconds", Down: 254},
	)
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.send(key(tea.KeyEnter))

	if got := f.scans(); len(got) != 1 || got[0].String() != "nmap -sn -T4 10.0.0.0/24" {
		t.Fatalf("scans started = %v", got)
	}
	r := d.m.activeResults()
	if d.m.topPage() != pageResults || r.running || len(r.hosts) != 2 || r.down != 254 {
		t.Fatalf("page=%d running=%v hosts=%d down=%d", d.m.topPage(), r.running, len(r.hosts), r.down)
	}
	if len(d.queue) != 0 || len(d.effects) != 0 || d.ticks != 1 {
		t.Errorf("queue=%d effects=%v ticks=%d", len(d.queue), d.effects, d.ticks)
	}
	checkShows(t, "finished scan", d.view(), "✓ 256 IP addresses (2 hosts up) scanned in 2.00 seconds", "10.0.0.1", "10.0.0.2")
	// Hosts are sorted by address as they arrive.
	if h, _ := r.selected(); h.IP() != "10.0.0.1" {
		t.Errorf("first row = %s", h.IP())
	}
}

// A scan in progress renders its progress, and esc cancels it: the
// runner's context is cancelled, and the Done it then sends is absorbed.
func TestChainCancelRunningScan(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.Progress{Task: "Ping Scan", Percent: 25}, nmap.HostFound{Host: host("10.0.0.5")})
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.deliver(key(tea.KeyEnter))
	d.until(isEvent[nmap.HostFound])

	r := d.m.activeResults()
	if !r.running || len(r.hosts) != 1 || len(d.queue) != 1 {
		t.Fatalf("running=%v hosts=%d queue=%d", r.running, len(r.hosts), len(d.queue))
	}
	checkShows(t, "running scan", d.view(), "Ping Scan", "25%", "1 up", "10.0.0.5", "esc cancel")

	// esc stops nmap, so the queued read of its next event returns.
	d.deliver(key(tea.KeyEscape))
	if !f.canceled(0) {
		t.Fatal("esc did not cancel the scan's context")
	}
	d.drain(nil)
	r = d.m.activeResults()
	if r.running || !r.canceled || len(r.hosts) != 1 || r.err != nil || len(d.queue) != 0 {
		t.Fatalf("after esc: running=%v canceled=%v hosts=%d err=%v queue=%d", r.running, r.canceled, len(r.hosts), r.err, len(d.queue))
	}
	checkShows(t, "canceled scan", d.view(), "■ Canceled", "1 up")
	// The scan is over, so h goes back to setup.
	d.keys("h")
	if d.m.topPage() != pageSetup {
		t.Errorf("h after cancel: page %d", d.m.topPage())
	}
}

// q while a scan runs stops it and quits; Close then finds nmap gone.
func TestChainQuitStopsScan(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.Progress{Task: "Ping Scan"})
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.deliver(key(tea.KeyEnter))
	d.until(isEvent[nmap.Progress])
	d.keys("q")
	if !d.quit || len(d.effects) != 1 {
		t.Fatalf("quit=%v effects=%v", d.quit, d.effects)
	}
	if r := d.m.activeResults(); r.running || !r.canceled || !f.canceled(0) {
		t.Fatalf("scan not stopped: running=%v canceled=%v context canceled=%v", r.running, r.canceled, f.canceled(0))
	}
	d.m.Close()
}

// The chain reports a runner that cannot start, without waiting for
// events.
func TestChainStartError(t *testing.T) {
	f := &fakeScanner{err: errors.New("start nmap: exec: \"nmap\": executable file not found in $PATH")}
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.send(key(tea.KeyEnter))
	r := d.m.activeResults()
	if r.running || r.err == nil || len(d.queue) != 0 {
		t.Fatalf("running=%v err=%v queue=%d", r.running, r.err, len(d.queue))
	}
	checkShows(t, "start error", d.view(), "✗ start nmap: exec")
}

// r reruns the scan through the same chain and compares the two runs.
func TestChainRescan(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.1")}, nmap.HostFound{Host: host("10.0.0.2")}, nmap.Done{})
	f.script(nmap.HostFound{Host: host("10.0.0.2")}, nmap.HostFound{Host: host("10.0.0.3")}, nmap.Done{})
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.send(key(tea.KeyEnter)).keys("r")

	if got := f.scans(); len(got) != 2 || got[0].String() != got[1].String() {
		t.Fatalf("scans = %v", got)
	}
	if len(d.m.stack) != 2 {
		t.Errorf("rescan pushed a screen: stack %d", len(d.m.stack))
	}
	checkShows(t, "rescan", d.view(), "2 up · 1 new · 1 gone", "+  10.0.0.3", "-  10.0.0.1")
}

// Probing a host from the results runs a second scan whose results
// replace the probe's setup screen.
func TestChainProbe(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.7")}, nmap.Done{})
	f.script(nmap.HostFound{Host: host("10.0.0.7", port(22, "ssh", "", "open"))}, nmap.Done{})
	d := newDriver(t, testModel(t, f, "", 80, 24))
	d.send(key(tea.KeyEnter)).keys("p").send(key(tea.KeyEnter))

	if got := f.scans(); len(got) != 2 || got[1].String() != "nmap -T4 -sV 10.0.0.7" {
		t.Fatalf("scans = %v", got)
	}
	if len(d.m.stack) != 3 || d.m.topPage() != pageResults {
		t.Fatalf("stack=%d page=%d", len(d.m.stack), d.m.topPage())
	}
	checkShows(t, "probe results", d.view(), "Standard", "10.0.0.7", "22")
	d.keys("h")
	checkShows(t, "back to the sweep", d.view(), "Discover hosts", "10.0.0.7")
}

// With sudo, expired credentials suspend the UI to ask for the password,
// then the scan starts; a failed password leaves an error and no scan.
func TestChainSudoReauth(t *testing.T) {
	scan, err := nmap.NewScan(profile(t, nmap.Discover), "10.0.0.0/24", "", false)
	if err != nil {
		t.Fatal(err)
	}
	req := scanRequest{scan: scan}
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.1")}, nmap.Done{})
	d := newDriver(t, testModel(t, f, "", 80, 24))

	// The password prompt is a process for the program to run, so it is
	// left as an effect and nothing starts yet.
	d.send(scanReadyMsg{req: req, err: errors.New("sudo: a password is required")})
	if len(d.effects) != 1 || len(f.scans()) != 0 || d.m.topPage() != pageSetup {
		t.Fatalf("effects=%v scans=%d page=%d", d.effects, len(f.scans()), d.m.topPage())
	}

	d.send(sudoAuthMsg{req: req, err: errors.New("exit status 1")})
	if len(f.scans()) != 0 {
		t.Fatal("scan started after a failed password")
	}
	checkShows(t, "sudo failed", d.view(), "sudo authentication failed")

	d.send(sudoAuthMsg{req: req})
	if len(f.scans()) != 1 || len(d.m.activeResults().hosts) != 1 {
		t.Fatalf("scans=%d after sudo", len(f.scans()))
	}
}

// A yank runs the copy command and reports it in the status line.
func TestChainYank(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.1")}, nmap.Done{})
	d := newDriver(t, testModel(t, f, "", 80, 24))
	clip := fakeClipboard(t)
	d.send(key(tea.KeyEnter)).keys("Y")
	got, err := os.ReadFile(clip)
	if err != nil || string(got) != "10.0.0.1" {
		t.Fatalf("clipboard = %q, %v", got, err)
	}
	checkShows(t, "yanked", d.view(), "yanked 10.0.0.1")
}

// Without a clipboard tool, the text goes to the terminal (OSC 52), which
// only the program can write.
func TestChainYankFallback(t *testing.T) {
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.1")}, nmap.Done{})
	d := newDriver(t, testModel(t, f, "", 120, 24))
	d.send(key(tea.KeyEnter)).keys("Y")
	if len(d.effects) != 1 || !strings.Contains(fmt.Sprint(d.effects[0]), "10.0.0.1") {
		t.Fatalf("effects = %v", d.effects)
	}
	checkShows(t, "osc52", d.view(), "yanked 10.0.0.1 via the terminal")
}

// Pasted text goes to the field being edited or the open command line,
// and nowhere in normal mode.
func TestChainPaste(t *testing.T) {
	paste := tea.PasteMsg{Content: "192.168.1.0/24"}

	d := newDriver(t, testModel(t, &fakeScanner{}, "", 80, 24))
	d.send(paste)
	if d.m.setup.insert || d.m.setup.custom.Value() != "" || d.m.setup.onCustom() {
		t.Errorf("normal mode paste: insert=%v value=%q", d.m.setup.insert, d.m.setup.custom.Value())
	}

	d.keys("i").send(paste).send(key(tea.KeyEscape))
	if got := d.m.setup.targetValue(); got != "192.168.1.0/24" {
		t.Errorf("insert mode paste: target %q", got)
	}
	checkShows(t, "pasted target", d.view(), "custom  192.168.1.0/24", "$ nmap -sn -T4 192.168.1.0/24")

	// Ports take a paste the same way.
	d.send(key(tea.KeyTab)).keys("j").send(key(tea.KeyTab)).keys("i").send(tea.PasteMsg{Content: "22,80"}).send(key(tea.KeyEscape))
	if got := d.m.setup.ports.Value(); got != "22,80" {
		t.Errorf("ports paste: %q", got)
	}

	// The command line takes it, and the pasted command runs on enter.
	d.keys(":").send(tea.PasteMsg{Content: "q"})
	checkShows(t, "pasted command", d.view(), ":q")
	if d.m.setup.ports.Value() != "22,80" || d.m.setup.custom.Value() != "192.168.1.0/24" {
		t.Errorf("command line paste reached a field")
	}
	d.send(key(tea.KeyEnter))
	if !d.quit {
		t.Error("pasted :q did not quit")
	}

	// On results, a paste does nothing.
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: host("10.0.0.1")}, nmap.Done{})
	d = newDriver(t, testModel(t, f, "", 80, 24))
	d.send(key(tea.KeyEnter))
	before := d.view()
	d.send(paste)
	if d.view() != before || len(d.queue) != 0 || len(d.effects) != 0 {
		t.Errorf("paste on results changed the screen")
	}
}

// Focusing a field starts no blink timer, so no test waits on one.
func TestChainNoBlink(t *testing.T) {
	d := newDriver(t, testModel(t, &fakeScanner{}, "", 80, 24))
	next, cmd := d.m.Update(text("i"))
	if cmd != nil {
		t.Errorf("i returned a command %T", cmd())
	}
	d.m = next.(Model)
	d.keys("10.0.0.1")
	if len(d.effects) != 0 || d.m.setup.custom.Value() != "10.0.0.1" {
		t.Errorf("effects=%v value=%q", d.effects, d.m.setup.custom.Value())
	}
}
