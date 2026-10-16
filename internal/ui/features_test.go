package ui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

func TestRescanMarksNewAndGone(t *testing.T) {
	m := resultsWith(t, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	m = update(t, m, text("j"))
	m = press(t, m, text("r"))
	if r := m.activeResults(); len(r.prev) != 3 || len(m.stack) != 2 {
		t.Fatalf("prev=%d stack=%d", len(r.prev), len(m.stack))
	}
	m = finishScan(t, m, nmap.Done{}, host("10.0.0.2"), host("10.0.0.3"), host("10.0.0.4"))

	r := m.activeResults()
	if got := r.countNew(); got != 1 {
		t.Errorf("new = %d, want 1", got)
	}
	var marks []string
	for _, row := range r.table.Rows() {
		marks = append(marks, row[0]+row[1])
	}
	want := []string{" 10.0.0.2", " 10.0.0.3", "+10.0.0.4", "-10.0.0.1"}
	if !slices.Equal(marks, want) {
		t.Errorf("rows = %q, want %q", marks, want)
	}
	m = update(t, m, text("G"))
	if h, _ := m.activeResults().selected(); h.IP() != "10.0.0.1" {
		t.Errorf("gone host not selectable: %q", h.IP())
	}
}

func TestCursorKeptWhenScanFinishes(t *testing.T) {
	m := startScan(t, newModel(t, ""), nmap.Discover, "10.0.0.0/24")
	id := m.activeResults().id
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		m = update(t, m, scanEventMsg{id: id, ev: nmap.HostFound{Host: host(ip)}})
	}
	m = update(t, m, text("G"))
	m = update(t, m, scanEventMsg{id: id, ev: nmap.Done{}})
	if got := cursor(m); got != 2 {
		t.Errorf("cursor = %d after the scan finished, want 2", got)
	}
}

func TestSkipPingHint(t *testing.T) {
	m := startScan(t, newModel(t, ""), nmap.Quick, "10.0.0.9")
	m = finishScan(t, m, nmap.Done{Down: 1})
	notes := strings.Join(m.activeResults().notes(), "\n")
	if !strings.Contains(notes, "skip ping") {
		t.Fatalf("notes = %q, want skip ping hint", notes)
	}
	// No hint when the scan already skipped ping.
	scan, _ := nmap.NewScan(profile(t, nmap.Quick), "10.0.0.9", "", true)
	next, _ := m.startScan(scanRequest{scan: scan})
	m = finishScan(t, next.(Model), nmap.Done{Down: 1})
	if notes := m.activeResults().notes(); len(notes) != 0 {
		t.Errorf("hint shown with -Pn: %q", notes)
	}
}

func TestWarningsShown(t *testing.T) {
	m := startScan(t, newModel(t, ""), nmap.Discover, "10.0.0.0/24")
	m = finishScan(t, m, nmap.Done{Warnings: []string{"Warning: giving up on port"}})
	if !strings.Contains(m.activeResults().View(""), "giving up on port") {
		t.Errorf("warning not shown")
	}
}

func TestSetupSkipPingToggle(t *testing.T) {
	m := newModel(t, "10.0.0.9")
	m = update(t, m, key(tea.KeyTab), text("j"), key(tea.KeyTab), text("j"), text(" "))
	scan, err := m.setup.scan()
	if err != nil || !scan.SkipPing {
		t.Errorf("skip ping not set: %v %+v", err, scan)
	}
	// Discovery ignores the option.
	m = update(t, m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}, text("g"), text("g"))
	if scan, _ := m.setup.scan(); scan.SkipPing {
		t.Errorf("skip ping applied to discovery")
	}
	m = update(t, m, text(" "))
	if !strings.Contains(m.msg, "nothing to toggle") {
		t.Errorf("space off a toggle: msg=%q", m.msg)
	}
}

func TestYank(t *testing.T) {
	h := host("10.0.0.1", port(22, "ssh", "", "open"))
	m := startScan(t, newModel(t, ""), nmap.Quick, "10.0.0.0/24")
	m = finishScan(t, m, nmap.Done{}, h, host("10.0.0.2"))

	yank := func(m Model, msgs ...tea.Msg) (Model, string) {
		t.Helper()
		var cmd tea.Cmd
		for _, msg := range msgs {
			var next tea.Model
			next, cmd = m.Update(msg)
			m = next.(Model)
		}
		if cmd == nil {
			t.Fatalf("no clipboard command; msg=%q", m.msg)
		}
		return m, m.msg
	}
	if _, msg := yank(m, text("Y")); msg != "yanked 10.0.0.1" {
		t.Errorf("Y: %q", msg)
	}
	if _, msg := yank(m, keys("yy")...); msg != "yanked details of 10.0.0.1" {
		t.Errorf("yy: %q", msg)
	}
	cmdline := append(keys(":%y+"), key(tea.KeyEnter))
	if _, msg := yank(m, cmdline...); msg != "yanked 2 hosts" {
		t.Errorf(":%%y+ on results: %q", msg)
	}
	m = update(t, m, text("l"))
	if _, msg := yank(m, cmdline...); msg != "yanked details of 10.0.0.1" {
		t.Errorf(":%%y+ on details: %q", msg)
	}

	details := renderHost(h, true)
	if strings.Contains(details, "\x1b") || !strings.Contains(details, "22/tcp") {
		t.Errorf("plain details:\n%s", details)
	}
	list := m.activeResults().listText()
	want := "IP\tHostname\tMAC\tVendor\tOpen ports\n10.0.0.1\thost1\t\t\t22\n10.0.0.2\thost2\t\t\tnone\n"
	if list != want {
		t.Errorf("listText = %q, want %q", list, want)
	}
}

func TestNarrowColumns(t *testing.T) {
	tests := []struct {
		width int
		want  []column
	}{
		{120, []column{colMark, colIP, colHostname, colMAC, colVendor, colLast}},
		{80, []column{colMark, colIP, colHostname, colVendor, colLast}},
		{56, []column{colMark, colIP, colHostname, colLast}},
		{40, []column{colMark, colIP, colLast}},
	}
	for _, tt := range tests {
		m := resultsWith(t, "10.0.0.1")
		m = update(t, m, tea.WindowSizeMsg{Width: tt.width + 4, Height: 30})
		if got := m.activeResults().cols; !slices.Equal(got, tt.want) {
			t.Errorf("width %d: columns = %v, want %v", tt.width, got, tt.want)
		}
	}
}
