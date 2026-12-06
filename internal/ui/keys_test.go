package ui

import (
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

// The binding table drives keys, help, and hints, so check it is coherent.
func TestKeymapConsistency(t *testing.T) {
	bs := bindings()
	help := helpView(bs, commands(), 200)
	scopes := []page{pageSetup, pageInsert, pageResults, pageDetail, pageHelp}
	for _, b := range bs {
		if b.run == nil || len(b.keys) == 0 {
			t.Errorf("binding %q has no keys or action", b.help)
		}
		if b.group != "" && !strings.Contains(help, b.help) {
			t.Errorf("help screen is missing %q", b.help)
		}
	}
	// Two always-available bindings for one key in one scope are ambiguous.
	for _, p := range scopes {
		seen := map[string]bool{}
		for _, b := range bs {
			if !b.inScope(p) || b.when != nil {
				continue
			}
			for _, k := range b.keys {
				local := k + "/" + map[bool]string{true: "global", false: "local"}[b.pages == nil]
				if seen[local] {
					t.Errorf("key %q is bound twice on page %d", k, p)
				}
				seen[local] = true
			}
		}
	}
	var names []string
	for _, c := range commands() {
		for _, n := range c.names {
			if slices.Contains(names, n) {
				t.Errorf("command %q is defined twice", n)
			}
			names = append(names, n)
		}
	}
}

func TestSetupDefaultsToSubnet(t *testing.T) {
	m := newModel(t, "")
	scan, err := m.setup.scan()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := scan.String(), "nmap -sn -T4 10.0.0.0/24"; got != want {
		t.Errorf("scan = %q, want %q", got, want)
	}
}

func TestInsertMode(t *testing.T) {
	m := newModel(t, "")
	// In normal mode, letters are commands, not text.
	m = update(t, m, keys("1x")...)
	if m.setup.custom.Value() != "" {
		t.Fatalf("normal mode typed into the field: %q", m.setup.custom.Value())
	}
	m = update(t, m, text("i"))
	if !m.setup.insert || !m.setup.onCustom() {
		t.Fatalf("i: insert=%v onCustom=%v", m.setup.insert, m.setup.onCustom())
	}
	m = update(t, m, keys("10.0.0.9 jk")...)
	m = update(t, m, key(tea.KeyEscape))
	if m.setup.insert || m.setup.targetValue() != "10.0.0.9 jk" {
		t.Errorf("after esc: insert=%v target=%q", m.setup.insert, m.setup.targetValue())
	}
	m = update(t, m, keys("dd")...)
	if m.setup.insert || m.setup.custom.Value() != "" {
		t.Errorf("dd: insert=%v value=%q", m.setup.insert, m.setup.custom.Value())
	}
	// i appends to what is already there.
	m.setup.custom.SetValue("10.0.0.1")
	m = update(t, m, text("i"))
	m = update(t, m, keys("-9")...)
	if m.setup.custom.Value() != "10.0.0.1-9" {
		t.Errorf("i did not append: %q", m.setup.custom.Value())
	}
}

func TestSetupMotions(t *testing.T) {
	m := newModel(t, "")
	m = update(t, m, text("j"))
	if !m.setup.onCustom() {
		t.Errorf("j did not move to the custom row")
	}
	m = update(t, m, key(tea.KeyTab), text("G"))
	if m.setup.focus != focusProfile || m.setup.profile != len(m.setup.profiles)-1 {
		t.Errorf("} G: focus=%d profile=%d", m.setup.focus, m.setup.profile)
	}
	m = update(t, m, keys("gg")...)
	if m.setup.profile != 0 {
		t.Errorf("gg: profile=%d", m.setup.profile)
	}
	// Options are skipped for host discovery, so tab wraps to the target.
	m = update(t, m, key(tea.KeyTab))
	if m.setup.focus != focusTarget {
		t.Errorf("focus = %d, want target", m.setup.focus)
	}
	// shift+tab skips options back to profile, j picks Quick ports, tab
	// reaches options.
	m = update(t, m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}, text("j"), key(tea.KeyTab))
	if m.setup.focus != focusOptions {
		t.Errorf("focus = %d, want options", m.setup.focus)
	}
	m = update(t, m, text("i"))
	if !m.setup.insert || !m.setup.ports.Focused() {
		t.Errorf("i on ports: insert=%v focused=%v", m.setup.insert, m.setup.ports.Focused())
	}
}

func TestCmdline(t *testing.T) {
	m := newModel(t, "")
	m = update(t, m, keys(":bogus")...)
	m = update(t, m, key(tea.KeyEnter))
	if m.cmdKind != "" || !strings.Contains(m.msg, "Not an editor command: bogus") {
		t.Errorf("cmdKind=%q msg=%q", m.cmdKind, m.msg)
	}
	m = update(t, m, keys(":q")...)
	_, cmd := m.Update(key(tea.KeyEnter))
	if cmd == nil {
		t.Fatal(":q returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Errorf(":q did not quit")
	}
}

func TestHelpPage(t *testing.T) {
	m := newModel(t, "")
	m = update(t, m, text("?"))
	if m.topPage() != pageHelp {
		t.Fatalf("? did not open help")
	}
	m = update(t, m, text("G"))
	if m.help.YOffset() == 0 {
		t.Errorf("G did not scroll help")
	}
	// q closes help instead of quitting.
	next, cmd := m.Update(text("q"))
	m = next.(Model)
	if m.topPage() != pageSetup || cmd != nil {
		t.Errorf("q on help: page=%d cmd=%v", m.topPage(), cmd)
	}
}

func TestResultsMotions(t *testing.T) {
	m := resultsWith(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5")
	tests := []struct {
		keys string
		want int
	}{
		{"j", 1},
		{"jj", 3},
		{"G", 4},
		{"k", 3},
		{"gg", 0},
		{"gj", 0}, // unknown chord is dropped
		{"j", 1},
	}
	for _, tt := range tests {
		m = update(t, m, keys(tt.keys)...)
		if got := cursor(m); got != tt.want {
			t.Errorf("after %q: cursor = %d, want %d", tt.keys, got, tt.want)
		}
	}
	m = update(t, m, text("l"))
	if m.topPage() != pageDetail || m.top().detail.host.IP() != "10.0.0.2" {
		t.Fatalf("l did not open details of 10.0.0.2")
	}
	m = update(t, m, text("h"))
	if m.topPage() != pageResults {
		t.Errorf("h did not return to results")
	}
}

func TestSearch(t *testing.T) {
	m := resultsWith(t, "10.0.0.1", "10.0.0.2", "10.0.0.30", "10.0.0.31")
	m = update(t, m, keys("/HOST3")...)
	m = update(t, m, key(tea.KeyEnter))
	if !strings.Contains(m.msg, "Pattern not found") {
		t.Errorf("smartcase: upper case pattern matched: msg=%q", m.msg)
	}
	m = update(t, m, keys("/host3")...)
	m = update(t, m, key(tea.KeyEnter))
	if got := cursor(m); got != 2 {
		t.Errorf("/host3 cursor = %d, want 2", got)
	}
	m = update(t, m, text("n"))
	if got := cursor(m); got != 3 {
		t.Errorf("n cursor = %d, want 3", got)
	}
	m = update(t, m, text("n"))
	if got := cursor(m); got != 2 || !strings.Contains(m.msg, "BOTTOM") {
		t.Errorf("n wrap: cursor = %d msg=%q", got, m.msg)
	}
	m = update(t, m, text("N"))
	if got := cursor(m); got != 3 || !strings.Contains(m.msg, "TOP") {
		t.Errorf("N wrap: cursor = %d msg=%q", got, m.msg)
	}
}

func TestProbeAndBack(t *testing.T) {
	m := resultsWith(t, "10.0.0.7")
	sweep := m.activeResults().id

	m = update(t, m, text("p"))
	if m.topPage() != pageSetup || m.setup.targetValue() != "10.0.0.7" || m.setup.profiles[m.setup.profile].ID != nmap.Standard {
		t.Fatalf("probe: page=%d target=%q profile=%d", m.topPage(), m.setup.targetValue(), m.setup.profile)
	}
	m = press(t, m, key(tea.KeyEnter))
	// The probe's results replaced its setup screen.
	if len(m.stack) != 3 || m.activeResults().scan.String() != "nmap -T4 -sV 10.0.0.7" {
		t.Fatalf("stack=%d scan=%q", len(m.stack), m.activeResults().scan.String())
	}
	probe := m.activeResults().id

	// Events go to the scan they belong to.
	m = update(t, m, scanEventMsg{id: probe, ev: nmap.HostFound{Host: host("10.0.0.7")}})
	if len(m.resultsByID(probe).hosts) != 1 || len(m.resultsByID(sweep).hosts) != 1 {
		t.Errorf("event routed to the wrong results")
	}

	// esc cancels the running probe, then returns to the sweep, then setup.
	m = update(t, m, key(tea.KeyEscape))
	if r := m.activeResults(); r.running || !r.canceled {
		t.Errorf("esc did not cancel: running=%v canceled=%v", r.running, r.canceled)
	}
	m = update(t, m, key(tea.KeyEscape))
	if m.activeResults().id != sweep || m.topPage() != pageResults {
		t.Errorf("esc did not return to the sweep")
	}
	m = update(t, m, key(tea.KeyEscape))
	if m.topPage() != pageSetup || len(m.stack) != 1 {
		t.Errorf("esc from first results: page=%d stack=%d", m.topPage(), len(m.stack))
	}
}

func TestRunningScanBlocksBack(t *testing.T) {
	m := startScan(t, newModel(t, ""), nmap.Discover, "10.0.0.0/24")
	m = update(t, m, text("h"))
	if m.topPage() != pageResults || !strings.Contains(m.msg, "esc cancels") {
		t.Errorf("h while running: page=%d msg=%q", m.topPage(), m.msg)
	}
	m = update(t, m, text("p"))
	if m.topPage() != pageResults {
		t.Errorf("p while running opened setup")
	}
}
