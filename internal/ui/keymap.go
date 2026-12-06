package ui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// binding maps keys to an action. The binding table is the single source
// for key handling, the help screen, and the status line hints.
type binding struct {
	keys []string
	// pages scopes the binding. nil means every page except insert mode.
	pages []page
	// group is the help screen section; empty leaves the binding out.
	group string
	help  string
	// hint is a short status line label; empty leaves it out.
	hint string
	// when reports whether the action is available; nil means always.
	when func(m Model) bool
	// whyNot is shown when a key is pressed while the action is unavailable.
	whyNot string
	run    func(m Model, k string) (tea.Model, tea.Cmd)
}

// command is a ":" command line command.
type command struct {
	names []string
	args  string
	help  string
	run   func(m Model, arg string) (tea.Model, tea.Cmd)
}

// Help screen sections, in display order.
const (
	groupEverywhere = "Everywhere"
	groupSetup      = "Setup"
	groupInsert     = "Setup, insert mode"
	groupResults    = "Results"
	groupHosts      = "Hosts (results and details)"
	groupDetail     = "Host details"
)

func bindings() []binding {
	running := func(m Model) bool { r := m.activeResults(); return r != nil && r.running }
	idle := func(m Model) bool { return !running(m) }
	return []binding{
		// ctrl+c is also handled before the table, so it quits from insert
		// mode and the command line.
		{keys: []string{"j", "down", "k", "up"}, group: groupEverywhere, help: "move down / up", run: Model.move},
		{keys: []string{"gg", "home", "G", "end"}, group: groupEverywhere, help: "first / last", run: Model.move},
		{keys: []string{":"}, group: groupEverywhere, help: "command line: :%y+ copies everything, :q quits", run: func(m Model, _ string) (tea.Model, tea.Cmd) { return m.openCmdline(":") }},
		{keys: []string{"?"}, group: groupEverywhere, help: "this help", hint: "help", run: Model.openHelp},
		{keys: []string{"q"}, group: groupEverywhere, help: "quit", hint: "quit", run: Model.quitKey},
		{keys: []string{"ctrl+c"}, group: groupEverywhere, help: "quit, from any mode", run: Model.quitKey},

		{keys: []string{"tab"}, pages: []page{pageSetup}, group: groupSetup, help: "next section", hint: "section", run: Model.nextSection},
		{keys: []string{"shift+tab"}, pages: []page{pageSetup}, group: groupSetup, help: "previous section", run: Model.nextSection},
		{keys: []string{"i"}, pages: []page{pageSetup}, group: groupSetup, help: "edit the target or ports field (insert mode)", hint: "edit", run: Model.editField},
		{keys: []string{"dd"}, pages: []page{pageSetup}, group: groupSetup, help: "clear the field", run: Model.clearField},
		{keys: []string{"space"}, pages: []page{pageSetup}, group: groupSetup, help: "toggle skip ping (-Pn)", hint: "toggle",
			when: func(m Model) bool { return m.setup.onToggle() }, whyNot: "nothing to toggle here", run: Model.toggleOption},
		{keys: []string{"enter"}, pages: []page{pageSetup}, group: groupSetup, help: "start the scan", hint: "scan", run: Model.scanFromSetup},
		{keys: []string{"esc"}, pages: []page{pageSetup}, group: groupSetup, help: "back to results, when probing a host", hint: "back",
			when: Model.probing, run: Model.back},

		{keys: []string{"esc"}, pages: []page{pageInsert}, group: groupInsert, help: "back to normal mode", hint: "normal mode", run: Model.leaveInsert},
		{keys: []string{"enter"}, pages: []page{pageInsert}, group: groupInsert, help: "start the scan", hint: "scan", run: Model.scanFromInsert},

		{keys: []string{"l", "right", "enter"}, pages: []page{pageResults}, group: groupResults, help: "open host details", hint: "open", run: Model.openDetail},
		{keys: []string{"esc"}, pages: []page{pageResults}, group: groupResults, help: "cancel the running scan", hint: "cancel", when: running, run: Model.cancelScan},
		{keys: []string{"h", "left", "esc"}, pages: []page{pageResults}, group: groupResults, help: "back to the previous results or setup", hint: "back",
			when: idle, whyNot: "scan running: esc cancels it", run: Model.back},
		{keys: []string{"/"}, pages: []page{pageResults}, group: groupResults, help: "search hosts (smartcase)", run: func(m Model, _ string) (tea.Model, tea.Cmd) { return m.openCmdline("/") }},
		{keys: []string{"n", "N"}, pages: []page{pageResults}, group: groupResults, help: "next / previous search match", run: Model.searchKey},
		{keys: []string{"p"}, pages: []page{pageResults}, group: groupResults, help: "probe the selected host with a deeper scan", hint: "probe",
			when: idle, whyNot: "wait for the scan to finish, or esc to cancel it", run: Model.probe},
		{keys: []string{"r"}, pages: []page{pageResults}, group: groupResults, help: "run the scan again, marking new (+) and gone (-) hosts", hint: "rescan",
			when: idle, run: Model.rescan},
		{keys: []string{"s"}, pages: []page{pageResults}, group: groupResults, help: "new scan", hint: "new", when: idle, run: Model.newScan},

		{keys: []string{"yy"}, pages: []page{pageResults, pageDetail}, group: groupHosts, help: "copy the host's details", hint: "yank", run: Model.yankHost},
		{keys: []string{"Y"}, pages: []page{pageResults, pageDetail}, group: groupHosts, help: "copy the host's IP", run: Model.yankHost},

		{keys: []string{"h", "left", "esc"}, pages: []page{pageDetail}, group: groupDetail, help: "back to results", hint: "back", run: Model.back},
		{keys: []string{"p"}, pages: []page{pageDetail}, group: groupDetail, help: "probe this host", hint: "probe",
			when: idle, whyNot: "wait for the scan to finish, or esc to cancel it", run: Model.probe},

		{keys: []string{"esc", "q", "?"}, pages: []page{pageHelp}, hint: "close", run: Model.back},
	}
}

func commands() []command {
	return []command{
		{names: []string{"%y+"}, help: "copy the host list, or the host's details", run: Model.yankAll},
		{names: []string{"q"}, help: "quit", run: func(m Model, _ string) (tea.Model, tea.Cmd) { return m.quit() }},
	}
}

// inScope reports whether the binding applies to page p.
func (b binding) inScope(p page) bool {
	if b.pages == nil {
		return p != pageInsert
	}
	return slices.Contains(b.pages, p)
}

// lookup finds the binding for key k on page p. Bindings scoped to the
// page win over global ones. Among matches, the first available one wins;
// if none is available, it returns the first match with ok false.
func (m Model) lookup(p page, k string) (b binding, found, ok bool) {
	for _, global := range []bool{false, true} {
		for _, c := range m.bindings {
			if (c.pages == nil) != global || !c.inScope(p) || !slices.Contains(c.keys, k) {
				continue
			}
			if c.when == nil || c.when(m) {
				return c, true, true
			}
			if !found {
				b, found = c, true
			}
		}
	}
	return b, found, false
}

// hints returns the status line hints for page p within width: the page's
// available actions, as many as fit, then the global ones.
func (m Model) hints(p page, width int) string {
	collect := func(global bool) []string {
		var parts []string
		for _, b := range m.bindings {
			if b.hint == "" || (b.pages == nil) != global || !b.inScope(p) || (b.when != nil && !b.when(m)) {
				continue
			}
			parts = append(parts, keyName(b.keys[0])+" "+b.hint)
		}
		return parts
	}
	const sep = " • "
	global := strings.Join(collect(true), sep)
	room := width - lipgloss.Width(global) - len(sep)
	var local []string
	for _, h := range collect(false) {
		if lipgloss.Width(strings.Join(append(local, h), sep)) > room {
			break
		}
		local = append(local, h)
	}
	return strings.Join(append(local, global), sep)
}

var keyNames = map[string]string{"up": "↑", "down": "↓", "left": "←", "right": "→"}

func keyName(k string) string {
	if n, ok := keyNames[k]; ok {
		return n
	}
	return k
}

// helpView renders the help screen from the binding and command tables,
// wrapping each description to width under its own column.
func helpView(bs []binding, cmds []command, width int) string {
	var b strings.Builder
	var groups []string
	for _, x := range bs {
		if x.group != "" && !slices.Contains(groups, x.group) {
			groups = append(groups, x.group)
		}
	}
	keyCol := 0
	for _, x := range bs {
		names := make([]string, len(x.keys))
		for i, k := range x.keys {
			names[i] = keyName(k)
		}
		keyCol = max(keyCol, lipgloss.Width(strings.Join(names, " ")))
	}
	row := func(keys, help string) {
		b.WriteString("  " + boldStyle.Render(padRight(keys, keyCol)) + "  " + hang(help, width, 0, keyCol+4, lipgloss.NewStyle()) + "\n")
	}
	for _, g := range groups {
		b.WriteString(sectionStyle.Render(strings.ToUpper(g)) + "\n")
		for _, x := range bs {
			if x.group != g {
				continue
			}
			names := make([]string, len(x.keys))
			for i, k := range x.keys {
				names[i] = keyName(k)
			}
			row(strings.Join(names, " "), x.help)
		}
		b.WriteString("\n")
	}
	b.WriteString(sectionStyle.Render("COMMANDS") + "\n")
	for _, c := range cmds {
		row(strings.TrimSpace(":"+c.names[0]+" "+c.args), c.help)
	}
	return b.String()
}

func padRight(s string, n int) string {
	if w := len([]rune(s)); w < n {
		return s + strings.Repeat(" ", n-w)
	}
	return s
}
