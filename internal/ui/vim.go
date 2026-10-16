package ui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// motion is a cursor movement shared by every screen.
type motion int

const (
	noMotion motion = iota
	lineDown
	lineUp
	top
	bottom
)

func motionFor(k string) motion {
	switch k {
	case "j", "down":
		return lineDown
	case "k", "up":
		return lineUp
	case "gg", "home":
		return top
	case "G", "end":
		return bottom
	}
	return noMotion
}

// isChord reports whether k is a two-key sequence. As in vim, these are a
// letter typed twice, such as gg or yy.
func isChord(k string) bool {
	return len(k) == 2 && k[0] == k[1] && (k[0] >= 'a' && k[0] <= 'z')
}

// chordPrefixes returns the first keys of the chords in the binding table.
func chordPrefixes(bs []binding) []string {
	var prefixes []string
	for _, b := range bs {
		for _, k := range b.keys {
			if isChord(k) && !slices.Contains(prefixes, k[:1]) {
				prefixes = append(prefixes, k[:1])
			}
		}
	}
	return prefixes
}

// handleKey routes a key press by mode: the command line, insert mode, or
// normal mode.
func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		return m.quit()
	}
	if m.cmdKind != "" {
		return m.updateCmdline(msg)
	}
	if m.topPage() == pageSetup && m.setup.insert {
		if b, found, ok := m.lookup(pageInsert, msg.String()); found && ok {
			return b.run(m, msg.String())
		}
		var cmd tea.Cmd
		m.setup, cmd = m.setup.Update(msg)
		return m, cmd
	}
	return m.updateNormal(msg)
}

// updateNormal resolves chords (gg), then runs the binding for the key on
// the current page.
func (m Model) updateNormal(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	m.msg = ""
	k := msg.String()
	switch {
	case m.pending != "":
		// Unknown sequences are dropped, as in vim.
		k, m.pending = m.pending+k, ""
		if !isChord(k) {
			return m, nil
		}
	case slices.Contains(m.prefixes, k):
		m.pending = k
		return m, nil
	}

	b, found, ok := m.lookup(m.topPage(), k)
	switch {
	case !found:
		return m, nil
	case !ok:
		if b.whyNot != "" {
			m.setError(b.whyNot)
		}
		return m, nil
	}
	return b.run(m, k)
}

// move applies a motion key to the screen on top.
func (m Model) move(k string) (tea.Model, tea.Cmd) {
	mo := motionFor(k)
	switch f := m.top(); f.page {
	case pageSetup:
		m.setup.move(mo)
	case pageResults:
		f.results.move(mo)
	case pageDetail:
		scroll(&f.detail.vp, mo)
	case pageHelp:
		scroll(&m.help, mo)
	}
	return m, nil
}

// openCmdline opens the ":" command line or the "/" search prompt.
func (m Model) openCmdline(kind string) (tea.Model, tea.Cmd) {
	m.cmdKind = kind
	m.cmdline.Prompt = kind
	m.cmdline.SetValue("")
	m.cmdline.SetWidth(max(m.width-2, 10))
	return m, m.cmdline.Focus()
}

func (m Model) updateCmdline(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.closeCmdline()
		return m, nil
	case "backspace":
		if m.cmdline.Value() == "" {
			m.closeCmdline()
			return m, nil
		}
	case "enter":
		kind, value := m.cmdKind, strings.TrimSpace(m.cmdline.Value())
		m.closeCmdline()
		if kind == "/" {
			if value != "" {
				m.search = value
			}
			m.searchNext(1)
			return m, nil
		}
		return m.execute(value)
	}
	var cmd tea.Cmd
	m.cmdline, cmd = m.cmdline.Update(msg)
	return m, cmd
}

func (m *Model) closeCmdline() {
	m.cmdKind = ""
	m.cmdline.Blur()
}

// execute runs a ":" command line.
func (m Model) execute(line string) (tea.Model, tea.Cmd) {
	if line == "" {
		return m, nil
	}
	name, arg, _ := strings.Cut(line, " ")
	for _, c := range m.commands {
		if c.run != nil && slices.Contains(c.names, name) {
			return c.run(m, strings.TrimSpace(arg))
		}
	}
	m.setError("E492: Not an editor command: " + line)
	return m, nil
}

func (m Model) searchKey(k string) (tea.Model, tea.Cmd) {
	if k == "N" {
		m.searchNext(-1)
	} else {
		m.searchNext(1)
	}
	return m, nil
}

// searchNext moves to the next (dir=1) or previous (dir=-1) host matching
// the last search pattern.
func (m *Model) searchNext(dir int) {
	r := m.activeResults()
	if r == nil || m.topPage() != pageResults {
		return
	}
	if m.search == "" {
		m.setError("E35: No previous search pattern")
		return
	}
	i, wrapped, ok := r.find(m.search, dir)
	if !ok {
		m.setError("E486: Pattern not found: " + m.search)
		return
	}
	r.table.SetCursor(i)
	switch {
	case wrapped && dir > 0:
		m.setMsg("search hit BOTTOM, continuing at TOP", warnStyle)
	case wrapped:
		m.setMsg("search hit TOP, continuing at BOTTOM", warnStyle)
	default:
		m.setMsg("/"+m.search, lipgloss.NewStyle())
	}
}

// smartMatch reports whether s contains pattern, ignoring case unless the
// pattern has an upper case letter (vim's smartcase).
func smartMatch(s, pattern string) bool {
	if strings.ToLower(pattern) == pattern {
		s = strings.ToLower(s)
	}
	return strings.Contains(s, pattern)
}
