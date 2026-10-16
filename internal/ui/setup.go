package ui

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/netif"
	"github.com/grunclepug/netprobe/internal/nmap"
)

// Sections of the setup screen, in tab order.
const (
	focusTarget = iota
	focusProfile
	focusOptions
)

// largeScan is the host count above which port scans get a warning.
const largeScan = 4096

// setupModel is the screen for choosing a target and scan profile.
// It starts in normal mode; insert mode edits the custom target or ports.
type setupModel struct {
	subnets  []netif.Subnet
	profiles []nmap.Profile
	target   int // index into subnets; len(subnets) is the custom row
	custom   textinput.Model
	ports    textinput.Model
	profile  int
	focus    int
	insert   bool
	// Rows of the options section: the ports field, then skip ping.
	optRow   int
	skipPing bool
}

const (
	optPorts = iota
	optSkipPing
)

func newSetup(subnets []netif.Subnet, target string) setupModel {
	custom := textinput.New()
	custom.Prompt = ""
	custom.Placeholder = "IP, range, CIDR or hostname"
	custom.CharLimit = 512
	custom.SetWidth(40)
	ports := textinput.New()
	ports.Prompt = ""
	ports.Placeholder = "e.g. 22,80,443 or 1-1024"
	ports.CharLimit = 256
	ports.SetWidth(30)

	s := setupModel{subnets: subnets, profiles: nmap.Profiles(), custom: custom, ports: ports}
	if target != "" || len(subnets) == 0 {
		s.custom.SetValue(target)
		s.target = len(subnets)
	}
	return s
}

// prefill selects a custom target and the profile used for probing a host.
func (s *setupModel) prefill(target string) {
	s.normal()
	s.custom.SetValue(target)
	s.target = len(s.subnets)
	s.profile = max(slices.IndexFunc(s.profiles, func(p nmap.Profile) bool { return p.ID == nmap.Standard }), 0)
	s.ports.SetValue("")
	s.skipPing = false
	s.focus = focusProfile
}

func (s setupModel) onCustom() bool { return s.target == len(s.subnets) }

func (s setupModel) targetValue() string {
	if s.onCustom() {
		return s.custom.Value()
	}
	return s.subnets[s.target].Prefix.String()
}

func (s setupModel) scan() (nmap.Scan, error) {
	return nmap.NewScan(s.profiles[s.profile], s.targetValue(), s.ports.Value(), s.skipPing && !s.noPorts())
}

func (s setupModel) noPorts() bool { return s.profiles[s.profile].NoPorts }

// field returns the text input for the focused section, if it has one.
func (s *setupModel) field() *textinput.Model {
	switch s.focus {
	case focusTarget:
		return &s.custom
	case focusOptions:
		if s.optRow == optPorts {
			return &s.ports
		}
	}
	return nil
}

// move applies a motion within the focused section.
func (s *setupModel) move(mo motion) {
	last := len(s.subnets)
	cur := &s.target
	switch s.focus {
	case focusProfile:
		last = len(s.profiles) - 1
		cur = &s.profile
	case focusOptions:
		last = optSkipPing
		cur = &s.optRow
	}
	switch mo {
	case lineDown:
		*cur = min(*cur+1, last)
	case lineUp:
		*cur = max(*cur-1, 0)
	case top:
		*cur = 0
	case bottom:
		*cur = last
	}
}

// section moves focus to the next (d=1) or previous (d=-1) section,
// skipping ports for host discovery.
func (s *setupModel) section(d int) {
	s.focus = (s.focus + 3 + d) % 3
	if s.focus == focusOptions && s.noPorts() {
		s.focus = (s.focus + 3 + d) % 3
	}
}

// edit enters insert mode on the focused field, at the end of the text.
func (s *setupModel) edit() (tea.Cmd, error) {
	switch s.focus {
	case focusProfile:
		return nil, errors.New("nothing to edit here: tab to the target or ports")
	case focusTarget:
		s.target = len(s.subnets)
	case focusOptions:
		if s.optRow != optPorts {
			return nil, errors.New("space toggles this option")
		}
	}
	f := s.field()
	f.CursorEnd()
	s.insert = true
	return f.Focus(), nil
}

// clear empties the field under the cursor, if there is one.
func (s *setupModel) clear() {
	if s.focus == focusTarget && !s.onCustom() {
		return
	}
	if f := s.field(); f != nil {
		f.SetValue("")
	}
}

// onToggle reports whether the cursor is on a toggle option.
func (s setupModel) onToggle() bool {
	return s.focus == focusOptions && s.optRow == optSkipPing && !s.noPorts()
}

// normal leaves insert mode.
func (s *setupModel) normal() {
	s.insert = false
	s.custom.Blur()
	s.ports.Blur()
}

// Update handles keys typed in insert mode and other non-key messages
// such as cursor blinks.
func (s setupModel) Update(msg tea.Msg) (setupModel, tea.Cmd) {
	if !s.insert {
		return s, nil
	}
	var cmd tea.Cmd
	if f := s.field(); f != nil {
		*f, cmd = f.Update(msg)
	}
	return s, cmd
}

func (s setupModel) View(width int) string {
	var b strings.Builder

	b.WriteString(sectionTitle("Target", s.focus == focusTarget))
	ifw := 6
	for _, sn := range s.subnets {
		ifw = max(ifw, len(sn.Iface))
	}
	for i, sn := range s.subnets {
		line := fmt.Sprintf("%-*s  %-18s %s", ifw, sn.Iface, sn.Prefix, dimStyle.Render(fmt.Sprintf("%d hosts", sn.Hosts())))
		b.WriteString(row(line, i == s.target, s.focus == focusTarget))
	}
	b.WriteString(row(fmt.Sprintf("%-*s  %s", ifw, "custom", s.custom.View()), s.onCustom(), s.focus == focusTarget))

	b.WriteString("\n" + sectionTitle("Profile", s.focus == focusProfile))
	nw := 0
	for _, p := range s.profiles {
		nw = max(nw, len(p.Name))
	}
	for i, p := range s.profiles {
		b.WriteString(row(fmt.Sprintf("%-*s  %s", nw, p.Name, dimStyle.Render(p.Desc)), i == s.profile, s.focus == focusProfile))
	}

	b.WriteString("\n" + sectionTitle("Options", s.focus == focusOptions))
	if s.noPorts() {
		b.WriteString("  " + dimStyle.Render("none for "+s.profiles[s.profile].Name) + "\n")
	} else {
		active := s.focus == focusOptions
		b.WriteString(row(fmt.Sprintf("%-10s %s  %s", "ports", s.ports.View(), dimStyle.Render("optional, replaces the profile's ports")), s.optRow == optPorts, active))
		box := "[ ]"
		if s.skipPing {
			box = activeStyle.Render("[x]")
		}
		b.WriteString(row(fmt.Sprintf("%-10s %s  %s", "skip ping", box, dimStyle.Render("-Pn: treat hosts as up, for hosts that block ping")), s.optRow == optSkipPing, active))
	}

	b.WriteString("\n" + sectionTitle("Command", false))
	scan, err := s.scan()
	if err != nil {
		b.WriteString("  " + dimStyle.Render("$ nmap ...") + "\n")
	} else {
		b.WriteString(lipgloss.NewStyle().Width(max(width-2, 20)).Render("  "+cmdStyle.Render("$ "+scan.String())) + "\n")
		if !s.onCustom() && !s.noPorts() && s.subnets[s.target].Hosts() > largeScan {
			b.WriteString("  " + warnStyle.Render(fmt.Sprintf("%d hosts: a port scan this large will take a long time", s.subnets[s.target].Hosts())) + "\n")
		}
	}
	return b.String()
}

func sectionTitle(name string, active bool) string {
	if active {
		return activeStyle.Render(strings.ToUpper(name)) + "\n"
	}
	return sectionStyle.Render(strings.ToUpper(name)) + "\n"
}

func row(text string, selected, active bool) string {
	switch {
	case selected && active:
		return activeStyle.Render("› ") + text + "\n"
	case selected:
		return dimStyle.Render("› ") + text + "\n"
	}
	return "  " + text + "\n"
}

// Key actions, run from the binding table.

func (m Model) nextSection(k string) (tea.Model, tea.Cmd) {
	if k == "tab" {
		m.setup.section(1)
	} else {
		m.setup.section(-1)
	}
	return m, nil
}

func (m Model) editField(string) (tea.Model, tea.Cmd) {
	cmd, err := m.setup.edit()
	if err != nil {
		m.setError(err.Error())
	}
	return m, cmd
}

func (m Model) clearField(string) (tea.Model, tea.Cmd) {
	m.setup.clear()
	return m, nil
}

func (m Model) toggleOption(string) (tea.Model, tea.Cmd) {
	m.setup.skipPing = !m.setup.skipPing
	return m, nil
}

func (m Model) leaveInsert(string) (tea.Model, tea.Cmd) {
	m.setup.normal()
	return m, nil
}
