package ui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

// currentHost returns the host a yank applies to: the selected row on the
// results, or the host on the details screen.
func (m *Model) currentHost() (nmap.Host, bool) {
	switch f := m.top(); f.page {
	case pageResults:
		return f.results.selected()
	case pageDetail:
		return f.detail.host, true
	}
	return nmap.Host{}, false
}

// yankHost copies the current host: yy its details, Y its IP.
func (m Model) yankHost(k string) (tea.Model, tea.Cmd) {
	h, ok := m.currentHost()
	if !ok {
		return m, nil
	}
	if k == "Y" {
		return m.yank(h.IP(), "yanked "+h.IP())
	}
	return m.yank(renderHost(h, true), "yanked details of "+h.IP())
}

// yankAll copies the whole screen, as vim's :%y+ copies the whole buffer:
// the host list on the results, or the host's details.
func (m Model) yankAll(string) (tea.Model, tea.Cmd) {
	switch f := m.top(); f.page {
	case pageResults:
		all := f.results.all()
		return m.yank(f.results.listText(), fmt.Sprintf("yanked %d hosts", len(all)))
	case pageDetail:
		return m.yankHost("yy")
	}
	m.setError("nothing to yank here")
	return m, nil
}

func (m Model) yank(text, msg string) (tea.Model, tea.Cmd) {
	m.setMsg(msg, lipgloss.NewStyle())
	return m, tea.SetClipboard(text)
}

// listText returns the host list as tab-separated lines with a header,
// with every column whether or not it fits on screen.
func (r resultsModel) listText() string {
	cols := []column{colIP, colHostname, colMAC, colVendor, colLast}
	var b strings.Builder
	header := make([]string, len(cols))
	for i, c := range cols {
		header[i] = r.title(c)
	}
	b.WriteString(strings.Join(header, "\t") + "\n")
	for i, h := range r.all() {
		row := make([]string, len(cols))
		for j, c := range cols {
			row[j] = r.cell(c, i, h)
		}
		b.WriteString(strings.Join(row, "\t") + "\n")
	}
	return b.String()
}
