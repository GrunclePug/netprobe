package ui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/clipboard"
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

// yankedMsg reports the result of a copy. osc52 is set when no clipboard
// tool was found and the text should go through the terminal instead.
type yankedMsg struct {
	msg   string
	osc52 string
	err   error
}

// yank copies text to the clipboard, then reports msg in the status line.
func (m Model) yank(text, msg string) (tea.Model, tea.Cmd) {
	return m, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), clipboardTimeout)
		defer cancel()
		err := clipboard.Copy(ctx, text)
		if errors.Is(err, clipboard.ErrNoTool) {
			return yankedMsg{msg: msg, osc52: text}
		}
		return yankedMsg{msg: msg, err: err}
	}
}

// clipboardTimeout bounds a clipboard tool that cannot reach the display.
const clipboardTimeout = 3 * time.Second

func (m Model) onYanked(msg yankedMsg) (tea.Model, tea.Cmd) {
	switch {
	case msg.err != nil:
		m.setError("copy failed: " + msg.err.Error())
	case msg.osc52 != "":
		// The terminal may not support OSC 52, so say how to fix it.
		m.setMsg(msg.msg+" via the terminal; install wl-clipboard or xclip if paste is empty", warnStyle)
		return m, tea.SetClipboard(msg.osc52)
	default:
		m.setMsg(msg.msg, lipgloss.NewStyle())
	}
	return m, nil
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
