package ui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/viewport"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

// detailModel shows everything nmap reported about one host.
type detailModel struct {
	host nmap.Host
	vp   viewport.Model
}

func newDetail(h nmap.Host, width, height int) detailModel {
	d := detailModel{host: h, vp: viewport.New()}
	d.resize(width, height)
	return d
}

func (d *detailModel) resize(width, height int) {
	d.vp.SetWidth(width)
	d.vp.SetHeight(height)
	content := renderHost(d.host, false)
	if len(d.host.Ports) == 0 {
		content += "\n" + dimStyle.Render("No port data. Press p to scan this host's ports.") + "\n"
	}
	d.vp.SetContent(content)
}

// scroll applies a motion to a viewport.
func scroll(vp *viewport.Model, mo motion) {
	switch mo {
	case lineDown:
		vp.ScrollDown(1)
	case lineUp:
		vp.ScrollUp(1)
	case top:
		vp.GotoTop()
	case bottom:
		vp.GotoBottom()
	}
}

func (d detailModel) View() string {
	return d.vp.View()
}

// renderHost renders everything nmap reported about a host. plain leaves
// out colors, for copying to the clipboard.
func renderHost(h nmap.Host, plain bool) string {
	st := func(style lipgloss.Style, text string) string {
		if plain {
			return text
		}
		return style.Render(text)
	}
	var b strings.Builder
	b.WriteString(st(activeStyle, h.IP()))
	if name := h.Hostname(); name != "" {
		b.WriteString("  " + st(boldStyle, name))
	}
	b.WriteString("\n\n")

	field := func(label, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%s %s\n", st(dimStyle, fmt.Sprintf("%-9s", label)), value)
		}
	}
	mac, vendor := h.MAC()
	if vendor != "" {
		mac += " (" + vendor + ")"
	}
	field("MAC", mac)
	field("Status", strings.TrimSpace(h.Status.State+" "+parens(h.Status.Reason)))
	field("Latency", h.Latency())
	if h.Distance.Value > 0 {
		field("Distance", fmt.Sprintf("%d hops", h.Distance.Value))
	}
	for i, os := range h.OSMatches[:min(len(h.OSMatches), 3)] {
		label := ""
		if i == 0 {
			label = "OS"
		}
		fmt.Fprintf(&b, "%s %s %s\n", st(dimStyle, fmt.Sprintf("%-9s", label)), os.Name, st(dimStyle, fmt.Sprintf("%d%%", os.Accuracy)))
	}

	scripts := func(list []nmap.Script, indent string) {
		for _, s := range list {
			b.WriteString(indent + "│ " + st(boldStyle, s.ID) + "\n")
			for l := range strings.Lines(strings.TrimSpace(s.Output)) {
				b.WriteString(indent + "│   " + st(dimStyle, strings.TrimRight(l, "\n")) + "\n")
			}
		}
	}
	if len(h.Ports) > 0 {
		b.WriteString("\n" + st(sectionStyle, fmt.Sprintf("%-10s %-10s %-16s %s", "PORT", "STATE", "SERVICE", "VERSION")) + "\n")
		for _, p := range h.Ports {
			state := st(stateStyle(p.State.State), fmt.Sprintf("%-10s", p.State.State))
			fmt.Fprintf(&b, "%-10s %s %-16s %s\n", p.Label(), state, p.ServiceName(), p.VersionInfo())
			scripts(p.Scripts, "  ")
		}
	}
	if len(h.Scripts) > 0 {
		b.WriteString("\n" + st(sectionStyle, "HOST SCRIPTS") + "\n")
		scripts(h.Scripts, "")
	}
	return b.String()
}

func parens(s string) string {
	if s == "" {
		return ""
	}
	return "(" + s + ")"
}
