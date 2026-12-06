// Package ui implements the netprobe terminal interface.
package ui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// Basic ANSI colors follow the terminal's own theme, light or dark.
var (
	accent = lipgloss.Color("6") // cyan
	green  = lipgloss.Color("2")
	yellow = lipgloss.Color("3")
	red    = lipgloss.Color("1")
	dim    = lipgloss.Color("8")

	sectionStyle = lipgloss.NewStyle().Bold(true).Foreground(dim)
	activeStyle  = lipgloss.NewStyle().Bold(true).Foreground(accent)
	dimStyle     = lipgloss.NewStyle().Foreground(dim)
	boldStyle    = lipgloss.NewStyle().Bold(true)
	okStyle      = lipgloss.NewStyle().Foreground(green)
	warnStyle    = lipgloss.NewStyle().Foreground(yellow)
	errStyle     = lipgloss.NewStyle().Foreground(red)
	cmdStyle     = lipgloss.NewStyle().Foreground(yellow)
	appStyle     = lipgloss.NewStyle().Padding(1, 2)
	normalBadge  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(accent)
	insertBadge  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("0")).Background(green)
)

func stateStyle(state string) lipgloss.Style {
	switch state {
	case "open":
		return okStyle
	case "closed":
		return dimStyle
	}
	return warnStyle
}

// hang word-wraps s to width with a hanging indent: the first line is
// indented by first spaces, the lines it wraps onto by rest. Each line is
// styled on its own, so the indent stays unstyled.
func hang(s string, width, first, rest int, style lipgloss.Style) string {
	lines := strings.Split(lipgloss.Wrap(s, max(width-max(first, rest), 10), ""), "\n")
	for i, l := range lines {
		pad := rest
		if i == 0 {
			pad = first
		}
		lines[i] = strings.Repeat(" ", pad) + style.Render(l)
	}
	return strings.Join(lines, "\n")
}

// truncate cuts plain text s to n cells, ending it with an ellipsis.
func truncate(s string, n int) string {
	if lipgloss.Width(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	rs := []rune(s)
	for len(rs) > 0 && lipgloss.Width(string(rs))+1 > n {
		rs = rs[:len(rs)-1]
	}
	return string(rs) + "…"
}
