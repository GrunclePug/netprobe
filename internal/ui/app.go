package ui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/netif"
	"github.com/grunclepug/netprobe/internal/nmap"
)

// Scanner starts a scan and streams its events until nmap.Done, then
// closes the channel. Cancelling ctx stops the scan. nmap.Runner is the
// real one.
type Scanner interface {
	Start(ctx context.Context, s nmap.Scan) (<-chan nmap.Event, error)
}

// Config is what the UI needs from the program.
type Config struct {
	Runner Scanner
	// Sudo means nmap runs through sudo, so credentials are refreshed
	// before each scan.
	Sudo    bool
	Version string
	Subnets []netif.Subnet
	// Target pre-fills the custom target, if set.
	Target string
}

// Model is the root Bubble Tea model. It owns the navigation stack, routes
// messages, and lays out the header, the screen on top, and the status
// line. Keys are handled through the binding table in keymap.go.
type Model struct {
	cfg      Config
	bindings []binding
	commands []command
	prefixes []string // first keys of chords such as gg

	width  int // size of the body area between header and status line
	height int
	stack  []frame
	setup  setupModel
	help   viewport.Model
	nextID int

	spinner spinner.Model

	// Normal mode state.
	pending  string // first key of a chord
	cmdline  textinput.Model
	cmdKind  string // ":" or "/" while the command line is open
	search   string // last search pattern
	msg      string // status line message, cleared on the next key
	msgStyle lipgloss.Style
}

// New returns the root model.
func New(cfg Config) Model {
	cmdline := textinput.New()
	cmdline.CharLimit = 256
	bs := bindings()
	return Model{
		cfg:      cfg,
		bindings: bs,
		commands: commands(),
		prefixes: chordPrefixes(bs),
		stack:    []frame{{page: pageSetup}},
		setup:    newSetup(cfg.Subnets, cfg.Target),
		help:     viewport.New(),
		spinner:  spinner.New(spinner.WithSpinner(spinner.Dot), spinner.WithStyle(activeStyle)),
		cmdline:  cmdline,
	}
}

// Close cancels running scans and waits for nmap to exit, so a root nmap
// is never left running. Call it after the program returns.
func (m Model) Close() {
	m.eachResults(func(r *resultsModel) { r.close() })
}

func (m Model) Init() tea.Cmd {
	return nil
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.resize(msg.Width, msg.Height)
		return m, nil
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	case scanReadyMsg:
		return m.onScanReady(msg)
	case sudoAuthMsg:
		return m.onSudoAuth(msg)
	case scanStartedMsg:
		return m.onScanStarted(msg)
	case scanEventMsg:
		return m.onScanEvent(msg)
	case spinner.TickMsg:
		return m.onSpinnerTick(msg)
	case yankedMsg:
		return m.onYanked(msg)
	}

	// Anything else, such as cursor blinks, goes to the focused input.
	var cmd tea.Cmd
	if m.cmdKind != "" {
		m.cmdline, cmd = m.cmdline.Update(msg)
	} else if m.topPage() == pageSetup {
		m.setup, cmd = m.setup.Update(msg)
	}
	return m, cmd
}

// Layout: the app padding, then the header, a blank line, the body, a
// blank line, and the status line.
const gapLines = 2

// resize sizes the body area and every screen on the stack.
func (m *Model) resize(width, height int) {
	m.width = max(width-appStyle.GetHorizontalFrameSize(), 20)
	chrome := appStyle.GetVerticalFrameSize() + lipgloss.Height(m.header()) + lipgloss.Height(m.statusLine()) + gapLines
	m.height = max(height-chrome, 3)
	for i := range m.stack {
		switch f := &m.stack[i]; f.page {
		case pageResults:
			f.results.resize(m.width, m.height)
		case pageDetail:
			f.detail.resize(m.width, m.height)
		}
	}
	m.help.SetWidth(m.width)
	m.help.SetHeight(m.height)
	m.help.SetContent(helpView(m.bindings, m.commands, m.width))
}

func (m Model) header() string {
	h := activeStyle.Render("netprobe") + dimStyle.Render(" "+m.cfg.Version)
	if m.cfg.Sudo {
		h += dimStyle.Render(" · nmap via sudo")
	}
	return h
}

func (m Model) View() tea.View {
	var body string
	switch f := m.stack[len(m.stack)-1]; f.page {
	case pageSetup:
		body = m.setup.View(m.width)
	case pageResults:
		body = f.results.View(m.spinner.View())
	case pageDetail:
		body = f.detail.View()
	case pageHelp:
		body = m.help.View()
	}
	// Fill the space above the status line, as vim does, and cut lines that
	// do not fit instead of letting the terminal wrap them.
	fit := lipgloss.NewStyle().MaxWidth(m.width)
	body = fit.Height(m.height).MaxHeight(m.height).Render(strings.TrimRight(body, "\n"))
	screen := lipgloss.JoinVertical(lipgloss.Left, m.header(), "", body, "", fit.Render(m.statusLine()))
	v := tea.NewView(appStyle.Render(screen))
	v.AltScreen = true
	v.WindowTitle = "netprobe"
	return v
}

// statusLine renders the bottom line: the command line when it is open,
// otherwise the mode, a message or key hints, and any pending keys.
func (m Model) statusLine() string {
	if m.cmdKind != "" {
		return m.cmdline.View()
	}
	mode, scope := normalBadge.Render(" NORMAL "), m.topPage()
	if scope == pageSetup && m.setup.insert {
		mode, scope = insertBadge.Render(" INSERT "), pageInsert
	}
	text := dimStyle.Render(m.hints(scope, m.width-lipgloss.Width(mode)-4))
	if m.msg != "" {
		text = m.msgStyle.Render(m.msg)
	}
	left := mode + "  " + text
	if m.pending == "" {
		return left
	}
	gap := max(m.width-lipgloss.Width(left)-len(m.pending), 1)
	return left + fmt.Sprintf("%*s", gap+len(m.pending), m.pending)
}

func (m *Model) setMsg(s string, style lipgloss.Style) {
	m.msg, m.msgStyle = s, style
}

func (m *Model) setError(s string) {
	m.setMsg(s, errStyle)
}

// Navigation actions.

func (m Model) back(string) (tea.Model, tea.Cmd) {
	m.pop()
	return m, nil
}

func (m Model) openHelp(string) (tea.Model, tea.Cmd) {
	if m.topPage() == pageHelp {
		return m, nil
	}
	m.help.GotoTop()
	m.push(frame{page: pageHelp})
	return m, nil
}

func (m Model) openDetail(string) (tea.Model, tea.Cmd) {
	h, ok := m.activeResults().selected()
	if !ok {
		return m, nil
	}
	m.push(frame{page: pageDetail, detail: newDetail(h, m.width, m.height)})
	return m, nil
}

// probe opens the setup screen with the selected host as the target.
func (m Model) probe(string) (tea.Model, tea.Cmd) {
	h, ok := m.currentHost()
	if !ok {
		return m, nil
	}
	m.setup.prefill(h.IP())
	m.push(frame{page: pageSetup})
	return m, nil
}

// newScan returns to the setup screen, dropping all results.
func (m Model) newScan(string) (tea.Model, tea.Cmd) {
	m.home()
	return m, nil
}

func (m Model) quitKey(string) (tea.Model, tea.Cmd) {
	return m.quit()
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	now := time.Now()
	m.eachResults(func(r *resultsModel) { r.stop(now) })
	return m, tea.Quit
}
