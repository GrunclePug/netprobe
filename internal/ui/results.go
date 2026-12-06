package ui

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/progress"
	"charm.land/bubbles/v2/table"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

// resultsModel shows a scan's progress and the hosts it found.
type resultsModel struct {
	id       int
	scan     nmap.Scan
	cancel   context.CancelFunc
	ch       <-chan nmap.Event
	running  bool
	canceled bool
	started  time.Time
	elapsed  time.Duration
	progress nmap.Progress
	hosts    []nmap.Host
	summary  string
	down     int
	warnings []string
	err      error
	table    table.Model
	cols     []column // visible columns, chosen by resize
	bar      progress.Model
	width    int
	height   int

	// prev holds the hosts from the previous run of the same scan, for
	// marking new and gone hosts. It is nil on a first run.
	prev []nmap.Host
	gone []nmap.Host
}

func newResults(id int, scan nmap.Scan, cancel context.CancelFunc, now time.Time) resultsModel {
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Foreground(dim).BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(dim)
	styles.Selected = styles.Selected.Foreground(accent)
	return resultsModel{
		id:      id,
		scan:    scan,
		cancel:  cancel,
		running: true,
		started: now,
		table:   table.New(table.WithFocused(true), table.WithStyles(styles)),
		bar:     progress.New(progress.WithWidth(barWidth), progress.WithColors(accent), progress.WithFillCharacters('█', '░'), progress.WithoutPercentage()),
	}
}

// all returns the rows of the table: hosts up, then hosts gone since the
// previous run.
func (r resultsModel) all() []nmap.Host {
	return append(slices.Clip(r.hosts), r.gone...)
}

// selected returns the host under the cursor.
func (r resultsModel) selected() (nmap.Host, bool) {
	all := r.all()
	i := r.table.Cursor()
	if i < 0 || i >= len(all) {
		return nmap.Host{}, false
	}
	return all[i], true
}

// isNew reports whether ip was not up in the previous run.
func (r resultsModel) isNew(ip string) bool {
	return r.prev != nil && !slices.ContainsFunc(r.prev, func(h nmap.Host) bool { return h.IP() == ip })
}

// countNew returns how many hosts were not up in the previous run.
func (r resultsModel) countNew() int {
	n := 0
	for _, h := range r.hosts {
		if r.isNew(h.IP()) {
			n++
		}
	}
	return n
}

// handle applies a scan event.
func (r *resultsModel) handle(ev nmap.Event, now time.Time) {
	switch ev := ev.(type) {
	case nmap.Progress:
		r.progress = ev
	case nmap.HostFound:
		prev, hadPrev := r.selected()
		r.hosts = append(r.hosts, ev.Host)
		slices.SortStableFunc(r.hosts, compareHosts)
		r.setRows()
		if hadPrev {
			for i, h := range r.hosts {
				if h.IP() == prev.IP() {
					r.table.SetCursor(i)
				}
			}
		}
	case nmap.Done:
		r.down, r.warnings = ev.Down, ev.Warnings
		r.finish(ev.Summary, ev.Err, now)
	}
}

func (r *resultsModel) finish(summary string, err error, now time.Time) {
	if !r.running {
		return
	}
	r.running = false
	r.cancel() // nmap has exited or is stopping; release the context
	r.elapsed = now.Sub(r.started)
	// Drop nmap's "Nmap done at <date>; " prefix.
	if _, rest, ok := strings.Cut(summary, "; "); ok && strings.HasPrefix(summary, "Nmap done") {
		summary = rest
	}
	r.summary = summary
	if err != nil && err != context.Canceled {
		r.err = err
	}
	if r.prev != nil && !r.canceled && r.err == nil {
		for _, h := range r.prev {
			if !slices.ContainsFunc(r.hosts, func(u nmap.Host) bool { return u.IP() == h.IP() }) {
				r.gone = append(r.gone, h)
			}
		}
		r.setRows()
	}
	r.resize(r.width, r.height)
}

// stop cancels a running scan, keeping the hosts found so far.
func (r *resultsModel) stop(now time.Time) {
	if !r.running {
		return
	}
	r.canceled = true
	r.finish("", nil, now)
}

// close stops the scan and waits for nmap to exit.
func (r *resultsModel) close() {
	r.stop(time.Now())
	if r.ch == nil {
		return
	}
	timeout := time.After(10 * time.Second)
	for {
		select {
		case _, ok := <-r.ch:
			if !ok {
				return
			}
		case <-timeout:
			return
		}
	}
}

func compareHosts(a, b nmap.Host) int {
	x, errx := netip.ParseAddr(a.IP())
	y, erry := netip.ParseAddr(b.IP())
	if errx != nil || erry != nil {
		return cmp.Compare(a.IP(), b.IP())
	}
	return x.Compare(y)
}

// column is a results table column.
type column int

const (
	colMark column = iota // + new, - gone
	colIP
	colHostname
	colMAC
	colVendor
	colLast // open ports, or latency for host discovery
)

func (r *resultsModel) setRows() {
	all := r.all()
	rows := make([]table.Row, len(all))
	for i, h := range all {
		row := make(table.Row, len(r.cols))
		for j, c := range r.cols {
			row[j] = r.cell(c, i, h)
		}
		rows[i] = row
	}
	r.table.SetRows(rows)
}

// title returns the header of column c.
func (r resultsModel) title(c column) string {
	switch c {
	case colIP:
		return "IP"
	case colHostname:
		return "Hostname"
	case colMAC:
		return "MAC"
	case colVendor:
		return "Vendor"
	case colLast:
		if r.scan.Profile.NoPorts {
			return "Latency"
		}
		return "Open ports"
	}
	return ""
}

// cell returns the text of column c for host h in row i.
func (r resultsModel) cell(c column, i int, h nmap.Host) string {
	gone := i >= len(r.hosts)
	mac, vendor := h.MAC()
	switch c {
	case colMark:
		switch {
		case gone:
			return "-"
		case r.isNew(h.IP()):
			return "+"
		}
		return " "
	case colIP:
		return h.IP()
	case colHostname:
		return h.Hostname()
	case colMAC:
		return mac
	case colVendor:
		return vendor
	}
	switch {
	case gone:
		return "gone"
	case r.scan.Profile.NoPorts:
		return h.Latency()
	}
	return portList(h)
}

func portList(h nmap.Host) string {
	open := h.OpenPorts()
	if len(open) == 0 {
		return "none"
	}
	ids := make([]string, len(open))
	for i, p := range open {
		ids[i] = strconv.Itoa(p.ID)
		if p.Protocol != "tcp" {
			ids[i] += "/" + p.Protocol
		}
	}
	return strings.Join(ids, ",")
}

// Width of the progress bar, when there is room for it.
const (
	barWidth    = 30
	minBarWidth = 5
)

// maxWarnings is the number of nmap warning lines shown.
const maxWarnings = 3

// notes returns the warning and hint lines shown under the status line,
// unstyled.
func (r resultsModel) notes() []string {
	var notes []string
	if r.err == nil {
		for _, w := range r.warnings[:min(len(r.warnings), maxWarnings)] {
			notes = append(notes, "! "+w)
		}
	}
	if !r.running && r.err == nil && !r.canceled && len(r.hosts) == 0 && r.down > 0 &&
		!r.scan.Profile.NoPorts && !r.scan.SkipPing {
		notes = append(notes, "Host seems down. If it blocks ping, turn on skip ping in setup.")
	}
	return notes
}

// Column widths. Each cell also has one column of padding on both sides.
// Hostname, vendor, and the last column grow to fill the table.
var minWidth = map[column]int{
	colMark:     1,
	colIP:       15,
	colHostname: 14,
	colMAC:      17,
	colVendor:   12,
	colLast:     14,
}

const cellPad = 2

// resize fits the table to the body area below the header. On narrow
// terminals it drops columns: MAC first, then vendor, then hostname, so the
// IP and open ports always show.
func (r *resultsModel) resize(width, height int) {
	r.width, r.height = width, height

	show := map[column]bool{colMark: true, colIP: true, colLast: true}
	used := 0
	for c := range show {
		used += minWidth[c] + cellPad
	}
	for _, c := range []column{colHostname, colVendor, colMAC} {
		if used+minWidth[c]+cellPad <= width {
			show[c] = true
			used += minWidth[c] + cellPad
		}
	}
	flex := []column{colLast}
	for _, c := range []column{colHostname, colVendor} {
		if show[c] {
			flex = append(flex, c)
		}
	}
	extra := max(width-used, 0) / len(flex)

	r.cols = nil
	var cols []table.Column
	for _, c := range []column{colMark, colIP, colHostname, colMAC, colVendor, colLast} {
		if !show[c] {
			continue
		}
		w := minWidth[c]
		if slices.Contains(flex, c) {
			w += extra
		}
		r.cols = append(r.cols, c)
		cols = append(cols, table.Column{Title: r.title(c), Width: w})
	}
	// Rows must match the new columns before the table re-renders them.
	cursor := r.table.Cursor()
	r.table.SetRows(nil)
	r.table.SetColumns(cols)
	r.setRows()
	r.table.SetWidth(width)
	r.table.SetHeight(max(height-lipgloss.Height(r.header("")), 3))
	r.table.SetCursor(cursor)
}

// move applies a motion to the table cursor.
func (r *resultsModel) move(mo motion) {
	switch mo {
	case lineDown:
		r.table.MoveDown(1)
	case lineUp:
		r.table.MoveUp(1)
	case top:
		r.table.GotoTop()
	case bottom:
		r.table.GotoBottom()
	}
}

// find returns the next row after the cursor, in direction dir (1 or -1),
// whose host matches pattern in any field, shown or not. It wraps around
// the ends of the table and reports whether it did.
func (r resultsModel) find(pattern string, dir int) (idx int, wrapped, ok bool) {
	all := r.all()
	n := len(all)
	for step := 1; step <= n; step++ {
		i := r.table.Cursor() + dir*step
		if i >= n || i < 0 {
			wrapped = true
		}
		i = (i%n + n) % n
		h := all[i]
		mac, vendor := h.MAC()
		if smartMatch(strings.Join([]string{h.IP(), h.Hostname(), mac, vendor, portList(h)}, " "), pattern) {
			return i, wrapped, true
		}
	}
	return 0, false, false
}

// header renders everything above the table, ending with a blank line.
// The command and nmap's notes wrap, so their ends show, unless that
// would leave less than this many lines for the table: its header and one
// row. Then they are cut at the width, and notes that still do not fit
// are left out.
const minTable = 3

func (r resultsModel) header(spinner string) string {
	notes := r.notes()
	h := r.headerLines(spinner, notes, true)
	if lipgloss.Height(h)+minTable <= r.height {
		return h
	}
	for {
		h = r.headerLines(spinner, notes, false)
		if len(notes) == 0 || lipgloss.Height(h)+minTable <= r.height {
			return h
		}
		notes = notes[:len(notes)-1]
	}
}

// headerLines renders the header with notes, wrapping the command and
// notes to the width or cutting them at it. The title repeats the targets
// of the command, so it is always cut.
func (r resultsModel) headerLines(spinner string, notes []string, wrap bool) string {
	cut := lipgloss.NewStyle().MaxWidth(r.width)
	line := func(s string, style lipgloss.Style) string {
		if wrap {
			return hang(s, r.width, 0, 2, style) + "\n"
		}
		return cut.Render(style.Render(s)) + "\n"
	}
	var b strings.Builder
	title := boldStyle.Render(r.scan.Profile.Name) + dimStyle.Render(" · "+strings.Join(r.scan.Targets, " "))
	b.WriteString(cut.Render(title) + "\n")
	b.WriteString(line("$ "+r.scan.String(), cmdStyle) + "\n")
	b.WriteString(r.status(spinner) + "\n")
	for _, n := range notes {
		b.WriteString(line(n, warnStyle))
	}
	return b.String() + "\n"
}

func (r resultsModel) View(spinner string) string {
	body := r.table.View()
	if len(r.all()) == 0 {
		switch {
		case r.running:
			body = dimStyle.Render("Waiting for hosts...")
		case r.err == nil:
			body = "No hosts up."
		default:
			body = ""
		}
	}
	return r.header(spinner) + body
}

func (r resultsModel) status(spinner string) string {
	found := fmt.Sprintf("%d up", len(r.hosts))
	if r.prev != nil {
		found += fmt.Sprintf(" · %d new", r.countNew())
		if !r.running {
			found += fmt.Sprintf(" · %d gone", len(r.gone))
		}
	}
	var line string
	switch {
	case r.running:
		task := r.progress.Task
		if task == "" {
			task = "Starting"
		}
		// The percentage and counts always show. On a narrow terminal the
		// elapsed time goes first, then the estimate, then the end of the
		// task name; the bar takes whatever room is left.
		pct := fmt.Sprintf(" %3.0f%%", r.progress.Percent)
		counts := "  · " + found
		var eta string
		if r.progress.Remaining > 0 {
			eta = fmt.Sprintf("  ~%s left", r.progress.Remaining)
		}
		elapsed := " · " + r.elapsed.Truncate(time.Second).String()
		width := func() int {
			return lipgloss.Width(spinner + task + "  " + pct + eta + counts + elapsed)
		}
		if width() > r.width {
			elapsed = ""
		}
		if width() > r.width {
			eta = ""
		}
		if over := width() - r.width; over > 0 {
			task = truncate(task, lipgloss.Width(task)-over)
		}
		line = spinner + task + "  "
		if w := min(barWidth, r.width-width()); w >= minBarWidth {
			bar := r.bar
			bar.SetWidth(w)
			line += bar.ViewAs(r.progress.Percent / 100)
		}
		line += pct + dimStyle.Render(eta+counts+elapsed)
	case r.err != nil:
		line = errStyle.Render("✗ " + r.err.Error())
	case r.canceled:
		line = warnStyle.Render("■ Canceled") + dimStyle.Render(" · "+found+" · "+r.elapsed.Truncate(time.Second).String())
	default:
		summary := r.summary
		if summary == "" || r.prev != nil {
			// A rescan reports host changes rather than nmap's summary.
			summary = found + dimStyle.Render(" · "+r.elapsed.Round(10*time.Millisecond).String())
		}
		line = okStyle.Render("✓ ") + summary
	}
	return line
}
