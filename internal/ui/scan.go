package ui

import (
	"context"
	"slices"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
	"github.com/grunclepug/netprobe/internal/sudo"
)

// scanRequest asks for a scan to start once sudo credentials are fresh.
type scanRequest struct {
	scan nmap.Scan
	// replace is the id of the results a rescan replaces and compares
	// against, or 0 for a new scan.
	replace int
}

// Messages of the scan lifecycle: request → ready (sudo checked, or
// re-authenticated) → started → events until nmap.Done.
type (
	scanReadyMsg struct {
		req scanRequest
		err error
	}
	sudoAuthMsg struct {
		req scanRequest
		err error
	}
	scanStartedMsg struct {
		id  int
		ch  <-chan nmap.Event
		err error
	}
	scanEventMsg struct {
		id int
		ev nmap.Event
	}
)

// requestScan refreshes sudo credentials, then starts the scan.
func (m Model) requestScan(req scanRequest) (tea.Model, tea.Cmd) {
	useSudo := m.cfg.Sudo
	return m, func() tea.Msg {
		var err error
		if useSudo {
			err = sudo.Refresh(context.Background())
		}
		return scanReadyMsg{req: req, err: err}
	}
}

func (m Model) onScanReady(msg scanReadyMsg) (tea.Model, tea.Cmd) {
	if msg.err == nil {
		return m.startScan(msg.req)
	}
	// Credentials expired: suspend the UI and ask for the password.
	return m, tea.ExecProcess(sudo.AuthCmd(), func(err error) tea.Msg {
		return sudoAuthMsg{req: msg.req, err: err}
	})
}

func (m Model) onSudoAuth(msg sudoAuthMsg) (tea.Model, tea.Cmd) {
	if msg.err != nil {
		m.setError("sudo authentication failed: nmap needs root")
		return m, nil
	}
	return m.startScan(msg.req)
}

// startScan creates the results for a scan and starts nmap. A rescan
// replaces the results it came from; a new scan is pushed, replacing the
// setup screen of a probe.
func (m Model) startScan(req scanRequest) (tea.Model, tea.Cmd) {
	m.nextID++
	ctx, cancel := context.WithCancel(context.Background())
	r := newResults(m.nextID, req.scan, cancel, time.Now())
	if req.replace != 0 {
		old := m.resultsByID(req.replace)
		if old == nil {
			// The results were closed while sudo was being checked.
			cancel()
			return m, nil
		}
		r.prev = slices.Clone(old.hosts)
		r.resize(m.width, m.height)
		*old = r
	} else {
		r.resize(m.width, m.height)
		f := frame{page: pageResults, results: r}
		if m.probing() {
			*m.top() = f
		} else {
			m.push(f)
		}
	}
	return m, tea.Batch(startCmd(ctx, m.cfg.Runner, r.id, req.scan), m.spinner.Tick)
}

func startCmd(ctx context.Context, r nmap.Runner, id int, scan nmap.Scan) tea.Cmd {
	return func() tea.Msg {
		ch, err := r.Start(ctx, scan)
		return scanStartedMsg{id: id, ch: ch, err: err}
	}
}

func waitEvent(id int, ch <-chan nmap.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return scanEventMsg{id: id, ev: nmap.Done{}}
		}
		return scanEventMsg{id: id, ev: ev}
	}
}

func (m Model) onScanStarted(msg scanStartedMsg) (tea.Model, tea.Cmd) {
	r := m.resultsByID(msg.id)
	if r == nil {
		return m, nil
	}
	if msg.err != nil {
		r.finish("", msg.err, time.Now())
		return m, nil
	}
	r.ch = msg.ch
	return m, waitEvent(msg.id, msg.ch)
}

func (m Model) onScanEvent(msg scanEventMsg) (tea.Model, tea.Cmd) {
	r := m.resultsByID(msg.id)
	if r == nil {
		return m, nil
	}
	r.handle(msg.ev, time.Now())
	if _, ok := msg.ev.(nmap.Done); ok {
		return m, nil
	}
	return m, waitEvent(msg.id, r.ch)
}

func (m Model) onSpinnerTick(msg spinner.TickMsg) (tea.Model, tea.Cmd) {
	running := false
	m.eachResults(func(r *resultsModel) {
		if r.running {
			running = true
			r.elapsed = time.Since(r.started)
		}
	})
	if !running {
		return m, nil
	}
	var cmd tea.Cmd
	m.spinner, cmd = m.spinner.Update(msg)
	return m, cmd
}

func (m Model) scanFromSetup(string) (tea.Model, tea.Cmd) {
	scan, err := m.setup.scan()
	if err != nil {
		m.setError(err.Error())
		return m, nil
	}
	return m.requestScan(scanRequest{scan: scan})
}

func (m Model) scanFromInsert(k string) (tea.Model, tea.Cmd) {
	m.setup.normal()
	return m.scanFromSetup(k)
}

// rescan runs the active scan again.
func (m Model) rescan(string) (tea.Model, tea.Cmd) {
	r := m.activeResults()
	return m.requestScan(scanRequest{scan: r.scan, replace: r.id})
}

func (m Model) cancelScan(string) (tea.Model, tea.Cmd) {
	m.activeResults().stop(time.Now())
	return m, nil
}
