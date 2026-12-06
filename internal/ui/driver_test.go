package ui

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/netif"
	"github.com/grunclepug/netprobe/internal/nmap"
)

// fakeScanner stands in for nmap. Each Start returns the next script of
// events on a buffered channel. A script ending in nmap.Done is closed
// after it, so reading it never blocks. A script without one is a scan
// still running: after its events the channel waits for ctx to be
// cancelled, then sends the cancellation Done and closes, as the real
// runner does. The driver fails a test that would read past the events of
// a running scan, rather than block waiting for nmap.
type fakeScanner struct {
	mu      sync.Mutex
	scripts [][]nmap.Event
	started []nmap.Scan
	runs    []fakeRun
	err     error // returned by Start instead of a channel
}

// fakeRun is a scan the fake started.
type fakeRun struct {
	ctx      context.Context
	ch       chan nmap.Event
	finished bool // the script ended in Done, so ch is closed
}

func (f *fakeScanner) Start(ctx context.Context, s nmap.Scan) (<-chan nmap.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, s)
	if f.err != nil {
		return nil, f.err
	}
	evs := []nmap.Event{nmap.Done{}}
	if len(f.scripts) > 0 {
		evs, f.scripts = f.scripts[0], f.scripts[1:]
	}
	run := fakeRun{ctx: ctx, ch: make(chan nmap.Event, len(evs)+1)}
	for _, ev := range evs {
		run.ch <- ev
	}
	if len(evs) > 0 {
		_, run.finished = evs[len(evs)-1].(nmap.Done)
	}
	if run.finished {
		close(run.ch)
	} else {
		go func() {
			<-ctx.Done()
			run.ch <- nmap.Done{Err: context.Canceled}
			close(run.ch)
		}()
	}
	f.runs = append(f.runs, run)
	return run.ch, nil
}

// canceled reports whether the context of the i-th scan started was
// cancelled.
func (f *fakeScanner) canceled(i int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return i < len(f.runs) && f.runs[i].ctx.Err() != nil
}

// wouldBlock reports whether reading ch would wait for a scan that is
// still running: ch is one of the fake's, every scripted event has been
// read, and nothing has cancelled the scan.
func (f *fakeScanner) wouldBlock(ch <-chan nmap.Event) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, run := range f.runs {
		if run.ch == ch {
			return !run.finished && len(run.ch) == 0 && run.ctx.Err() == nil
		}
	}
	return false
}

// script queues the events of the next scan.
func (f *fakeScanner) script(evs ...nmap.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, evs)
}

func (f *fakeScanner) scans() []nmap.Scan {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]nmap.Scan(nil), f.started...)
}

// noBlink makes a text input's virtual cursor static, so focusing it never
// starts a blink timer.
func noBlink(in *textinput.Model) {
	st := in.Styles()
	st.Cursor.Blink = false
	in.SetStyles(st)
}

// testModel returns a root model wired to scanner, with cursor blink off,
// sized to w×h. Sudo is always off, so nothing runs sudo, and the clipboard
// tools are hidden, so a yank never reaches the real desktop clipboard
// unless the test installs fakeClipboard.
func testModel(t *testing.T, scanner Scanner, target string, w, h int) Model {
	t.Helper()
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	m := New(Config{
		Runner:  scanner,
		Version: "test",
		Subnets: []netif.Subnet{{Iface: "eth0", Prefix: netip.MustParsePrefix("10.0.0.0/24")}},
		Target:  target,
	})
	noBlink(&m.setup.custom)
	noBlink(&m.setup.ports)
	noBlink(&m.cmdline)
	return update(t, m, tea.WindowSizeMsg{Width: w, Height: h})
}

// driver runs a model the way tea.Program does, but synchronously and in
// order: each message goes through Update, and the commands it returns are
// run one at a time, their messages fed back, until none are left. Batches
// are flattened in order. Nothing sleeps:
//
//   - The command returned for a spinner tick is a timer (tea.Tick); it is
//     dropped, and ticks counts the ticks delivered instead.
//   - Messages only a real program acts on (tea.QuitMsg, clipboard and exec
//     requests) are recorded in effects, not sent back to the model.
//   - The command returned for a scan event reads the scan's next event.
//     If that would wait for a running scan on the fake scanner, the test
//     fails instead of hanging.
type driver struct {
	t       *testing.T
	m       Model
	queue   []queued
	effects []tea.Msg
	ticks   int
	quit    bool
	chans   map[int]<-chan nmap.Event // event channel of each scan, by id
}

// queued is a command waiting to run. read is set when it reads the next
// event of a scan.
type queued struct {
	cmd  tea.Cmd
	read <-chan nmap.Event
}

// maxSteps bounds a drain, so a command loop fails the test instead of
// hanging it.
const maxSteps = 1000

func newDriver(t *testing.T, m Model) *driver {
	return &driver{t: t, m: m, chans: map[int]<-chan nmap.Event{}}
}

// send delivers msgs one by one, draining the commands of each. To stop
// partway through a scan that is still running, deliver the message and
// use until instead.
func (d *driver) send(msgs ...tea.Msg) *driver {
	d.t.Helper()
	for _, msg := range msgs {
		d.deliver(msg)
		d.drain(nil)
	}
	return d
}

// keys types s, one key press per rune.
func (d *driver) keys(s string) *driver {
	d.t.Helper()
	return d.send(keys(s)...)
}

// deliver passes one message to Update and queues its command.
func (d *driver) deliver(msg tea.Msg) {
	d.t.Helper()
	if _, ok := msg.(tea.QuitMsg); ok {
		d.quit = true
		d.effects = append(d.effects, msg)
		return
	}
	next, cmd := d.m.Update(msg)
	d.m = next.(Model)
	if _, ok := msg.(spinner.TickMsg); ok {
		d.ticks++
		return
	}
	if cmd == nil {
		return
	}
	q := queued{cmd: cmd}
	switch msg := msg.(type) {
	case scanStartedMsg:
		d.chans[msg.id] = msg.ch
		q.read = msg.ch
	case scanEventMsg:
		q.read = d.chans[msg.id]
	}
	d.queue = append(d.queue, q)
}

// drain runs queued commands until none are left, or until stop reports
// true for a message just delivered; the rest stay queued for the next
// drain.
func (d *driver) drain(stop func(tea.Msg) bool) {
	d.t.Helper()
	for steps := 0; len(d.queue) > 0 && !d.quit; steps++ {
		if steps == maxSteps {
			d.t.Fatalf("commands still running after %d steps", maxSteps)
		}
		q := d.queue[0]
		if f, ok := d.m.cfg.Runner.(*fakeScanner); ok && q.read != nil && f.wouldBlock(q.read) {
			d.t.Fatal("the next event of a running scan would block: stop with until, or cancel the scan first")
		}
		d.queue = d.queue[1:]
		switch msg := q.cmd().(type) {
		case nil:
		case tea.BatchMsg:
			var cmds []queued
			for _, c := range msg {
				if c != nil {
					cmds = append(cmds, queued{cmd: c})
				}
			}
			d.queue = append(cmds, d.queue...)
		case tea.QuitMsg:
			d.deliver(msg)
		case spinner.TickMsg, scanReadyMsg, sudoAuthMsg, scanStartedMsg, scanEventMsg, yankedMsg:
			d.deliver(msg)
			if stop != nil && stop(msg) {
				return
			}
		default:
			// A request for the program itself, such as setting the
			// clipboard or running a process.
			d.effects = append(d.effects, msg)
		}
	}
}

// until drains until stop matches a delivered message, failing the test
// if the commands run out first.
func (d *driver) until(stop func(tea.Msg) bool) *driver {
	d.t.Helper()
	matched := false
	d.drain(func(msg tea.Msg) bool {
		matched = stop(msg)
		return matched
	})
	if !matched {
		d.t.Fatal("commands ran out before the expected message")
	}
	return d
}

// view renders the root model.
func (d *driver) view() string {
	return d.m.View().Content
}
