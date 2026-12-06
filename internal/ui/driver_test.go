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
// runner does. Drain such a scan only after cancelling it, or the driver
// blocks waiting for nmap.
type fakeScanner struct {
	mu      sync.Mutex
	scripts [][]nmap.Event
	started []nmap.Scan
	err     error // returned by Start instead of a channel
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
	ch := make(chan nmap.Event, len(evs)+1)
	for _, ev := range evs {
		ch <- ev
	}
	if len(evs) > 0 {
		if _, ok := evs[len(evs)-1].(nmap.Done); ok {
			close(ch)
			return ch, nil
		}
	}
	go func() {
		<-ctx.Done()
		ch <- nmap.Done{Err: context.Canceled}
		close(ch)
	}()
	return ch, nil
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
type driver struct {
	t       *testing.T
	m       Model
	queue   []tea.Cmd
	effects []tea.Msg
	ticks   int
	quit    bool
}

// maxSteps bounds a drain, so a command loop fails the test instead of
// hanging it.
const maxSteps = 1000

func newDriver(t *testing.T, m Model) *driver {
	return &driver{t: t, m: m}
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
	if cmd != nil {
		d.queue = append(d.queue, cmd)
	}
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
		cmd := d.queue[0]
		d.queue = d.queue[1:]
		switch msg := cmd().(type) {
		case nil:
		case tea.BatchMsg:
			var cmds []tea.Cmd
			for _, c := range msg {
				if c != nil {
					cmds = append(cmds, c)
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
