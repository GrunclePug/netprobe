package ui

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/grunclepug/netprobe/internal/nmap"
)

var ansiSeq = regexp.MustCompile("\x1b\\[[0-9;:?]*[a-zA-Z]")

// plain strips colors and styles from rendered text.
func plain(s string) string { return ansiSeq.ReplaceAllString(s, "") }

// checkFits fails unless view fits in w×h cells: no more than h lines and
// no line wider than w.
func checkFits(t *testing.T, name, view string, w, h int) {
	t.Helper()
	lines := strings.Split(view, "\n")
	if len(lines) > h {
		t.Errorf("%s at %d×%d: %d lines:\n%s", name, w, h, len(lines), plain(view))
	}
	for i, l := range lines {
		if lw := lipgloss.Width(l); lw > w {
			t.Errorf("%s at %d×%d: line %d is %d wide: %q", name, w, h, i, lw, plain(l))
		}
	}
}

// checkShows fails unless the plain text of view contains each of want.
func checkShows(t *testing.T, name, view string, want ...string) {
	t.Helper()
	text := plain(view)
	for _, s := range want {
		if !strings.Contains(text, s) {
			t.Errorf("%s: %q not shown in:\n%s", name, s, text)
		}
	}
}

// longHost has open ports and a hostname wider than its column.
func longHost() nmap.Host {
	h := host("10.0.0.1", port(22, "ssh", "", "open"), port(443, "https", "", "open"))
	h.Hostnames[0].Name = "a-really-long-hostname.example.internal.lan"
	return h
}

const longTarget = "10.0.0.0/24 10.0.1.0/24 10.0.2.0/24 10.0.3.0/24 far.away.example"

// Every screen of the root view fits the terminal, at the standard size
// and a narrow one, and shows what matters on it.
func TestViewFits(t *testing.T) {
	type screen struct {
		name string
		// open drives a fresh model to the screen.
		open func(d *driver)
		want []string
		// wide is shown at 80 columns only.
		wide []string
	}
	warning := "Warning: " + strings.Repeat("a long nmap warning that wraps ", 4) + "END"
	finish := func(target string, profileKeys string, evs ...nmap.Event) func(d *driver) {
		return func(d *driver) {
			d.m.cfg.Runner.(*fakeScanner).script(evs...)
			if target != "" {
				d.keys("i").keys(target).send(key(tea.KeyEscape))
			}
			if profileKeys != "" {
				d.send(key(tea.KeyTab)).keys(profileKeys)
			}
			d.send(key(tea.KeyEnter))
		}
	}
	screens := []screen{
		{
			name: "setup",
			open: func(*driver) {},
			want: []string{"TARGET", "eth0", "PROFILE", "Discover hosts", "COMMAND", "$ nmap -sn -T4 10.0.0.0/24", "NORMAL", "q quit"},
		},
		{
			name: "setup insert, long target",
			open: func(d *driver) { d.keys("i").keys(longTarget) },
			// The wrapped command shows every target.
			want: []string{"INSERT", "$ nmap -sn -T4 10.0.0.0/24", "far.away.example"},
		},
		{
			name: "command line",
			open: func(d *driver) { d.keys(":%y") },
			want: []string{":%y", "TARGET"},
		},
		{
			name: "help",
			open: func(d *driver) { d.keys("?") },
			// Descriptions wrap instead of being cut.
			want: []string{"EVERYWHERE", "command line: :%y+ copies", "everything, :q quits", "esc close"},
		},
		{
			name: "results running",
			open: func(d *driver) {
				d.m.cfg.Runner.(*fakeScanner).script(nmap.Progress{Task: "Ping Scan", Percent: 40}, nmap.HostFound{Host: longHost()})
				d.deliver(key(tea.KeyEnter))
				d.until(func(msg tea.Msg) bool {
					ev, ok := msg.(scanEventMsg)
					_, found := ev.ev.(nmap.HostFound)
					return ok && found
				})
			},
			want: []string{"Discover hosts", "Ping Scan", "40%", "1 up", "IP", "10.0.0.1"},
			wide: []string{"░", "esc cancel"},
		},
		{
			name: "results done, long target and warnings",
			open: finish(longTarget, "", nmap.HostFound{Host: longHost()}, nmap.HostFound{Host: host("10.0.0.2")},
				nmap.Done{Summary: "Nmap done at today; 1024 IP addresses (2 hosts up) scanned in 3.00 seconds", Warnings: []string{warning}}),
			// The command and warnings wrap, so their ends show.
			want: []string{"✓ 1024 IP addresses (2 hosts up)", "far.away.example", "END", "IP", "Latency", "10.0.0.1", "10.0.0.2"},
			wide: []string{"Hostname", "Vendor", "a-really-long-ho", "host2"},
		},
		{
			name: "results of a port scan",
			open: finish("", "j", nmap.HostFound{Host: longHost()}, nmap.Done{}),
			want: []string{"Quick ports", "Open ports", "10.0.0.1", "22,443"},
		},
		{
			name: "results failed",
			open: finish("", "", nmap.Done{Err: errFake("nmap: Failed to resolve target")}),
			want: []string{"✗ nmap: Failed to resolve target"},
		},
		{
			name: "details",
			open: func(d *driver) {
				finish("", "", nmap.HostFound{Host: longHost()}, nmap.Done{})(d)
				d.keys("l")
			},
			want: []string{"10.0.0.1", "PORT", "22/tcp", "open", "ssh", "443/tcp"},
		},
		{
			name: "probe setup",
			open: func(d *driver) {
				finish("", "", nmap.HostFound{Host: longHost()}, nmap.Done{})(d)
				d.keys("p")
			},
			want: []string{"custom  10.0.0.1", "Standard", "$ nmap -T4 -sV 10.0.0.1"},
			wide: []string{"esc back"},
		},
	}
	for _, size := range []struct{ w, h int }{{80, 24}, {50, 24}} {
		for _, s := range screens {
			d := newDriver(t, testModel(t, &fakeScanner{}, "", size.w, size.h))
			s.open(d)
			name := s.name
			view := d.view()
			checkFits(t, name, view, size.w, size.h)
			checkShows(t, name, view, s.want...)
			if size.w >= 80 {
				checkShows(t, name, view, s.wide...)
			}
			d.m.Close()
		}
	}
}

type errFake string

func (e errFake) Error() string { return string(e) }

// The results table drops columns as the terminal narrows, and the header
// row lines up with the cells under it.
func TestViewTableColumns(t *testing.T) {
	tests := []struct {
		w       int
		headers []string
		hidden  []string
	}{
		{120, []string{"IP", "Hostname", "MAC", "Vendor", "Open ports"}, nil},
		{80, []string{"IP", "Hostname", "Vendor", "Open ports"}, []string{"MAC"}},
		{60, []string{"IP", "Hostname", "Open ports"}, []string{"MAC", "Vendor"}},
		{50, []string{"IP", "Open ports"}, []string{"MAC", "Vendor", "Hostname"}},
	}
	for _, tt := range tests {
		f := &fakeScanner{}
		f.script(nmap.HostFound{Host: longHost()}, nmap.Done{})
		d := newDriver(t, testModel(t, f, "10.0.0.1", tt.w, 24))
		d.send(key(tea.KeyTab)).keys("j").send(key(tea.KeyEnter))
		view := plain(d.view())
		checkFits(t, "table", d.view(), tt.w, 24)

		var header, row string
		for l := range strings.Lines(view) {
			switch {
			case header == "" && strings.Contains(l, " IP "):
				header = l
			case header != "" && strings.Contains(l, "10.0.0.1 "):
				row = l
			}
		}
		if header == "" || row == "" {
			t.Fatalf("width %d: no table header or row:\n%s", tt.w, view)
		}
		for _, h := range tt.headers {
			if !strings.Contains(header, h) {
				t.Errorf("width %d: header %q lacks %q", tt.w, header, h)
			}
		}
		for _, h := range tt.hidden {
			if strings.Contains(header, h) {
				t.Errorf("width %d: header %q shows %q", tt.w, header, h)
			}
		}
		// IP and open ports start in the same cell column as their titles.
		for title, cell := range map[string]string{"IP": "10.0.0.1", "Open ports": "22,443"} {
			hi := lipgloss.Width(header[:strings.Index(header, title)])
			ci := lipgloss.Width(row[:strings.Index(row, cell)])
			if hi != ci {
				t.Errorf("width %d: %q at %d under %q at %d", tt.w, cell, ci, title, hi)
			}
		}
	}
}

// Resizing re-lays out the screen on top and the ones under it: the open
// help re-wraps its descriptions, and the results keep the selected host
// in view however much the command and warnings wrap.
func TestViewResize(t *testing.T) {
	warning := "Warning: " + strings.Repeat("a long nmap warning that wraps ", 5) + "END"
	f := &fakeScanner{}
	f.script(nmap.HostFound{Host: longHost()}, nmap.Done{Warnings: []string{warning, warning, warning}})
	d := newDriver(t, testModel(t, f, longTarget, 120, 40))
	d.send(key(tea.KeyEnter)).keys("?")
	for _, size := range []struct{ w, h int }{{80, 24}, {50, 24}, {40, 14}, {120, 40}} {
		d.send(tea.WindowSizeMsg{Width: size.w, Height: size.h})
		checkFits(t, "help after resize", d.view(), size.w, size.h)
		// The help was opened wider, so this shows it wrapped again.
		checkShows(t, fmt.Sprintf("help after resize to %d", size.w), d.view(), "command line:", "copies", ":q quits")
		d.keys("q")
		name := fmt.Sprintf("results after resize to %d×%d", size.w, size.h)
		checkFits(t, name, d.view(), size.w, size.h)
		checkShows(t, name, d.view(), "IP", "10.0.0.1")
		// At 14 rows the warnings give way to the table.
		if size.h >= 24 {
			checkShows(t, name, d.view(), "! Warning")
		}
		d.keys("?")
	}
}

// A running scan keeps its percentage and host count on a narrow terminal,
// giving up the elapsed time, estimate, bar, and end of the task first.
func TestViewProgressNarrow(t *testing.T) {
	tests := []struct {
		w      int
		want   []string
		hidden []string
	}{
		{120, []string{"SYN Stealth Scan", "░", "40%", "~2h3m4s left", "· 1 up · 0s"}, nil},
		{80, []string{"SYN Stealth Scan", "40%", "~2h3m4s left", "· 1 up"}, nil},
		{50, []string{"SYN Stealth Scan", "40%", "· 1 up"}, []string{"left", "0s"}},
		{30, []string{"SYN Ste", "40%", "· 1 up"}, []string{"░", "left"}},
	}
	for _, tt := range tests {
		f := &fakeScanner{}
		f.script(nmap.Progress{Task: "SYN Stealth Scan", Percent: 40, Remaining: 2*time.Hour + 3*time.Minute + 4*time.Second},
			nmap.HostFound{Host: host("10.0.0.1")})
		d := newDriver(t, testModel(t, f, "", tt.w, 24))
		d.deliver(key(tea.KeyEnter))
		d.until(isEvent[nmap.HostFound])
		name := fmt.Sprintf("progress at %d", tt.w)
		checkFits(t, name, d.view(), tt.w, 24)
		checkShows(t, name, d.view(), tt.want...)
		for _, s := range tt.hidden {
			if strings.Contains(plain(d.view()), s) {
				t.Errorf("%s: %q shown:\n%s", name, s, plain(d.view()))
			}
		}
		d.m.Close()
	}
}

// The status line keeps to one line: hints that do not fit are dropped,
// and pending chord keys show at the right edge.
func TestViewStatusLine(t *testing.T) {
	for _, w := range []int{80, 50} {
		d := newDriver(t, testModel(t, &fakeScanner{}, "", w, 24))
		d.keys("g")
		lines := strings.Split(d.view(), "\n")
		status := plain(lines[len(lines)-2])
		if !strings.HasPrefix(strings.TrimSpace(status), "NORMAL") || !strings.HasSuffix(strings.TrimRight(status, " "), "g") {
			t.Errorf("width %d: status line %q", w, status)
		}
		checkFits(t, "pending chord", d.view(), w, 24)
	}
	// A long message is cut to the width.
	d := newDriver(t, testModel(t, &fakeScanner{}, "", 50, 24))
	d.m.setError(strings.Repeat("error ", 20))
	checkFits(t, "long message", d.view(), 50, 24)
}
