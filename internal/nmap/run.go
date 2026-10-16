package nmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Event is sent on the channel returned by Runner.Start.
// It is one of Progress, HostFound, or Done.
type Event interface{ isEvent() }

func (Progress) isEvent()  {}
func (HostFound) isEvent() {}
func (Done) isEvent()      {}

// Progress reports nmap's progress through its current task.
type Progress struct {
	Task      string
	Percent   float64
	Remaining time.Duration
}

// HostFound reports a host that is up.
type HostFound struct {
	Host Host
}

// Done is the last event of a scan.
type Done struct {
	Summary string
	// Down counts the hosts nmap found down.
	Down int
	// Warnings are the lines nmap printed to stderr.
	Warnings []string
	Err      error
}

// Runner runs nmap.
type Runner struct {
	// Bin is the nmap binary.
	Bin string
	// Wrap is a command prefix that nmap runs under, such as
	// {"sudo", "-n", "--"}. It may be empty.
	Wrap []string
}

// Start runs the scan and streams its events on the returned channel.
// The channel is closed after Done is sent. Cancelling ctx stops nmap.
func (r Runner) Start(ctx context.Context, s Scan) (<-chan Event, error) {
	argv := append(slices.Clone(r.Wrap), r.Bin)
	argv = append(argv, s.Args()...)
	argv = append(argv, "-oX", "-", "--stats-every", "2s", "--noninteractive")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// Run in a separate process group so a wrapper such as sudo relays our
	// SIGTERM to nmap; sudo ignores signals sent from the command's own
	// process group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("nmap stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start nmap: %w", err)
	}

	ch := make(chan Event)
	go func() {
		defer close(ch)
		send := func(ev Event) bool {
			select {
			case ch <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}
		fin, derr := decode(stdout, send)
		// Drain whatever is left so nmap never blocks on a full pipe.
		io.Copy(io.Discard, stdout)
		werr := cmd.Wait()

		done := Done{Summary: fin.Summary, Down: fin.Down, Warnings: lines(stderr.String())}
		switch {
		case ctx.Err() != nil:
			done.Err = context.Canceled
		case werr != nil:
			done.Err = nmapError(fin.ErrorMsg, done.Warnings, werr)
		case derr != nil:
			done.Err = fmt.Errorf("read nmap output: %w", derr)
		case fin.ErrorMsg != "":
			done.Err = errors.New(fin.ErrorMsg)
		case fin.HasHosts && fin.Up+fin.Down == 0:
			// nmap exits 0 when no target resolves; the reason is on stderr.
			done.Err = nmapError("", done.Warnings, errors.New("no targets were scanned"))
		}
		send(done)
	}()
	return ch, nil
}

// nmapError builds the most useful error message for a failed nmap run.
func nmapError(xmlMsg string, stderr []string, err error) error {
	if xmlMsg != "" {
		return errors.New(xmlMsg)
	}
	// Drop nmap's generic follow-up when it already said why.
	if len(stderr) > 1 {
		stderr = slices.DeleteFunc(slices.Clone(stderr), func(l string) bool {
			return strings.HasPrefix(l, "WARNING: No targets were specified")
		})
	}
	if len(stderr) > 0 {
		return errors.New(strings.Join(stderr[max(0, len(stderr)-3):], " "))
	}
	return fmt.Errorf("nmap: %w", err)
}

// lines returns the non-empty, trimmed lines of s.
func lines(s string) []string {
	var out []string
	for l := range strings.Lines(s) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

type finished struct {
	Summary  string `xml:"summary,attr"`
	ErrorMsg string `xml:"errormsg,attr"`
	// From the <hosts> element that follows <finished>.
	HasHosts bool `xml:"-"`
	Up       int  `xml:"-"`
	Down     int  `xml:"-"`
}

// decode reads nmap XML from r and emits events until EOF or until emit
// returns false.
func decode(r io.Reader, emit func(Event) bool) (finished, error) {
	var fin finished
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return fin, nil
		}
		if err != nil {
			return fin, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var ev Event
		switch se.Name.Local {
		case "host":
			var h Host
			if err := dec.DecodeElement(&h, &se); err != nil {
				return fin, err
			}
			if h.Status.State == "up" {
				ev = HostFound{Host: h}
			}
		case "taskbegin":
			ev = Progress{Task: attr(se, "task")}
		case "taskprogress":
			p := Progress{Task: attr(se, "task")}
			p.Percent, _ = strconv.ParseFloat(attr(se, "percent"), 64)
			if sec, err := strconv.Atoi(attr(se, "remaining")); err == nil {
				p.Remaining = time.Duration(sec) * time.Second
			}
			ev = p
		case "finished":
			if err := dec.DecodeElement(&fin, &se); err != nil {
				return fin, err
			}
		case "hosts":
			fin.HasHosts = true
			fin.Up, _ = strconv.Atoi(attr(se, "up"))
			fin.Down, _ = strconv.Atoi(attr(se, "down"))
		}
		if ev != nil && !emit(ev) {
			return fin, nil
		}
	}
}

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}
