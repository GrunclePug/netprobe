// Command netprobe is a terminal UI for running common nmap scans.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/grunclepug/netprobe/internal/netif"
	"github.com/grunclepug/netprobe/internal/nmap"
	"github.com/grunclepug/netprobe/internal/sudo"
	"github.com/grunclepug/netprobe/internal/ui"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "netprobe:", err)
		os.Exit(1)
	}
}

func run() error {
	nmapBin := flag.String("nmap", "nmap", "path to the nmap binary")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: netprobe [flags] [target]\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *version {
		fmt.Println("netprobe", Version)
		return nil
	}

	if _, err := exec.LookPath(*nmapBin); err != nil {
		return fmt.Errorf("nmap not found (install it or pass -nmap): %w", err)
	}
	runner := nmap.Runner{Bin: *nmapBin}
	cfg := ui.Config{
		Sudo:    sudo.Needed(),
		Version: Version,
		Target:  strings.Join(flag.Args(), " "),
	}
	if cfg.Sudo {
		if err := authenticate(); err != nil {
			return err
		}
		// sudo resolves a bare "nmap" through its secure_path, so a binary
		// planted in a user-writable PATH directory never runs as root.
		runner.Wrap = sudo.Wrap()
	}
	cfg.Runner = runner

	subnets, err := netif.Local()
	if err != nil {
		return err
	}
	cfg.Subnets = subnets

	final, err := tea.NewProgram(ui.New(cfg)).Run()
	if m, ok := final.(ui.Model); ok {
		m.Close()
	}
	if err != nil {
		return fmt.Errorf("run ui: %w", err)
	}
	return nil
}

// authenticate asks for the sudo password before the UI starts, so later
// scans never prompt.
func authenticate() error {
	if _, err := exec.LookPath("sudo"); err != nil {
		return fmt.Errorf("nmap needs root and sudo was not found: %w", err)
	}
	auth := sudo.AuthCmd()
	auth.Stdin, auth.Stdout, auth.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := auth.Run(); err != nil {
		return fmt.Errorf("sudo authentication failed, nmap needs root: %w", err)
	}
	return nil
}
