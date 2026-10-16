// Package clipboard copies text to the desktop clipboard with the
// session's command line tool: wl-copy on Wayland, xclip or xsel on X11.
package clipboard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrNoTool means no clipboard tool is available for this session.
var ErrNoTool = errors.New("no clipboard tool found: install wl-clipboard (Wayland), or xclip or xsel (X11)")

// command returns the command that copies its stdin to the clipboard. It
// prefers wl-copy on Wayland and falls back to X11 tools, which also work
// under XWayland.
func command(getenv func(string) string, lookPath func(string) (string, error)) ([]string, error) {
	var candidates [][]string
	if getenv("WAYLAND_DISPLAY") != "" {
		candidates = append(candidates, []string{"wl-copy"})
	}
	if getenv("DISPLAY") != "" {
		candidates = append(candidates,
			[]string{"xclip", "-selection", "clipboard"},
			[]string{"xsel", "--clipboard", "--input"})
	}
	for _, c := range candidates {
		if _, err := lookPath(c[0]); err == nil {
			return c, nil
		}
	}
	return nil, ErrNoTool
}

// Copy puts text on the clipboard.
func Copy(ctx context.Context, text string) error {
	argv, err := command(os.Getenv, exec.LookPath)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(text)
	// Leave stdout and stderr unset: xclip and wl-copy fork a process that
	// keeps serving the clipboard, and it would hold a pipe open forever.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", argv[0], err)
	}
	return nil
}
