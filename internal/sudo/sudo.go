// Package sudo runs commands as root through sudo with cached credentials.
//
// The program asks for the password once with AuthCmd, then runs each
// root command under Wrap, which never prompts. Refresh checks and extends
// the cached credentials between commands.
package sudo

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

const prompt = "[netprobe] sudo password for %u: "

// Needed reports whether this process must use sudo to run commands as root.
func Needed() bool {
	return os.Geteuid() != 0
}

// Wrap returns the command prefix that runs a command as root without
// prompting. sudo finds the command through its secure_path.
func Wrap() []string {
	return []string{"sudo", "-n", "--"}
}

// AuthCmd returns an interactive command that asks for the password and
// caches the credentials. The caller connects it to the terminal.
func AuthCmd() *exec.Cmd {
	return exec.Command("sudo", "-v", "-p", prompt)
}

// Refresh extends the cached credentials without prompting. It returns an
// error when they have expired and AuthCmd must run again.
func Refresh(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "sudo", "-n", "-v").Run(); err != nil {
		return fmt.Errorf("sudo credentials expired: %w", err)
	}
	return nil
}
