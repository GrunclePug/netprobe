package clipboard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCommand(t *testing.T) {
	all := []string{"wl-copy", "xclip", "xsel"}
	tests := []struct {
		name      string
		wayland   string
		display   string
		installed []string
		want      []string
	}{
		{"wayland", "wayland-1", "", all, []string{"wl-copy"}},
		{"xwayland prefers wl-copy", "wayland-1", ":0", all, []string{"wl-copy"}},
		{"xwayland without wl-copy", "wayland-1", ":0", []string{"xclip"}, []string{"xclip", "-selection", "clipboard"}},
		{"x11", "", ":0", all, []string{"xclip", "-selection", "clipboard"}},
		{"x11 with xsel only", "", ":0", []string{"xsel"}, []string{"xsel", "--clipboard", "--input"}},
		{"x11 tools on wayland only", "wayland-1", "", []string{"xclip"}, nil},
		{"no display", "", "", all, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{"WAYLAND_DISPLAY": tt.wayland, "DISPLAY": tt.display}
			lookPath := func(name string) (string, error) {
				if slices.Contains(tt.installed, name) {
					return "/usr/bin/" + name, nil
				}
				return "", errors.New("not found")
			}
			got, err := command(func(k string) string { return env[k] }, lookPath)
			if !slices.Equal(got, tt.want) || (tt.want == nil) != errors.Is(err, ErrNoTool) {
				t.Errorf("command() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestCopy(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "clipboard")
	script := "#!/bin/sh\ncat > " + out + "\n"
	if err := os.WriteFile(filepath.Join(dir, "xclip"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", ":99")

	if err := Copy(context.Background(), "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "10.0.0.1" {
		t.Errorf("clipboard = %q, want %q", got, "10.0.0.1")
	}

	t.Setenv("DISPLAY", "")
	if err := Copy(context.Background(), "x"); !errors.Is(err, ErrNoTool) {
		t.Errorf("Copy without a display = %v, want ErrNoTool", err)
	}
}
