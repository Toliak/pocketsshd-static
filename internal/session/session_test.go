package session

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestWinsizeClamps(t *testing.T) {
	ws := winsize(80, 24, 70000, 80000)
	if ws.Cols != 80 || ws.Rows != 24 {
		t.Fatalf("cols/rows = %d/%d, want 80/24", ws.Cols, ws.Rows)
	}
	if ws.X != 0xffff || ws.Y != 0xffff {
		t.Fatalf("pixel clamp = %d/%d, want 65535/65535", ws.X, ws.Y)
	}
	if zero := winsize(0, 0, 0, 0); zero.Cols != 0 || zero.Rows != 0 {
		t.Fatalf("zero size = %+v", zero)
	}
}

func TestEnvAllowed(t *testing.T) {
	for _, name := range []string{"TERM", "LANG", "LC_ALL", "TZ", "COLORTERM"} {
		if !envAllowed(name) {
			t.Errorf("%s should be allowed", name)
		}
	}
	for _, name := range []string{"PATH", "LD_PRELOAD", "BASH_ENV", "SHELL", "HOME"} {
		if envAllowed(name) {
			t.Errorf("%s should be denied", name)
		}
	}
}

func TestCommandLogin(t *testing.T) {
	login := command([]string{"/bin/sh", "-l"}, true)
	if len(login.Args) != 2 || login.Args[0] != "-sh" || login.Args[1] != "-l" {
		t.Fatalf("login args = %v", login.Args)
	}
	exec := command([]string{"/bin/sh", "-c", "true"}, false)
	if exec.Args[0] != "/bin/sh" || exec.Args[1] != "-c" {
		t.Fatalf("exec args = %v", exec.Args)
	}
}

func TestParsePtyRequest(t *testing.T) {
	want := ptyRequestMsg{
		Term:     "xterm-256color",
		Columns:  120,
		Rows:     40,
		Width:    960,
		Height:   320,
		Modelist: "\x00",
	}
	var got ptyRequestMsg
	if err := ssh.Unmarshal(ssh.Marshal(&want), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseWindowChange(t *testing.T) {
	want := windowChangeMsg{Columns: 100, Rows: 50, Width: 800, Height: 400}
	var got windowChangeMsg
	if err := ssh.Unmarshal(ssh.Marshal(&want), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
