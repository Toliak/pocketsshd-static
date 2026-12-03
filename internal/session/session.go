// Package session serves SSH session channels: exec, an optional interactive
// shell, and, optionally, the sftp subsystem. A pty is allocated when the
// client requested one with pty-req. X11 and agent forwarding are unsupported.
package session

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	sftpsrv "github.com/toliak/pocketsshd-static/internal/sftp"
)

// Handler serves session channels for one connection.
type Handler struct {
	Home         string
	EnableSFTP   bool
	DisableShell bool
	Shell        string
	Log          *slog.Logger
}

type execRequest struct {
	Command string
}

type subsystemRequest struct {
	Name string
}

type envRequest struct {
	Name  string
	Value string
}

type signalRequest struct {
	Signal string
}

// Handle serves a single session channel until it closes.
func (h *Handler) Handle(ch ssh.Channel, reqs <-chan *ssh.Request) {
	log := h.log()
	defer ch.Close()

	var env []string
	var ptyReq *ptyRequestMsg
	for req := range reqs {
		switch req.Type {
		case "env":
			var e envRequest
			if err := ssh.Unmarshal(req.Payload, &e); err != nil || !envAllowed(e.Name) {
				reply(req, false)
				continue
			}
			env = append(env, e.Name+"="+e.Value)
			reply(req, true)
		case "pty-req":
			if ptyReq != nil || h.DisableShell {
				reply(req, false)
				continue
			}
			var p ptyRequestMsg
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				reply(req, false)
				continue
			}
			ptyReq = &p
			reply(req, true)
		case "window-change":
			var w windowChangeMsg
			if err := ssh.Unmarshal(req.Payload, &w); err != nil || ptyReq == nil {
				reply(req, false)
				continue
			}
			ptyReq.Columns, ptyReq.Rows = w.Columns, w.Rows
			ptyReq.Width, ptyReq.Height = w.Width, w.Height
			reply(req, true)
		case "exec":
			var e execRequest
			if err := ssh.Unmarshal(req.Payload, &e); err != nil {
				reply(req, false)
				return
			}
			reply(req, true)
			h.run(ch, reqs, []string{h.shell(), "-c", e.Command}, false, env, ptyReq, log)
			return
		case "shell":
			if h.DisableShell {
				reply(req, false)
				continue
			}
			reply(req, true)
			h.run(ch, reqs, []string{h.shell(), "-l"}, true, env, ptyReq, log)
			return
		case "subsystem":
			var s subsystemRequest
			if err := ssh.Unmarshal(req.Payload, &s); err != nil {
				reply(req, false)
				return
			}
			if s.Name != "sftp" || !h.EnableSFTP {
				reply(req, false)
				return
			}
			reply(req, true)
			h.runSFTP(ch, log)
			return
		default:
			// pty-req is handled above; x11-req and agent forwarding stay rejected.
			reply(req, false)
		}
	}
}

// run builds the command, then dispatches to the pty or the pipe path.
func (h *Handler) run(ch ssh.Channel, reqs <-chan *ssh.Request, argv []string, login bool, extraEnv []string, ptyReq *ptyRequestMsg, log *slog.Logger) {
	cmd := command(argv, login)
	cmd.Dir = h.Home
	cmd.Env = baseEnv(h.shell())
	cmd.Env = append(cmd.Env, extraEnv...)
	if ptyReq != nil && ptyReq.Term != "" {
		cmd.Env = append(cmd.Env, "TERM="+ptyReq.Term)
	}

	if ptyReq != nil {
		h.runPTY(ch, reqs, cmd, ptyReq, log)
		return
	}
	h.runPipes(ch, reqs, cmd, log)
}

// command builds an exec.Cmd whose argv[0] marks a login shell when requested.
func command(argv []string, login bool) *exec.Cmd {
	cmd := exec.Command(argv[0], argv[1:]...)
	if login {
		cmd.Args[0] = "-" + filepath.Base(argv[0])
	}
	return cmd
}

// runPipes runs cmd with the SSH channel as stdin/stdout/stderr and no
// controlling terminal.
func (h *Handler) runPipes(ch ssh.Channel, reqs <-chan *ssh.Request, cmd *exec.Cmd, log *slog.Logger) {
	cmd.Stdin = ch
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		log.Warn("exec start failed", "err", err)
		sendExitStatus(ch, 127)
		return
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	for {
		select {
		case err := <-done:
			sendExitStatus(ch, exitCode(err))
			return
		case req, ok := <-reqs:
			if !ok {
				killGroup(cmd)
				<-done
				return
			}
			switch req.Type {
			case "signal":
				handleSignal(cmd, req)
			default:
				reply(req, false)
			}
		}
	}
}

func (h *Handler) runSFTP(ch ssh.Channel, log *slog.Logger) {
	if err := sftpsrv.Serve(ch, h.Home); err != nil {
		log.Debug("sftp session ended", "err", err)
	}
	sendExitStatus(ch, 0)
}

func (h *Handler) shell() string {
	if h.Shell == "" {
		return "/bin/sh"
	}
	return h.Shell
}

func (h *Handler) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func reply(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func handleSignal(cmd *exec.Cmd, req *ssh.Request) {
	var s signalRequest
	if err := ssh.Unmarshal(req.Payload, &s); err == nil && cmd.Process != nil {
		if sig, known := signalNames[s.Signal]; known {
			_ = syscall.Kill(-cmd.Process.Pid, sig)
		}
	}
	reply(req, true)
}

func sendExitStatus(ch ssh.Channel, status int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
		return ee.ExitCode()
	}
	return 1
}

func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// envAllowed restricts client-supplied environment variables to values that
// cannot redirect execution (no PATH, LD_*, BASH_ENV, and so on).
func envAllowed(name string) bool {
	switch name {
	case "TERM", "LANG", "TZ", "COLORTERM":
		return true
	}
	return strings.HasPrefix(name, "LC_")
}

func baseEnv(shell string) []string {
	home := os.Getenv("HOME")
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil {
		if home == "" {
			home = u.HomeDir
		}
		if name == "" {
			name = u.Username
		}
	}
	env := []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + home,
		"SHELL=" + shell,
	}
	if name != "" {
		env = append(env, "USER="+name, "LOGNAME="+name)
	}
	for _, key := range []string{"LANG", "TZ"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

var signalNames = map[string]syscall.Signal{
	"ABRT": syscall.SIGABRT,
	"ALRM": syscall.SIGALRM,
	"FPE":  syscall.SIGFPE,
	"HUP":  syscall.SIGHUP,
	"ILL":  syscall.SIGILL,
	"INT":  syscall.SIGINT,
	"KILL": syscall.SIGKILL,
	"PIPE": syscall.SIGPIPE,
	"QUIT": syscall.SIGQUIT,
	"SEGV": syscall.SIGSEGV,
	"TERM": syscall.SIGTERM,
	"USR1": syscall.SIGUSR1,
	"USR2": syscall.SIGUSR2,
}
