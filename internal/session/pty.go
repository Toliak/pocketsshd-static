package session

import (
	"io"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

// PTY support targets Linux. Other platforms are out of scope.

// ptyRequestMsg mirrors the RFC 4254 pty-req payload. Modelist is accepted but
// intentionally ignored: shells and full-screen programs configure their own
// termios, so pocketsshd-static does not apply the client's encoded terminal modes.
type ptyRequestMsg struct {
	Term     string
	Columns  uint32
	Rows     uint32
	Width    uint32
	Height   uint32
	Modelist string
}

// windowChangeMsg mirrors the RFC 4254 window-change payload.
type windowChangeMsg struct {
	Columns uint32
	Rows    uint32
	Width   uint32
	Height  uint32
}

// winsize converts SSH dimensions to a pty size, clamping to uint16.
func winsize(columns, rows, width, height uint32) *pty.Winsize {
	return &pty.Winsize{
		Rows: clamp16(rows),
		Cols: clamp16(columns),
		X:    clamp16(width),
		Y:    clamp16(height),
	}
}

func clamp16(v uint32) uint16 {
	if v > 0xffff {
		return 0xffff
	}
	return uint16(v)
}

// terminal owns a pty master and serializes resizes against close.
type terminal struct {
	mu     sync.Mutex
	master *os.File
}

func (t *terminal) resize(ws *pty.Winsize) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = pty.Setsize(t.master, ws)
}

func (t *terminal) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.master.Close()
}

// runPTY runs cmd attached to a new pseudo-terminal. Output is drained before
// the exit status is reported so that Handle's deferred channel close does not
// truncate the session.
func (h *Handler) runPTY(ch ssh.Channel, reqs <-chan *ssh.Request, cmd *exec.Cmd, ptyReq *ptyRequestMsg, log *slog.Logger) {
	master, err := pty.StartWithSize(cmd, winsize(ptyReq.Columns, ptyReq.Rows, ptyReq.Width, ptyReq.Height))
	if err != nil {
		log.Warn("pty start failed", "err", err)
		sendExitStatus(ch, 127)
		return
	}
	term := &terminal{master: master}

	outDone := make(chan struct{})
	go func() {
		// Reads return EIO once the child closes the slave; that is the normal
		// end of a session, so the error is intentionally ignored.
		_, _ = io.Copy(ch, master)
		close(outDone)
	}()
	go func() {
		_, _ = io.Copy(master, ch)
	}()

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	drain := func() {
		select {
		case <-outDone:
		case <-time.After(2 * time.Second):
		}
	}

	for {
		select {
		case err := <-done:
			drain()
			term.close()
			sendExitStatus(ch, exitCode(err))
			return
		case req, ok := <-reqs:
			if !ok {
				killGroup(cmd)
				err := <-done
				drain()
				term.close()
				sendExitStatus(ch, exitCode(err))
				return
			}
			switch req.Type {
			case "signal":
				handleSignal(cmd, req)
			case "window-change":
				var w windowChangeMsg
				if err := ssh.Unmarshal(req.Payload, &w); err == nil {
					term.resize(winsize(w.Columns, w.Rows, w.Width, w.Height))
				}
				reply(req, true)
			default:
				reply(req, false)
			}
		}
	}
}
