// Package forward implements SSH port forwarding for pocketsshd-static:
//   - direct-tcpip  : the client's "ssh -L", dialed under the destination policy
//   - tcpip-forward : the client's "ssh -R", bound under the destination policy
//
// The policy is checked before any socket is dialed or bound, which is what
// keeps a node from acting as a general-purpose proxy.
package forward

import (
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/toliak/pocketsshd-static/internal/policy"
)

// Manager handles forwarding for one SSH connection.
type Manager struct {
	conn    *ssh.ServerConn
	policy  *policy.Policy
	timeout time.Duration
	log     *slog.Logger

	mu        sync.Mutex
	listeners map[string]*remoteForward
}

type remoteForward struct {
	bindAddr string
	ln       net.Listener
}

type directPayload struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

type forwardRequest struct {
	BindAddr string
	BindPort uint32
}

type forwardedPayload struct {
	Addr       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

// New returns a forwarding manager bound to one server connection.
func New(conn *ssh.ServerConn, pol *policy.Policy, timeout time.Duration, log *slog.Logger) *Manager {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		conn:      conn,
		policy:    pol,
		timeout:   timeout,
		log:       log,
		listeners: make(map[string]*remoteForward),
	}
}

// Direct handles a direct-tcpip channel open ("ssh -L").
func (m *Manager) Direct(nc ssh.NewChannel) {
	var p directPayload
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.Prohibited, "bad direct-tcpip header")
		return
	}
	target, err := m.policy.Allow(p.Host, p.Port)
	if err != nil {
		m.log.Debug("direct-tcpip denied", "host", p.Host, "port", p.Port, "err", err)
		_ = nc.Reject(ssh.Prohibited, "destination not allowed")
		return
	}
	conn, err := net.DialTimeout("tcp", target, m.timeout)
	if err != nil {
		m.log.Debug("direct-tcpip dial failed", "target", target, "err", err)
		_ = nc.Reject(ssh.ConnectionFailed, "connect failed")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	Splice(ch, conn)
}

// HandleRequest processes tcpip-forward and cancel-tcpip-forward. It reports
// whether the request type was handled, regardless of success.
func (m *Manager) HandleRequest(req *ssh.Request) bool {
	switch req.Type {
	case "tcpip-forward":
		var fr forwardRequest
		if err := ssh.Unmarshal(req.Payload, &fr); err != nil {
			_ = req.Reply(false, nil)
			return true
		}
		m.startRemote(fr, req)
		return true
	case "cancel-tcpip-forward":
		var fr forwardRequest
		if err := ssh.Unmarshal(req.Payload, &fr); err != nil {
			_ = req.Reply(false, nil)
			return true
		}
		_ = req.Reply(m.cancelRemote(fr.BindAddr, fr.BindPort), nil)
		return true
	}
	return false
}

func (m *Manager) startRemote(fr forwardRequest, req *ssh.Request) {
	if err := m.policy.AllowBind(fr.BindAddr, fr.BindPort); err != nil {
		m.log.Debug("tcpip-forward denied", "host", fr.BindAddr, "port", fr.BindPort, "err", err)
		_ = req.Reply(false, nil)
		return
	}
	addr := net.JoinHostPort(trimBrackets(fr.BindAddr), strconv.FormatUint(uint64(fr.BindPort), 10))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		m.log.Debug("tcpip-forward listen failed", "addr", addr, "err", err)
		_ = req.Reply(false, nil)
		return
	}
	actual := uint32(ln.Addr().(*net.TCPAddr).Port)
	rf := &remoteForward{bindAddr: fr.BindAddr, ln: ln}

	m.mu.Lock()
	m.listeners[key(fr.BindAddr, fr.BindPort)] = rf
	if fr.BindPort != actual {
		m.listeners[key(fr.BindAddr, actual)] = rf
	}
	m.mu.Unlock()

	var reply []byte
	if fr.BindPort == 0 {
		reply = ssh.Marshal(struct{ Port uint32 }{actual})
	}
	_ = req.Reply(true, reply)
	go m.serveRemote(rf, actual)
}

func (m *Manager) serveRemote(rf *remoteForward, actualPort uint32) {
	for {
		conn, err := rf.ln.Accept()
		if err != nil {
			return
		}
		go m.openForwarded(rf, actualPort, conn)
	}
}

func (m *Manager) openForwarded(rf *remoteForward, actualPort uint32, conn net.Conn) {
	originHost, originPort := splitAddr(conn.RemoteAddr())
	payload := ssh.Marshal(forwardedPayload{
		Addr:       rf.bindAddr,
		Port:       actualPort,
		OriginHost: originHost,
		OriginPort: originPort,
	})
	ch, reqs, err := m.conn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	Splice(ch, conn)
}

func (m *Manager) cancelRemote(host string, port uint32) bool {
	m.mu.Lock()
	rf := m.listeners[key(host, port)]
	if rf != nil {
		for k, v := range m.listeners {
			if v == rf {
				delete(m.listeners, k)
			}
		}
	}
	m.mu.Unlock()
	if rf == nil {
		return false
	}
	_ = rf.ln.Close()
	return true
}

// Close stops every remote forward opened over this connection.
func (m *Manager) Close() {
	m.mu.Lock()
	listeners := make([]net.Listener, 0, len(m.listeners))
	for _, rf := range m.listeners {
		listeners = append(listeners, rf.ln)
	}
	m.listeners = make(map[string]*remoteForward)
	m.mu.Unlock()
	for _, ln := range listeners {
		_ = ln.Close()
	}
}

// Splice copies bytes in both directions, propagating half-close where the
// endpoint supports it.
func Splice(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst, src io.ReadWriteCloser) {
		_, _ = io.Copy(dst, src)
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	_ = a.Close()
	_ = b.Close()
}

func key(host string, port uint32) string {
	return strings.ToLower(trimBrackets(host)) + ":" + strconv.FormatUint(uint64(port), 10)
}

func trimBrackets(host string) string {
	return strings.Trim(host, "[]")
}

func splitAddr(a net.Addr) (string, uint32) {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.String(), uint32(t.Port)
	}
	return a.String(), 0
}
