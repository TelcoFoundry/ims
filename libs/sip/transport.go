// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SIP transport â€” UDP + TCP send/receive (RFC 3261 Â§18).
// Go port of sip_transport.py.
package sip

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var tlog = logger.Get("ims.sip.transport")

// MessageHandler is called for each parsed SIP message.
type MessageHandler func(msg interface{}, addr *net.UDPAddr)

// SipTransport supports UDP send/receive for SIP, plus a TCP
// listener/dialer on the same port (transport_tcp.go) when EnableTCP
// is set before Start.
type SipTransport struct {
	Host    string
	Port    int
	Handler MessageHandler
	// EnableTCP additionally binds host:port/TCP; Send then prefers
	// a live TCP connection to the target and dials TCP for
	// messages over the RFC 3261 Â§18.1.1 oversize bound.
	EnableTCP bool
	// EnableTLS additionally binds a SIPS (TLS-over-TCP) listener on
	// TLSPort (RFC 3261 Â§26.2.1, default 5061). Accepted connections
	// join the same pool as TCP, so a request received over TLS is
	// answered on that connection (Â§18.2.2) with no extra wiring. Set
	// TLSCertFile/TLSKeyFile to use a real certificate; left empty, a
	// self-signed lab certificate is generated at Start.
	EnableTLS   bool
	TLSPort     int
	TLSCertFile string
	TLSKeyFile  string

	mu      sync.Mutex
	conn    *net.UDPConn
	running atomic.Bool // read in recvLoop, written by Start/Stop
	stopCh  chan struct{}
	tcpLn   net.Listener
	tlsLn   net.Listener
	tcp     tcpConns
	// sem bounds the number of concurrent message-dispatch
	// goroutines. When full the receive loop BLOCKS, so the kernel
	// socket buffer fills and the OS sheds excess â€” a bounded
	// worker set instead of unbounded goroutine growth under a flood.
	sem chan struct{}
}

// maxConcurrentDispatch caps in-flight message handlers per transport.
const maxConcurrentDispatch = 8192

// streamEnabled reports whether any reliable-stream listener (TCP or
// TLS) is active, so a pooled connection may be reused for sending.
func (t *SipTransport) streamEnabled() bool { return t.EnableTCP || t.EnableTLS }

// NewSipTransport creates a SIP transport.
func NewSipTransport(host string, port int, handler MessageHandler) *SipTransport {
	return &SipTransport{Host: host, Port: port, Handler: handler,
		tcp: tcpConns{conns: map[string]*tcpConn{}},
		sem: make(chan struct{}, maxConcurrentDispatch)}
}

// spawnDispatch runs dispatch on a bounded goroutine.
func (t *SipTransport) spawnDispatch(data []byte, addr *net.UDPAddr) {
	t.sem <- struct{}{}
	go func() {
		defer func() { <-t.sem }()
		t.dispatch(data, addr)
	}()
}

// Start binds UDP socket and starts receive loop.
func (t *SipTransport) Start() error {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return err
	}
	t.conn, err = net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	t.running.Store(true)
	t.stopCh = make(chan struct{})
	go t.recvLoop()
	tlog.Infof("SIP transport listening on %s:%d/UDP", t.Host, t.Port)
	if t.EnableTCP {
		// Match the UDP port when the kernel picked it (port 0).
		if a := t.LocalAddr(); a != nil {
			t.Port = a.Port
		}
		if err := t.startTCP(); err != nil {
			// Degrade, don't die: in the lab a kernel-assigned UDP
			// port can collide with an occupied/excluded TCP port.
			// UDP-only still serves everything under the Â§18.1.1
			// size bound; the miss is logged loudly.
			tlog.Errorf("TCP listener failed (%v) â€” running UDP-only", err)
			t.EnableTCP = false
		}
	}
	if t.EnableTLS {
		if err := t.startTLS(); err != nil {
			// Degrade like TCP: a missing cert or an occupied 5061 must
			// not take the whole transport down; SIPS is simply
			// unavailable and the miss is logged loudly.
			tlog.Errorf("TLS listener failed (%v) â€” SIPS disabled", err)
			t.EnableTLS = false
		}
	}
	return nil
}

// Stop closes the socket and stops loops.
func (t *SipTransport) Stop() {
	t.running.Store(false)
	if t.stopCh != nil {
		close(t.stopCh)
	}
	if t.conn != nil {
		t.conn.Close()
	}
	if t.tcpLn != nil {
		t.tcpLn.Close()
	}
	if t.tlsLn != nil {
		t.tlsLn.Close()
	}
	t.tcp.closeAll()
}

// LocalAddr returns the kernel-assigned UDP address the transport is
// listening on. Useful when the caller asks for port 0 (e.g. tests
// letting the kernel pick) and needs to discover the actual port.
// Returns nil before Start() or after Stop().
func (t *SipTransport) LocalAddr() *net.UDPAddr {
	if t.conn == nil {
		return nil
	}
	if a, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
		return a
	}
	return nil
}

// Send transmits a SIP message. Transport selection (RFC 3261 Â§18):
// a live TCP connection to the target wins (Â§18.2.2 response reuse +
// request connection reuse); an oversize message dials TCP
// (Â§18.1.1); everything else goes UDP.
func (t *SipTransport) Send(data []byte, addr *net.UDPAddr) error {
	// Reuse a live stream connection (TCP or accepted TLS) to the
	// target if one exists in the shared pool (§18.2.2 reuse).
	if t.streamEnabled() {
		if c := t.tcp.get(addr.String()); c != nil {
			if err := c.write(data); err == nil {
				return nil
			}
			t.tcp.drop(addr.String(), c.c)
		}
	}
	if t.EnableTCP {
		if len(data) > sizeTCPThreshold {
			if err := t.sendTCP(data, addr); err == nil {
				return nil
			}
			// TCP refused: fall through to UDP rather than fail the
			// transaction â€” better a fragmented datagram than none.
		}
	}
	if t.conn == nil {
		return nil
	}
	_, err := t.conn.WriteToUDP(data, addr)
	return err
}

// SendMessage serializes and sends a SipRequest or SipResponse.
func (t *SipTransport) SendMessage(msg interface{}, addr *net.UDPAddr) error {
	var data []byte
	switch m := msg.(type) {
	case *SipRequest:
		data = m.Serialize()
	case *SipResponse:
		data = m.Serialize()
	default:
		return nil
	}
	return t.Send(data, addr)
}

func (t *SipTransport) recvLoop() {
	buf := make([]byte, 65535)
	for t.running.Load() {
		t.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, addr, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if !t.running.Load() {
				return
			}
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		t.spawnDispatch(data, addr)
	}
}

func (t *SipTransport) dispatch(data []byte, addr *net.UDPAddr) {
	msg, err := Parse(data)
	if err != nil {
		tlog.Warnf("SIP parse error from %s: %v", addr, err)
		return
	}
	if t.Handler != nil {
		t.Handler(msg, addr)
	}
}
