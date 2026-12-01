// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Diameter peer connection — RFC 6733 §2/§5 subset over TCP.
//
// RFC 6733 §2.1 permits TCP for Diameter nodes (SCTP SHOULD be
// preferred for agents; this build profile is TCP-only so the core
// runs unmodified on any host — the framing below is transport-
// agnostic and an SCTP dialer can be dropped in without touching
// message handling).
//
// Implemented:
//   - message framing by the header length field
//   - CER/CEA capabilities exchange (§5.3) — initiator sends CER on
//     connect; responder validates and answers CEA
//   - DWR/DWA device watchdog (§5.5) on a 30s idle timer
//   - DPR/DPA (§5.4) on Close
//   - request/answer correlation by Hop-by-Hop identifier (§6.2),
//     with per-request timeout (Tc-flavoured, default 5s)
//   - automatic reconnect with capped backoff on the client side
//
// NOT implemented (recorded in SPECS.md): peer election (§5.6.4),
// realm-based routing tables (§2.7 — destinations here are direct
// peers, matching the P/I/S-CSCF↔HSS topology), redirect agents.
package diameter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var dlog = logger.Get("ims.diameter.peer")

// Node is this Diameter node's identity (RFC 6733 §5.3 CER content).
type Node struct {
	OriginHost  string
	OriginRealm string
	// AuthApps advertised in CER/CEA (Vendor-Specific-Application-Id
	// with vendor 10415 for Cx/Sh).
	AuthApps []uint32
}

// Handler processes one application-level request and returns the
// answer (base-protocol commands never reach it). Runs on its own
// goroutine per request.
type Handler func(req *Message) *Message

// Origin stamps this node's Origin-Host/Origin-Realm on a message
// (every Diameter message MUST carry both, RFC 6733 §6.3/§6.4).
func (n Node) Origin(m *Message) {
	m.AVPs = append(m.AVPs,
		NewAVP(AvpOriginHost, []byte(n.OriginHost)),
		NewAVP(AvpOriginRealm, []byte(n.OriginRealm)),
	)
}

var sessionSeq atomic.Uint64

// NewSessionID builds a §8.8-shaped Session-Id:
// <OriginHost>;<high32>;<low32>.
func (n Node) NewSessionID() string {
	v := sessionSeq.Add(1)
	return fmt.Sprintf("%s;%d;%d", n.OriginHost, time.Now().Unix(), v)
}

// Peer is one Diameter connection (either direction).
type Peer struct {
	node    Node
	handler Handler
	addr    string // non-empty → client side, reconnects

	mu         sync.Mutex
	conn       net.Conn
	open       bool   // CER/CEA completed
	remoteHost string // peer Origin-Host learned from CER/CEA
	pending    map[uint32]chan *Message
	hopSeq     uint32
	e2eSeq     uint32
	closed     bool

	reconnectCh chan struct{}
}

// Dial opens a client peer: TCP connect + CER/CEA, with background
// reconnect (500ms → 15s capped backoff) for the life of the Peer.
func Dial(addr string, node Node, h Handler) *Peer {
	p := &Peer{node: node, handler: h, addr: addr,
		pending: map[uint32]chan *Message{}, reconnectCh: make(chan struct{}, 1)}
	p.hopSeq = rand.Uint32()
	p.e2eSeq = rand.Uint32()
	go p.clientLoop()
	return p
}

// Open reports whether capabilities exchange has completed — the
// readiness signal NFs expose on /readyz.
func (p *Peer) Open() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open
}

// RemoteHost returns the peer's Origin-Host as learned from CER/CEA
// ("" before the peer is open). Used to address HSS-initiated pushes
// (PNR Destination-Host) to a specific application server.
func (p *Peer) RemoteHost() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.remoteHost
}

// Close sends DPR (best-effort) and stops reconnecting.
func (p *Peer) Close() {
	p.mu.Lock()
	p.closed = true
	conn := p.conn
	open := p.open
	p.mu.Unlock()
	if conn != nil && open {
		dpr := &Message{Version: 1, Flags: FlagRequest, Code: CmdDisconnectPeer, AppID: AppBase,
			HopByHop: p.nextHop(), EndToEnd: p.nextE2E()}
		p.node.Origin(dpr)
		dpr.AVPs = append(dpr.AVPs, NewAVP(AvpDisconnectCause, U32(0))) // REBOOTING
		p.write(dpr)
	}
	if conn != nil {
		conn.Close()
	}
}

func (p *Peer) clientLoop() {
	backoff := 500 * time.Millisecond
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()

		conn, err := net.DialTimeout("tcp", p.addr, 5*time.Second)
		if err != nil {
			dlog.Warnf("dial %s: %v (retry in %s)", p.addr, err, backoff)
			time.Sleep(backoff)
			if backoff *= 2; backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
			continue
		}
		backoff = 500 * time.Millisecond

		p.mu.Lock()
		p.conn = conn
		p.mu.Unlock()

		// §5.3: the connection initiator sends CER first.
		cer := &Message{Version: 1, Flags: FlagRequest, Code: CmdCapabilitiesExchange,
			AppID: AppBase, HopByHop: p.nextHop(), EndToEnd: p.nextE2E()}
		p.node.Origin(cer)
		cer.AVPs = append(cer.AVPs, capabilityAVPs(p.node)...)
		if err := p.write(cer); err != nil {
			conn.Close()
			continue
		}

		p.readLoop(conn) // blocks until connection dies
		p.mu.Lock()
		p.open = false
		p.conn = nil
		// Fail all in-flight requests — their transactions must not
		// dangle until timeout when we already know the peer died.
		for hop, ch := range p.pending {
			close(ch)
			delete(p.pending, hop)
		}
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return
		}
		dlog.Warnf("peer %s connection lost — reconnecting", p.addr)
	}
}

// cerHasCommonApp reports whether the CER advertises at least one of
// our auth applications — as a plain Auth-Application-Id or inside a
// Vendor-Specific-Application-Id (RFC 6733 §5.3 / §6.11). An empty
// wanted set (no apps required) always matches.
func cerHasCommonApp(m *Message, wanted []uint32) bool {
	if len(wanted) == 0 {
		return true
	}
	has := func(app uint32) bool {
		for _, w := range wanted {
			if w == app {
				return true
			}
		}
		return false
	}
	for _, a := range m.GetAll(AvpAuthApplicationID) {
		if len(a.Data) >= 4 && has(binary.BigEndian.Uint32(a.Data)) {
			return true
		}
	}
	for _, vsa := range m.GetAll(AvpVendorSpecificAppID) {
		inner, err := vsa.GroupedAVPs()
		if err != nil {
			continue
		}
		for _, a := range inner {
			if a.Code == AvpAuthApplicationID && len(a.Data) >= 4 && has(binary.BigEndian.Uint32(a.Data)) {
				return true
			}
		}
	}
	return false
}

func capabilityAVPs(n Node) []AVP {
	avps := []AVP{
		NewAVP(AvpHostIPAddress, hostIPAddress()),
		NewAVP(AvpVendorID, U32(0)),
		NewAVP(AvpProductName, []byte("mmt-ims-core")),
		NewAVP(AvpSupportedVendorID, U32(Vendor3GPP)),
	}
	for _, app := range n.AuthApps {
		// Vendor-Specific-Application-Id (RFC 6733 §6.11) — the form
		// TS 29.229 §5 mandates for advertising Cx.
		avps = append(avps, NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(app)),
		)))
	}
	return avps
}

// hostIPAddress encodes 127.0.0.1 as an RFC 6733 §4.3.1 Address
// (2-byte family 1 = IPv4 + 4 octets). The CER Host-IP-Address is
// informational in a TCP deployment; peers route by connection.
func hostIPAddress() []byte {
	return append([]byte{0, 1}, net.IPv4(127, 0, 0, 1).To4()...)
}

func (p *Peer) nextHop() uint32 { return atomic.AddUint32(&p.hopSeq, 1) }
func (p *Peer) nextE2E() uint32 { return atomic.AddUint32(&p.e2eSeq, 1) }

func (p *Peer) write(m *Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		return errors.New("diameter: peer not connected")
	}
	_, err := p.conn.Write(m.Encode())
	return err
}

// Request sends a request and waits for the correlated answer.
func (p *Peer) Request(ctx context.Context, m *Message) (*Message, error) {
	p.mu.Lock()
	if !p.open {
		p.mu.Unlock()
		return nil, errors.New("diameter: peer not open")
	}
	m.Version = 1
	m.Flags |= FlagRequest
	m.HopByHop = p.nextHop()
	m.EndToEnd = p.nextE2E()
	ch := make(chan *Message, 1)
	p.pending[m.HopByHop] = ch
	p.mu.Unlock()

	if err := p.write(m); err != nil {
		p.mu.Lock()
		delete(p.pending, m.HopByHop)
		p.mu.Unlock()
		return nil, err
	}

	// Default request timeout 5s — well inside SIP Timer B (32s) so
	// a dead HSS surfaces as a SIP 504, not a transaction timeout.
	if _, has := ctx.Deadline(); !has {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	select {
	case ans, ok := <-ch:
		if !ok {
			return nil, errors.New("diameter: connection lost")
		}
		return ans, nil
	case <-ctx.Done():
		p.mu.Lock()
		delete(p.pending, m.HopByHop)
		p.mu.Unlock()
		return nil, ctx.Err()
	}
}

// readLoop frames messages off conn and dispatches until error.
// Shared by client and server sides.
func (p *Peer) readLoop(conn net.Conn) {
	hdr := make([]byte, 4)
	idle := 30 * time.Second
	pendingWatchdogs := 0
	for {
		conn.SetReadDeadline(time.Now().Add(idle))
		if _, err := io.ReadFull(conn, hdr); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				// RFC 3539 / §5.5: watchdog on idle. A peer that
				// stops answering DWRs is DEAD even if the TCP
				// connection stays up — after two unanswered
				// watchdogs, close the connection to trigger
				// reconnect/failover (the whole point of the
				// watchdog).
				if pendingWatchdogs >= 2 {
					dlog.Warnf("peer %s: %d watchdogs unanswered — connection is dead, closing",
						p.addr, pendingWatchdogs)
					conn.Close()
					return
				}
				if p.sendDWR() == nil {
					pendingWatchdogs++
					continue
				}
			}
			conn.Close()
			return
		}
		// Any inbound frame proves the peer is alive.
		pendingWatchdogs = 0
		total := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if total < 20 || total > 1<<20 {
			dlog.Errorf("bad frame length %d — closing", total)
			conn.Close()
			return
		}
		buf := make([]byte, total)
		copy(buf, hdr)
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(conn, buf[4:]); err != nil {
			conn.Close()
			return
		}
		m, err := Decode(buf)
		if err != nil {
			dlog.Warnf("decode: %v", err)
			continue
		}
		p.dispatch(m)
	}
}

func (p *Peer) sendDWR() error {
	dwr := &Message{Version: 1, Flags: FlagRequest, Code: CmdDeviceWatchdog, AppID: AppBase,
		HopByHop: p.nextHop(), EndToEnd: p.nextE2E()}
	p.node.Origin(dwr)
	return p.write(dwr)
}

func (p *Peer) dispatch(m *Message) {
	if m.IsRequest() {
		switch m.Code {
		case CmdCapabilitiesExchange: // we are the responder side
			// Validate the CER (RFC 6733 §5.3): it must carry an
			// Origin-Host and advertise a common application (our Cx
			// app, plainly or vendor-specific). A peer that shares no
			// application is answered DIAMETER_NO_COMMON_APPLICATION
			// (5010) and NOT opened.
			cea := m.Answer()
			p.node.Origin(cea)
			if m.Str(AvpOriginHost) == "" || !cerHasCommonApp(m, p.node.AuthApps) {
				cea.Flags |= FlagError
				cea.AVPs = append(cea.AVPs, NewAVP(AvpResultCode, U32(ResultNoCommonApplication)))
				p.write(cea)
				dlog.Warnf("CER from %q rejected: no common application", m.Str(AvpOriginHost))
				return
			}
			cea.AVPs = append(cea.AVPs, NewAVP(AvpResultCode, U32(ResultSuccess)))
			cea.AVPs = append(cea.AVPs, capabilityAVPs(p.node)...)
			p.write(cea)
			p.mu.Lock()
			p.open = true
			p.remoteHost = m.Str(AvpOriginHost)
			p.mu.Unlock()
			dlog.Infof("CER from %s — peer open", m.Str(AvpOriginHost))
		case CmdDeviceWatchdog:
			dwa := m.Answer()
			p.node.Origin(dwa)
			dwa.AVPs = append(dwa.AVPs, NewAVP(AvpResultCode, U32(ResultSuccess)))
			p.write(dwa)
		case CmdDisconnectPeer:
			dpa := m.Answer()
			p.node.Origin(dpa)
			dpa.AVPs = append(dpa.AVPs, NewAVP(AvpResultCode, U32(ResultSuccess)))
			p.write(dpa)
		default:
			if p.handler == nil {
				ans := m.Answer()
				p.node.Origin(ans)
				ans.Flags |= FlagError
				ans.AVPs = append(ans.AVPs, NewAVP(AvpResultCode, U32(ResultCommandUnsupported)))
				p.write(ans)
				return
			}
			// Application request: one goroutine per request. The
			// handler talks to the state tier — blocking the read
			// loop on it would serialize the whole peer.
			go func() {
				ans := p.handler(m)
				if ans != nil {
					p.write(ans)
				}
			}()
		}
		return
	}
	// Answer.
	switch m.Code {
	case CmdCapabilitiesExchange: // CEA for our CER
		if m.Uint(AvpResultCode) == ResultSuccess {
			p.mu.Lock()
			p.open = true
			p.remoteHost = m.Str(AvpOriginHost)
			p.mu.Unlock()
			dlog.Infof("CEA from %s — peer open", m.Str(AvpOriginHost))
		} else {
			dlog.Errorf("CEA result %d — peer refused", m.Uint(AvpResultCode))
		}
	case CmdDeviceWatchdog, CmdDisconnectPeer:
		// no-op
	default:
		p.mu.Lock()
		ch := p.pending[m.HopByHop]
		delete(p.pending, m.HopByHop)
		p.mu.Unlock()
		if ch != nil {
			ch <- m
		}
	}
}

// ── Server side ──────────────────────────────────────────────────

// Server accepts inbound Diameter peers (the HSS role).
type Server struct {
	node    Node
	handler Handler
	ln      net.Listener

	mu    sync.Mutex
	peers []*Peer
}

// Listen starts accepting peers on addr.
func Listen(addr string, node Node, h Handler) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{node: node, handler: h, ln: ln}
	go s.acceptLoop()
	dlog.Infof("diameter listening on %s (%s)", addr, node.OriginHost)
	return s, nil
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// OpenPeers returns the currently-open inbound peers — the HSS uses
// this to source-route push procedures (RTR/PPR, TS 29.228 §6.1.7 /
// §6.1.2.1) back to the S-CSCFs that connected to it.
func (s *Server) OpenPeers() []*Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Peer
	for _, p := range s.peers {
		if p.Open() {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) Close() {
	s.ln.Close()
	s.mu.Lock()
	peers := append([]*Peer(nil), s.peers...)
	s.mu.Unlock()
	// Close each conn under the peer's OWN lock — the peer goroutine
	// writes p.conn, so reading it here without p.mu is a data race.
	for _, p := range peers {
		p.mu.Lock()
		conn := p.conn
		p.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
	}
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		p := &Peer{node: s.node, handler: s.handler,
			pending: map[uint32]chan *Message{}}
		p.hopSeq = rand.Uint32()
		p.e2eSeq = rand.Uint32()
		p.conn = conn
		s.mu.Lock()
		s.peers = append(s.peers, p)
		s.mu.Unlock()
		go func() {
			p.readLoop(conn)
			p.mu.Lock()
			p.open = false
			p.mu.Unlock()
			// Remove the dead peer from the server's slice —
			// otherwise every reconnect from an S-CSCF grows s.peers
			// without bound for the process lifetime (the slice is
			// scanned by OpenPeers on every RTR/PPR push).
			s.mu.Lock()
			for i, sp := range s.peers {
				if sp == p {
					s.peers = append(s.peers[:i], s.peers[i+1:]...)
					break
				}
			}
			s.mu.Unlock()
		}()
	}
}
