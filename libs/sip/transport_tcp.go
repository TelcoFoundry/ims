// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SIP over TCP — RFC 3261 §18 stream transport.
//
// Spec anchors (specs/ietf/rfc3261.txt):
//   - §18.1.1: "If a request is within 200 bytes of the path MTU, or
//     if it is larger than 1300 bytes ... the request MUST be sent
//     using an RFC 2914 congestion controlled transport protocol,
//     such as TCP" — the oversize rule sizeTCPThreshold implements.
//   - §18.2.2: responses to requests received over a reliable
//     transport are sent over that same connection.
//   - §18.3: framing on the stream is by Content-Length.
//
// Integration contract with the rest of the stack: the transport
// keeps the (ip, port) addressing model — TCP peers surface as the
// same *net.UDPAddr shape upper layers already use, and Send()
// transparently prefers a live TCP connection to that address, then
// dials TCP for oversize messages, then falls back to UDP. The
// transaction FSMs keep their unreliable-transport timer profile
// even on TCP (retransmits over TCP are redundant but harmless);
// recorded as a deviation in SPECS.md.
package sip

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// sizeTCPThreshold is the §18.1.1 oversize bound.
const sizeTCPThreshold = 1300

// tcpConn is one live connection plus its WRITE LOCK. SIP messages
// from many goroutines (forked branches, responses, retransmit
// timers) share one connection to a peer — unserialized writes
// interleave mid-message and desync the whole stream (the receiver
// then parses a Via line as a start line). Every write goes through
// write().
type tcpConn struct {
	c  net.Conn
	mu sync.Mutex
}

func (tc *tcpConn) write(data []byte) error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	_, err := tc.c.Write(data)
	return err
}

// tcpConns tracks live TCP connections by "ip:port".
type tcpConns struct {
	mu    sync.Mutex
	conns map[string]*tcpConn
}

func (t *tcpConns) get(key string) *tcpConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conns[key]
}

func (t *tcpConns) put(key string, c net.Conn) *tcpConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.conns[key]; ok {
		if old.c == c {
			return old
		}
		old.c.Close()
	}
	tc := &tcpConn{c: c}
	t.conns[key] = tc
	return tc
}

func (t *tcpConns) drop(key string, c net.Conn) {
	t.mu.Lock()
	if cur, ok := t.conns[key]; ok && cur.c == c {
		delete(t.conns, key)
	}
	t.mu.Unlock()
}

func (t *tcpConns) closeAll() {
	t.mu.Lock()
	for k, c := range t.conns {
		c.c.Close()
		delete(t.conns, k)
	}
	t.mu.Unlock()
}

// startTCP binds the TCP listener on the same host:port as UDP and
// begins accepting. Called from SipTransport.Start when EnableTCP.
func (t *SipTransport) startTCP() error {
	ln, err := net.Listen("tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return fmt.Errorf("sip: tcp listen: %w", err)
	}
	t.tcpLn = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			key := conn.RemoteAddr().String()
			t.tcp.put(key, conn)
			go t.tcpReadLoop(conn, key)
		}
	}()
	tlog.Infof("SIP transport listening on %s:%d/TCP", t.Host, t.Port)
	return nil
}

// tcpReadLoop frames SIP messages off one stream (§18.3) and hands
// them to the shared dispatch path.
func (t *SipTransport) tcpReadLoop(conn net.Conn, key string) {
	defer func() {
		t.tcp.drop(key, conn)
		conn.Close()
	}()
	remote := conn.RemoteAddr().(*net.TCPAddr)
	srcAddr := &net.UDPAddr{IP: remote.IP, Port: remote.Port}
	r := bufio.NewReaderSize(conn, 64<<10)
	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Minute)) // idle GC
		msg, err := readStreamMessage(r)
		if err != nil {
			if err != io.EOF {
				tlog.Debugf("tcp %s: %v", key, err)
			}
			return
		}
		// Stream-desync tripwire: a frame whose start line is really
		// a header line (first token has ':' and it is not a status
		// line) means a prior message under- or over-consumed. On a
		// serialized-write, Content-Length-framed stream this must
		// not happen; log loudly if it ever does rather than silently
		// dispatching garbage (see the error-ACK Content-Length bug
		// this caught during bring-up).
		if start, _, ok := strings.Cut(string(msg), "\r"); ok {
			if tok, _, _ := strings.Cut(start, " "); strings.Contains(tok, ":") && !strings.HasPrefix(start, "SIP/2.0") {
				tlog.Errorf("tcp %s: stream desync — frame starts with header line %q", key, start)
			}
		}
		data := make([]byte, len(msg))
		copy(data, msg)
		t.spawnDispatch(data, srcAddr)
	}
}

// readStreamMessage reads one complete SIP message: header section
// terminated by CRLFCRLF, then Content-Length body octets.
func readStreamMessage(r *bufio.Reader) ([]byte, error) {
	var head []byte
	// Skip keep-alive CRLF padding (RFC 5626 §5.4 style double-CRLF
	// pings arrive as leading empty lines).
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != '\r' && b != '\n' {
			head = append(head, b)
			break
		}
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		head = append(head, line...)
		if len(head) >= 4 && string(head[len(head)-4:]) == "\r\n\r\n" {
			break
		}
	}
	cl := 0
	for _, line := range strings.Split(string(head), "\r\n") {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[:idx]))
		if name == "content-length" || name == "l" {
			if n, err := strconv.Atoi(strings.TrimSpace(line[idx+1:])); err == nil {
				cl = n
			}
		}
	}
	if cl < 0 || cl > 1<<20 {
		return nil, fmt.Errorf("sip: absurd Content-Length %d", cl)
	}
	body := make([]byte, cl)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

// SendResponseTo implements §18.2.2 for responses: a request that
// arrived over a TCP connection gets its response on THAT connection
// (src is the request's source address = the connection key);
// everything else routes by the Via rules the caller computed.
func (t *SipTransport) SendResponseTo(data []byte, src, viaAddr *net.UDPAddr) error {
	if t.streamEnabled() && src != nil {
		if c := t.tcp.get(src.String()); c != nil {
			if err := c.write(data); err == nil {
				return nil
			}
			t.tcp.drop(src.String(), c.c)
		}
	}
	return t.Send(data, viaAddr)
}

// sendTCP writes data to addr over TCP: reuse a live connection
// (§18.2.2 for responses; connection reuse for requests), else dial.
func (t *SipTransport) sendTCP(data []byte, addr *net.UDPAddr) error {
	key := addr.String()
	if c := t.tcp.get(key); c != nil {
		if err := c.write(data); err == nil {
			return nil
		}
		t.tcp.drop(key, c.c)
	}
	c, err := net.DialTimeout("tcp", key, 3*time.Second)
	if err != nil {
		return err
	}
	tc := t.tcp.put(key, c)
	go t.tcpReadLoop(c, key)
	return tc.write(data)
}
