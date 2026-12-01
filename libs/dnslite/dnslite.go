// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package dnslite — minimal DNS wire codec + UDP client/server for
// the record types IMS routing needs.
//
// Why this exists: RFC 3263 (SIP server location) and RFC 6116 (ENUM,
// E.164 → URI) both run on NAPTR records, and Go's net.Resolver has
// no NAPTR API. Rather than importing a DNS dependency, the IMS core
// carries this ~400-line codec: RFC 1035 message format, decompression
// on read (never emits compression pointers on write — legal, §4.1.4
// makes compression optional), and exactly four RR types:
//
//	A     (RFC 1035 §3.4.1)   — address fallback, RFC 3263 §4.2 step 3
//	AAAA  (RFC 3596)          — v6 address
//	SRV   (RFC 2782)          — _sip._udp lookups, RFC 3263 §4.2 step 2
//	NAPTR (RFC 3403 §4.1)     — ENUM + RFC 3263 §4.1 step 1
//
// The same codec powers nf/enumdns (the authoritative lab DNS/ENUM
// server) and the client side in libs/sip's RFC 3263 resolver — one
// wire implementation, tested end to end against itself.
package dnslite

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"
)

// RR type codes (RFC 1035 §3.2.2 and successors).
const (
	TypeA     = 1
	TypeAAAA  = 28
	TypeSRV   = 33
	TypeNAPTR = 35
	ClassIN   = 1
)

// Question is one DNS question.
type Question struct {
	Name  string // FQDN, with or without trailing dot
	Type  uint16
	Class uint16
}

// RR is one resource record. Exactly one of the typed payloads is
// meaningful, per Type.
type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32

	// TypeA / TypeAAAA
	IP net.IP

	// TypeSRV (RFC 2782: Priority Weight Port Target)
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string

	// TypeNAPTR (RFC 3403 §4.1: Order Pref Flags Services Regexp Replacement)
	Order       uint16
	Pref        uint16
	Flags       string
	Services    string
	Regexp      string
	Replacement string
}

// Message is a DNS message (subset: one question, answers only).
type Message struct {
	ID            uint16
	Response      bool
	Authoritative bool
	RCode         uint8 // 0 NoError, 3 NXDomain
	Questions     []Question
	Answers       []RR
}

// ── Encoding ──────────────────────────────────────────────────────

func appendName(b []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
	}
	return append(b, 0)
}

func appendU16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
func appendU32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

// charStr encodes a DNS character-string (len byte + bytes, RFC 1035
// §3.3). NAPTR flags/services/regexp fields use this form.
func charStr(b []byte, s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	b = append(b, byte(len(s)))
	return append(b, s...)
}

// Encode serializes the message.
func (m *Message) Encode() []byte {
	b := make([]byte, 0, 512)
	b = appendU16(b, m.ID)
	var flags uint16
	if m.Response {
		flags |= 0x8000
	}
	if m.Authoritative {
		flags |= 0x0400
	}
	flags |= 0x0100 // RD — set on queries, harmlessly echoed on answers
	flags |= uint16(m.RCode) & 0xF
	b = appendU16(b, flags)
	b = appendU16(b, uint16(len(m.Questions)))
	b = appendU16(b, uint16(len(m.Answers)))
	b = appendU16(b, 0) // NS
	b = appendU16(b, 0) // AR
	for _, q := range m.Questions {
		b = appendName(b, q.Name)
		b = appendU16(b, q.Type)
		b = appendU16(b, q.Class)
	}
	for _, rr := range m.Answers {
		b = appendName(b, rr.Name)
		b = appendU16(b, rr.Type)
		b = appendU16(b, rr.Class)
		b = appendU32(b, rr.TTL)
		var rd []byte
		switch rr.Type {
		case TypeA:
			rd = rr.IP.To4()
		case TypeAAAA:
			rd = rr.IP.To16()
		case TypeSRV:
			rd = appendU16(rd, rr.Priority)
			rd = appendU16(rd, rr.Weight)
			rd = appendU16(rd, rr.Port)
			rd = appendName(rd, rr.Target)
		case TypeNAPTR:
			rd = appendU16(rd, rr.Order)
			rd = appendU16(rd, rr.Pref)
			rd = charStr(rd, rr.Flags)
			rd = charStr(rd, rr.Services)
			rd = charStr(rd, rr.Regexp)
			rd = appendName(rd, rr.Replacement)
		}
		b = appendU16(b, uint16(len(rd)))
		b = append(b, rd...)
	}
	return b
}

// ── Decoding ──────────────────────────────────────────────────────

type reader struct {
	b   []byte
	pos int
}

func (r *reader) u16() (uint16, error) {
	if r.pos+2 > len(r.b) {
		return 0, errors.New("dnslite: truncated")
	}
	v := binary.BigEndian.Uint16(r.b[r.pos:])
	r.pos += 2
	return v, nil
}

func (r *reader) u32() (uint32, error) {
	if r.pos+4 > len(r.b) {
		return 0, errors.New("dnslite: truncated")
	}
	v := binary.BigEndian.Uint32(r.b[r.pos:])
	r.pos += 4
	return v, nil
}

// name reads a possibly-compressed domain name (RFC 1035 §4.1.4).
func (r *reader) name() (string, error) {
	var labels []string
	pos := r.pos
	jumped := false
	for hops := 0; ; hops++ {
		if hops > 64 {
			return "", errors.New("dnslite: compression loop")
		}
		if pos >= len(r.b) {
			return "", errors.New("dnslite: truncated name")
		}
		l := int(r.b[pos])
		switch {
		case l == 0:
			if !jumped {
				r.pos = pos + 1
			}
			return strings.Join(labels, "."), nil
		case l&0xC0 == 0xC0:
			if pos+2 > len(r.b) {
				return "", errors.New("dnslite: truncated pointer")
			}
			target := int(binary.BigEndian.Uint16(r.b[pos:]) & 0x3FFF)
			if !jumped {
				r.pos = pos + 2
			}
			pos = target
			jumped = true
		default:
			if pos+1+l > len(r.b) {
				return "", errors.New("dnslite: truncated label")
			}
			labels = append(labels, string(r.b[pos+1:pos+1+l]))
			pos += 1 + l
		}
	}
}

func (r *reader) charStr() (string, error) {
	if r.pos >= len(r.b) {
		return "", errors.New("dnslite: truncated char-string")
	}
	l := int(r.b[r.pos])
	if r.pos+1+l > len(r.b) {
		return "", errors.New("dnslite: truncated char-string body")
	}
	s := string(r.b[r.pos+1 : r.pos+1+l])
	r.pos += 1 + l
	return s, nil
}

// Decode parses a DNS message.
func Decode(b []byte) (*Message, error) {
	r := &reader{b: b}
	m := &Message{}
	var err error
	if m.ID, err = r.u16(); err != nil {
		return nil, err
	}
	flags, err := r.u16()
	if err != nil {
		return nil, err
	}
	m.Response = flags&0x8000 != 0
	m.Authoritative = flags&0x0400 != 0
	m.RCode = uint8(flags & 0xF)
	qd, _ := r.u16()
	an, _ := r.u16()
	r.u16() // NS count — ignored
	r.u16() // AR count — ignored
	for i := 0; i < int(qd); i++ {
		var q Question
		if q.Name, err = r.name(); err != nil {
			return nil, err
		}
		if q.Type, err = r.u16(); err != nil {
			return nil, err
		}
		if q.Class, err = r.u16(); err != nil {
			return nil, err
		}
		m.Questions = append(m.Questions, q)
	}
	for i := 0; i < int(an); i++ {
		var rr RR
		if rr.Name, err = r.name(); err != nil {
			return nil, err
		}
		if rr.Type, err = r.u16(); err != nil {
			return nil, err
		}
		if rr.Class, err = r.u16(); err != nil {
			return nil, err
		}
		if rr.TTL, err = r.u32(); err != nil {
			return nil, err
		}
		rdlen, err := r.u16()
		if err != nil {
			return nil, err
		}
		end := r.pos + int(rdlen)
		if end > len(b) {
			return nil, errors.New("dnslite: truncated rdata")
		}
		switch rr.Type {
		case TypeA:
			if rdlen != 4 {
				return nil, errors.New("dnslite: bad A rdata")
			}
			rr.IP = net.IP(append([]byte(nil), b[r.pos:end]...))
		case TypeAAAA:
			if rdlen != 16 {
				return nil, errors.New("dnslite: bad AAAA rdata")
			}
			rr.IP = net.IP(append([]byte(nil), b[r.pos:end]...))
		case TypeSRV:
			if rr.Priority, err = r.u16(); err != nil {
				return nil, err
			}
			if rr.Weight, err = r.u16(); err != nil {
				return nil, err
			}
			if rr.Port, err = r.u16(); err != nil {
				return nil, err
			}
			if rr.Target, err = r.name(); err != nil {
				return nil, err
			}
		case TypeNAPTR:
			if rr.Order, err = r.u16(); err != nil {
				return nil, err
			}
			if rr.Pref, err = r.u16(); err != nil {
				return nil, err
			}
			if rr.Flags, err = r.charStr(); err != nil {
				return nil, err
			}
			if rr.Services, err = r.charStr(); err != nil {
				return nil, err
			}
			if rr.Regexp, err = r.charStr(); err != nil {
				return nil, err
			}
			if rr.Replacement, err = r.name(); err != nil {
				return nil, err
			}
		}
		r.pos = end
		m.Answers = append(m.Answers, rr)
	}
	return m, nil
}

// ── Client ────────────────────────────────────────────────────────

// Query sends one question to server ("host:port") over UDP and
// returns the answers. Two attempts, 2s each — DNS on the CSCF fast
// path must fail fast so SIP's own Timer B/F remains the outer bound.
func Query(server, name string, qtype uint16) ([]RR, error) {
	q := &Message{
		ID:        uint16(rand.Intn(0x10000)),
		Questions: []Question{{Name: name, Type: qtype, Class: ClassIN}},
	}
	payload := q.Encode()
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := net.Dial("udp", server)
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(payload); err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		m, err := Decode(buf[:n])
		if err != nil {
			lastErr = err
			continue
		}
		if m.ID != q.ID {
			lastErr = fmt.Errorf("dnslite: response ID mismatch")
			continue
		}
		if m.RCode == 3 {
			return nil, nil // NXDOMAIN: no records, not an error
		}
		if m.RCode != 0 {
			return nil, fmt.Errorf("dnslite: rcode %d for %s", m.RCode, name)
		}
		return m.Answers, nil
	}
	return nil, lastErr
}

// ── Server ────────────────────────────────────────────────────────

// Handler answers one question with zero or more RRs. Returning
// (nil, true) yields NXDOMAIN; (nil, false) an empty NOERROR.
type Handler func(q Question) (answers []RR, nxdomain bool)

// Server is a minimal authoritative UDP DNS server.
type Server struct {
	Addr   string
	Handle Handler
	conn   *net.UDPConn
}

func (s *Server) Start() error {
	addr, err := net.ResolveUDPAddr("udp", s.Addr)
	if err != nil {
		return err
	}
	s.conn, err = net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	go s.loop()
	return nil
}

func (s *Server) Stop() {
	if s.conn != nil {
		s.conn.Close()
	}
}

// LocalAddr returns the bound address (port discovery in tests).
func (s *Server) LocalAddr() *net.UDPAddr {
	if s.conn == nil {
		return nil
	}
	a, _ := s.conn.LocalAddr().(*net.UDPAddr)
	return a
}

func (s *Server) loop() {
	buf := make([]byte, 4096)
	for {
		n, raddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return // closed
		}
		req, err := Decode(buf[:n])
		if err != nil || len(req.Questions) == 0 {
			continue
		}
		q := req.Questions[0]
		answers, nx := s.Handle(q)
		resp := &Message{ID: req.ID, Response: true, Authoritative: true,
			Questions: req.Questions, Answers: answers}
		if nx {
			resp.RCode = 3
		}
		s.conn.WriteToUDP(resp.Encode(), raddr)
	}
}
