// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package dnslite

import (
	"net"
	"testing"
)

// TestWireRoundTrip: query + NAPTR/SRV/A answers over a real UDP
// socket — the exact path ENUM (RFC 6116) and RFC 3263 resolution
// take in the CSCFs.
func TestWireRoundTrip(t *testing.T) {
	srv := &Server{Addr: "127.0.0.1:0", Handle: func(q Question) ([]RR, bool) {
		switch q.Type {
		case TypeNAPTR:
			return []RR{{Name: q.Name, Type: TypeNAPTR, Class: ClassIN, TTL: 60,
				Order: 10, Pref: 20, Flags: "u", Services: "E2U+sip",
				Regexp: "!^.*$!sip:bob@ims.local!"}}, false
		case TypeSRV:
			return []RR{{Name: q.Name, Type: TypeSRV, Class: ClassIN, TTL: 60,
				Priority: 1, Weight: 2, Port: 5062, Target: "scscf.ims.local"}}, false
		case TypeA:
			return []RR{{Name: q.Name, Type: TypeA, Class: ClassIN, TTL: 60,
				IP: net.IPv4(127, 0, 0, 1)}}, false
		}
		return nil, true
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	addr := srv.LocalAddr().String()

	naptr, err := Query(addr, "2.0.0.0.5.5.5.9.9.9.1.e164.arpa", TypeNAPTR)
	if err != nil || len(naptr) != 1 {
		t.Fatalf("NAPTR: %v %d", err, len(naptr))
	}
	if naptr[0].Services != "E2U+sip" || naptr[0].Regexp != "!^.*$!sip:bob@ims.local!" {
		t.Fatalf("NAPTR fields: %+v", naptr[0])
	}

	srvRR, err := Query(addr, "_sip._udp.ims.local", TypeSRV)
	if err != nil || len(srvRR) != 1 || srvRR[0].Port != 5062 || srvRR[0].Target != "scscf.ims.local" {
		t.Fatalf("SRV: %v %+v", err, srvRR)
	}

	a, err := Query(addr, "scscf.ims.local", TypeA)
	if err != nil || len(a) != 1 || !a[0].IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("A: %v %+v", err, a)
	}
}

// TestNXDomain: missing names come back as (nil, nil) — NXDOMAIN is
// "no mapping", not an error, per the ENUM-miss → BGCF flow.
func TestNXDomain(t *testing.T) {
	srv := &Server{Addr: "127.0.0.1:0", Handle: func(Question) ([]RR, bool) { return nil, true }}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	rrs, err := Query(srv.LocalAddr().String(), "missing.example", TypeA)
	if err != nil || rrs != nil {
		t.Fatalf("want (nil,nil), got %v %v", rrs, err)
	}
}

// TestNameCompressionDecode: a hand-built response using a §4.1.4
// compression pointer decodes correctly (other servers compress even
// though ours does not).
func TestNameCompressionDecode(t *testing.T) {
	// Header: ID=1, QR=1, QD=1, AN=1.
	msg := []byte{
		0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0,
		// Question: "a.b" A IN — name at offset 12.
		1, 'a', 1, 'b', 0, 0, 1, 0, 1,
		// Answer: name = pointer to offset 12, A IN TTL=1 RDLEN=4.
		0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1,
	}
	m, err := Decode(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) != 1 || m.Answers[0].Name != "a.b" {
		t.Fatalf("compressed name: %+v", m.Answers)
	}
}
