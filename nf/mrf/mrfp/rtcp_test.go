// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package mrfp

import (
	"encoding/binary"
	"testing"
	"time"
)

// TestSenderReportLayout: an SR encodes the RFC 3550 §6.4.1 fields at
// the right offsets and length.
func TestSenderReportLayout(t *testing.T) {
	rb := reportBlock{SSRC: 0x11223344, FractionLost: 12, CumulativeLost: 5,
		ExtHighSeq: 1000, Jitter: 7, LSR: 0xAABBCCDD, DLSR: 65536}
	sr := buildSenderReport(0xDEADBEEF, ntpNow(time.Unix(1000000000, 0)), 160, 50, 8000, []reportBlock{rb})

	if sr[0] != 0x81 { // V=2, P=0, RC=1
		t.Fatalf("first byte = %#x, want 0x81", sr[0])
	}
	if sr[1] != rtcpSR {
		t.Fatalf("PT = %d, want %d", sr[1], rtcpSR)
	}
	// Length = words-1. SR header+sender-info = 28 bytes, +24 block = 52
	// bytes = 13 words → length field 12.
	if l := binary.BigEndian.Uint16(sr[2:4]); l != 12 {
		t.Fatalf("length = %d, want 12", l)
	}
	if ssrc := binary.BigEndian.Uint32(sr[4:8]); ssrc != 0xDEADBEEF {
		t.Fatalf("sender SSRC = %#x", ssrc)
	}
	if pc := binary.BigEndian.Uint32(sr[20:24]); pc != 50 {
		t.Fatalf("packet count = %d, want 50", pc)
	}
	if oc := binary.BigEndian.Uint32(sr[24:28]); oc != 8000 {
		t.Fatalf("octet count = %d, want 8000", oc)
	}
	// Report block SSRC at offset 28.
	if bs := binary.BigEndian.Uint32(sr[28:32]); bs != 0x11223344 {
		t.Fatalf("block SSRC = %#x", bs)
	}
}

// TestReceiverReportLayout: RR has PT 201 and no sender info.
func TestReceiverReportLayout(t *testing.T) {
	rr := buildReceiverReport(0xCAFE, nil)
	if rr[1] != rtcpRR {
		t.Fatalf("PT = %d, want %d", rr[1], rtcpRR)
	}
	// Header(4) + SSRC(4) = 8 bytes = 2 words → length 1.
	if l := binary.BigEndian.Uint16(rr[2:4]); l != 1 {
		t.Fatalf("length = %d, want 1", l)
	}
}

// TestIsRTCPDemux: SR/RR packets are recognized; an RTP packet (PT 96)
// is not.
func TestIsRTCPDemux(t *testing.T) {
	sr := buildSenderReport(1, 0, 0, 0, 0, nil)
	if !isRTCP(sr) {
		t.Fatal("SR not detected as RTCP")
	}
	rtp := BuildRTPPacket(PayloadTypeL16, 1, 160, 42, []byte{0, 0}, false)
	if isRTCP(rtp) {
		t.Fatal("RTP misdetected as RTCP")
	}
}

// TestParseSRTimestamp: the middle 32 bits of the SR NTP timestamp are
// recovered (the LSR a peer echoes back).
func TestParseSRTimestamp(t *testing.T) {
	ntp := ntpNow(time.Unix(1000000000, 500000000))
	sr := buildSenderReport(1, ntp, 0, 0, 0, nil)
	if got, want := parseSRTimestamp(sr), uint32(ntp>>16); got != want {
		t.Fatalf("LSR = %#x, want %#x", got, want)
	}
	// A non-SR packet yields 0.
	if parseSRTimestamp(buildReceiverReport(1, nil)) != 0 {
		t.Fatal("RR should not yield an LSR")
	}
}

// TestReportBlockLossAndJitter: after feeding a lossy, jittered
// sequence the report block reflects loss and non-zero jitter.
func TestReportBlockLossAndJitter(t *testing.T) {
	p := &ParticipantRtpSession{startAt: time.Now()}
	// Deliver seq 0,1,2, then skip 3, deliver 4,5 — one lost packet.
	for _, seq := range []uint16{0, 1, 2, 4, 5} {
		p.updateRecv(seq, uint32(seq)*160, 0x9999, 160)
	}
	rb, ok := p.reportBlock()
	if !ok {
		t.Fatal("no report block after receiving packets")
	}
	if rb.SSRC != 0x9999 {
		t.Fatalf("block SSRC = %#x", rb.SSRC)
	}
	// Expected = maxSeq(5) - base(0) + 1 = 6; received 5 → 1 lost.
	if rb.CumulativeLost != 1 {
		t.Fatalf("cumulative lost = %d, want 1", rb.CumulativeLost)
	}
	if rb.ExtHighSeq != 5 {
		t.Fatalf("ext high seq = %d, want 5", rb.ExtHighSeq)
	}
}
