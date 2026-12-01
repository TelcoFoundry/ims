// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// RTCP — sender/receiver reports for the MRFP media sessions.
//
// Spec anchors (specs/ietf/rfc3550.txt):
//   - §6.4.1 Sender Report (SR, PT=200): NTP+RTP timestamps and the
//     sender's packet/octet counts, plus reception report blocks.
//   - §6.4.2 Receiver Report (RR, PT=201): report blocks only.
//   - §6.4.1 report block: fraction lost, cumulative lost, extended
//     highest sequence, interarrival jitter, LSR, DLSR.
//   - §A.8 interarrival-jitter estimator; §A.3 sequence/loss counting.
//   - RFC 5761 §4 rtcp-mux: RTCP shares the RTP port, demuxed by the
//     packet-type byte (200–204) which cannot collide with the RTP
//     payload types this profile uses.
//
// The MRFP is an active sender toward every participant (it transmits
// the mix / active-speaker video), so it emits SR; the report block it
// carries describes what it received FROM that participant, giving the
// endpoint loss/jitter feedback for its uplink.
package mrfp

import (
	"encoding/binary"
	"time"
)

// RTCP packet types (RFC 3550 §12.1).
const (
	rtcpSR   = 200
	rtcpRR   = 201
	rtcpSDES = 202
	rtcpBYE  = 203
	rtcpAPP  = 204
)

// ntpNow returns the 64-bit NTP timestamp (RFC 3550 §4): seconds since
// 1900 in the high 32 bits, fractional seconds in the low 32.
func ntpNow(t time.Time) uint64 {
	const unixToNTP = 2208988800 // seconds between 1900 and 1970
	sec := uint64(t.Unix()) + unixToNTP
	frac := uint64(t.Nanosecond()) << 32 / 1_000_000_000
	return sec<<32 | frac
}

// reportBlock is one RFC 3550 §6.4.1 reception report block (24 bytes).
type reportBlock struct {
	SSRC           uint32
	FractionLost   byte
	CumulativeLost uint32 // 24-bit
	ExtHighSeq     uint32
	Jitter         uint32
	LSR            uint32
	DLSR           uint32
}

func (rb reportBlock) append(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, rb.SSRC)
	b = append(b, rb.FractionLost,
		byte(rb.CumulativeLost>>16), byte(rb.CumulativeLost>>8), byte(rb.CumulativeLost))
	b = binary.BigEndian.AppendUint32(b, rb.ExtHighSeq)
	b = binary.BigEndian.AppendUint32(b, rb.Jitter)
	b = binary.BigEndian.AppendUint32(b, rb.LSR)
	b = binary.BigEndian.AppendUint32(b, rb.DLSR)
	return b
}

// buildSenderReport assembles an SR (RFC 3550 §6.4.1).
func buildSenderReport(ssrc uint32, ntp uint64, rtpTS, pktCount, octetCount uint32, blocks []reportBlock) []byte {
	b := make([]byte, 0, 28+24*len(blocks))
	b = append(b, 0x80|byte(len(blocks)&0x1f), rtcpSR, 0, 0) // V=2,P=0,RC | PT | len placeholder
	b = binary.BigEndian.AppendUint32(b, ssrc)
	b = binary.BigEndian.AppendUint64(b, ntp)
	b = binary.BigEndian.AppendUint32(b, rtpTS)
	b = binary.BigEndian.AppendUint32(b, pktCount)
	b = binary.BigEndian.AppendUint32(b, octetCount)
	for _, rb := range blocks {
		b = rb.append(b)
	}
	putRTCPLength(b)
	return b
}

// buildReceiverReport assembles an RR (RFC 3550 §6.4.2).
func buildReceiverReport(ssrc uint32, blocks []reportBlock) []byte {
	b := make([]byte, 0, 8+24*len(blocks))
	b = append(b, 0x80|byte(len(blocks)&0x1f), rtcpRR, 0, 0)
	b = binary.BigEndian.AppendUint32(b, ssrc)
	for _, rb := range blocks {
		b = rb.append(b)
	}
	putRTCPLength(b)
	return b
}

// putRTCPLength stamps the length field (32-bit words minus one).
func putRTCPLength(b []byte) {
	words := len(b)/4 - 1
	binary.BigEndian.PutUint16(b[2:4], uint16(words))
}

// isRTCP demuxes an incoming datagram on the rtcp-mux'd port: an RTCP
// packet's second byte is a packet type in 200–204 (RFC 5761 §4).
func isRTCP(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	pt := data[1]
	return pt >= rtcpSR && pt <= rtcpAPP
}

// parseSRTimestamp extracts the middle 32 bits of an SR's NTP timestamp
// (the LSR value a peer echoes back, RFC 3550 §6.4.1). Returns 0 if the
// packet is not a parseable SR.
func parseSRTimestamp(data []byte) uint32 {
	if len(data) < 16 || data[1] != rtcpSR {
		return 0
	}
	ntp := binary.BigEndian.Uint64(data[8:16])
	return uint32(ntp >> 16) // middle 32 bits
}
