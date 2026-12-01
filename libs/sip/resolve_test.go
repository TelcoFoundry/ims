// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Tests for RFC 3263 candidate ordering (RFC 2782 SRV weighting) and
// the RFC 3261 §16.6 step 6 strict-route rewrite.
package sip

import (
	"testing"

	"github.com/TelcoFoundry/ims/libs/dnslite"
)

// TestOrderSRVPriority: lower priority is always tried before higher,
// regardless of weight (RFC 2782).
func TestOrderSRVPriority(t *testing.T) {
	recs := []dnslite.RR{
		{Type: dnslite.TypeSRV, Priority: 20, Weight: 100, Port: 5060, Target: "b"},
		{Type: dnslite.TypeSRV, Priority: 10, Weight: 0, Port: 5060, Target: "a"},
	}
	got := orderSRV(recs)
	if len(got) != 2 || got[0].Target != "a" || got[1].Target != "b" {
		t.Fatalf("priority order wrong: %+v", got)
	}
}

// TestWeightedShuffleDistribution: within one priority, selection is
// proportional to weight. With weights 1:99 the heavy target should
// lead the vast majority of the time.
func TestWeightedShuffleDistribution(t *testing.T) {
	group := []dnslite.RR{
		{Type: dnslite.TypeSRV, Priority: 10, Weight: 1, Target: "light"},
		{Type: dnslite.TypeSRV, Priority: 10, Weight: 99, Target: "heavy"},
	}
	heavyFirst := 0
	const n = 2000
	for i := 0; i < n; i++ {
		out := weightedShuffle(group)
		if out[0].Target == "heavy" {
			heavyFirst++
		}
	}
	// Expect ~99%; allow generous slack for RNG variance.
	if heavyFirst < n*85/100 {
		t.Fatalf("heavy target led only %d/%d times — weighting not applied", heavyFirst, n)
	}
	// Both must remain reachable in the failover order (full permutation).
	out := weightedShuffle(group)
	if len(out) != 2 {
		t.Fatalf("shuffle dropped a record: %+v", out)
	}
}

// TestWeightedShuffleAllZero: all-zero weights still return every
// record (order unspecified but complete).
func TestWeightedShuffleAllZero(t *testing.T) {
	group := []dnslite.RR{
		{Type: dnslite.TypeSRV, Weight: 0, Target: "x"},
		{Type: dnslite.TypeSRV, Weight: 0, Target: "y"},
		{Type: dnslite.TypeSRV, Weight: 0, Target: "z"},
	}
	out := weightedShuffle(group)
	if len(out) != 3 {
		t.Fatalf("all-zero shuffle dropped records: %+v", out)
	}
}

// TestWireDestLooseRoute: a loose route (;lr) becomes the dest and the
// Route set is left untouched (the downstream loose router pops it).
func TestWireDestLooseRoute(t *testing.T) {
	ep := &Endpoint{ViaHost: "127.0.0.1", ViaPort: 5060}
	req := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{
			HdrRoute: {"<sip:p.example.com;lr>"},
		}},
		Method:     "INVITE",
		RequestURI: "sip:bob@example.com",
	}
	dest := ep.wireDest(req, "")
	if dest != "sip:p.example.com;lr" {
		t.Fatalf("loose dest = %q, want the route URI", dest)
	}
	if req.RequestURI != "sip:bob@example.com" {
		t.Fatalf("loose routing must not rewrite Request-URI, got %q", req.RequestURI)
	}
	if rs := req.GetHeaderValues(HdrRoute); len(rs) != 1 {
		t.Fatalf("loose routing must keep the Route set, got %v", rs)
	}
}

// TestWireDestStrictRoute: a strict route (no ;lr) triggers the
// §16.6 step 6 rewrite — Request-URI moves to the Route tail, the
// strict route is promoted into the Request-URI and popped.
func TestWireDestStrictRoute(t *testing.T) {
	ep := &Endpoint{ViaHost: "127.0.0.1", ViaPort: 5060}
	req := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{
			HdrRoute: {"<sip:strict.example.com>", "<sip:next.example.com;lr>"},
		}},
		Method:     "INVITE",
		RequestURI: "sip:bob@example.com",
	}
	dest := ep.wireDest(req, "")
	if dest != "sip:strict.example.com" {
		t.Fatalf("strict dest = %q, want the promoted strict route", dest)
	}
	if req.RequestURI != "sip:strict.example.com" {
		t.Fatalf("Request-URI = %q, want the strict route", req.RequestURI)
	}
	rs := req.GetHeaderValues(HdrRoute)
	if len(rs) != 2 || rs[0] != "<sip:next.example.com;lr>" || rs[1] != "<sip:bob@example.com>" {
		t.Fatalf("Route set after rewrite = %v, want [next, original-RURI]", rs)
	}
}

// TestWireDestExplicitNextHop: an explicit next hop wins and leaves
// the message untouched.
func TestWireDestExplicitNextHop(t *testing.T) {
	ep := &Endpoint{ViaHost: "127.0.0.1", ViaPort: 5060}
	req := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{}},
		Method:     "INVITE", RequestURI: "sip:bob@example.com",
	}
	if got := ep.wireDest(req, "sip:hop.example.com"); got != "sip:hop.example.com" {
		t.Fatalf("explicit next hop = %q", got)
	}
}

// TestMergeKey: identity is built from Call-ID + From-tag + CSeq, and
// is empty when the From tag is absent.
func TestMergeKey(t *testing.T) {
	withTag := &SipRequest{SipMessage: SipMessage{Headers: map[string][]string{
		HdrCallID: {"abc@h"},
		HdrFrom:   {"<sip:a@h>;tag=xyz"},
		HdrCSeq:   {"1 INVITE"},
	}}}
	if k := mergeKey(withTag); k != "abc@h|xyz|1 INVITE" {
		t.Fatalf("mergeKey = %q", k)
	}
	noTag := &SipRequest{SipMessage: SipMessage{Headers: map[string][]string{
		HdrCallID: {"abc@h"},
		HdrFrom:   {"<sip:a@h>"},
		HdrCSeq:   {"1 INVITE"},
	}}}
	if k := mergeKey(noTag); k != "" {
		t.Fatalf("mergeKey without From tag = %q, want empty", k)
	}
}
