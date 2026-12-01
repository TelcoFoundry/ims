// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package tas

import (
	"strings"
	"testing"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

func reqWithHistory(entries ...string) *sip.SipRequest {
	r := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "INVITE", RequestURI: "sip:bob@ims.local",
	}
	for _, e := range entries {
		r.AddHeader("History-Info", e, false)
	}
	return r
}

// TestDiversionDepth counts each hi-entry across folded and repeated
// History-Info headers.
func TestDiversionDepth(t *testing.T) {
	if d := diversionDepth(reqWithHistory()); d != 0 {
		t.Fatalf("empty depth = %d", d)
	}
	// One header carrying two comma-separated entries.
	if d := diversionDepth(reqWithHistory("<sip:a>;index=1, <sip:b>;index=1.1;rc")); d != 2 {
		t.Fatalf("folded depth = %d, want 2", d)
	}
	// Two separate headers.
	if d := diversionDepth(reqWithHistory("<sip:a>;index=1", "<sip:b>;index=2")); d != 2 {
		t.Fatalf("multi-header depth = %d, want 2", d)
	}
}

// TestAppendHistoryInfo accumulates rather than replacing the chain.
func TestAppendHistoryInfo(t *testing.T) {
	req := reqWithHistory("<sip:orig@ims.local>;index=1")
	got := appendHistoryInfo(req, "sip:bob@ims.local", "sip:vm@ims.local")
	if !strings.Contains(got, "<sip:orig@ims.local>;index=1") {
		t.Fatalf("prior entry dropped: %q", got)
	}
	if !strings.Contains(got, "sip:vm@ims.local") || !strings.Contains(got, ";rc") {
		t.Fatalf("new retargeting entry missing: %q", got)
	}
}

// TestIsNoReply covers the CFNRy trigger set.
func TestIsNoReply(t *testing.T) {
	for _, c := range []int{408, 480, 487} {
		if !isNoReply(c) {
			t.Fatalf("%d should be no-reply", c)
		}
	}
	for _, c := range []int{200, 486, 603, 302} {
		if isNoReply(c) {
			t.Fatalf("%d should NOT be no-reply", c)
		}
	}
}

// TestRedirectFinal rewrites a final into a 302 toward the target.
func TestRedirectFinal(t *testing.T) {
	a := &App{cfg: Config{}}
	a.mExec = metrics.NewRegistry().Counter("t", "")
	resp := &sip.SipResponse{SipMessage: sip.SipMessage{Headers: map[string][]string{}}, StatusCode: 486}
	a.redirectFinal(resp, "sip:bob@ims.local", "sip:vm@ims.local", "CFB", "busy")
	if resp.StatusCode != 302 {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if c := resp.GetHeader(sip.HdrContact); c != "<sip:vm@ims.local>" {
		t.Fatalf("Contact = %q", c)
	}
}
