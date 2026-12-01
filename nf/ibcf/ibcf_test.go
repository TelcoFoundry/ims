// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package ibcf

import (
	"strings"
	"testing"

	"github.com/TelcoFoundry/ims/libs/sip"
)

func thigApp() *App {
	cfg := Config{SIPHost: "127.0.0.1", SIPPort: 5070, THIGSecret: "lab-secret"}
	return &App{cfg: cfg, thig: sip.NewTHIG(cfg.THIGSecret, "127.0.0.1:5070")}
}

// TestTHIGTokenizeHidesInternalRR: after tokenization the peer-facing
// Record-Route names only the IBCF; internal CSCF hosts are gone.
func TestTHIGTokenizeHidesInternalRR(t *testing.T) {
	a := thigApp()
	req := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{
			sip.HdrRecordRoute: {"<sip:scscf.ims.local;lr>", "<sip:icscf.ims.local;lr>"},
		}},
		Method: "INVITE", RequestURI: "sip:bob@peer.net",
	}
	if !a.thigTokenizeRR(req) {
		t.Fatal("tokenize returned false with internal RR present")
	}
	rrs := req.GetHeaderValues(sip.HdrRecordRoute)
	joined := strings.Join(rrs, " ")
	if strings.Contains(joined, "scscf.ims.local") || strings.Contains(joined, "icscf.ims.local") {
		t.Fatalf("internal topology leaked: %q", joined)
	}
	if len(rrs) != 2 || !strings.Contains(rrs[1], "thig=") {
		t.Fatalf("expected [IBCF, token-RR], got %v", rrs)
	}
}

// TestTHIGRestoreRoute: an in-dialog request carrying the token in its
// Route set is restored to the internal entries.
func TestTHIGRestoreRoute(t *testing.T) {
	a := thigApp()
	// Egress tokenization to obtain a real token.
	src := &sip.SipRequest{SipMessage: sip.SipMessage{Headers: map[string][]string{
		sip.HdrRecordRoute: {"<sip:scscf.ims.local;lr>", "<sip:icscf.ims.local;lr>"},
	}}}
	a.thigTokenizeRR(src)
	tokenRR := src.GetHeaderValues(sip.HdrRecordRoute)[1]

	// Peer sends an in-dialog request with Route = [IBCF, token].
	inDialog := &sip.SipRequest{SipMessage: sip.SipMessage{Headers: map[string][]string{
		sip.HdrRoute: {"<sip:127.0.0.1:5070;lr>", tokenRR},
	}}, Method: "BYE"}
	a.thigRestore(&inDialog.SipMessage, sip.HdrRoute)

	routes := inDialog.GetHeaderValues(sip.HdrRoute)
	joined := strings.Join(routes, " ")
	if !strings.Contains(joined, "scscf.ims.local") || !strings.Contains(joined, "icscf.ims.local") {
		t.Fatalf("internal routing not restored: %v", routes)
	}
	if strings.Contains(joined, "thig=") {
		t.Fatalf("token not consumed: %v", routes)
	}
}

// TestTHIGRestoreResponse: a response echoing the token in Record-Route
// is restored so the internal side stores real routing.
func TestTHIGRestoreResponse(t *testing.T) {
	a := thigApp()
	src := &sip.SipRequest{SipMessage: sip.SipMessage{Headers: map[string][]string{
		sip.HdrRecordRoute: {"<sip:scscf.ims.local;lr>"},
	}}}
	a.thigTokenizeRR(src)
	tokenRR := src.GetHeaderValues(sip.HdrRecordRoute)[1]

	resp := &sip.SipResponse{SipMessage: sip.SipMessage{Headers: map[string][]string{
		sip.HdrRecordRoute: {"<sip:127.0.0.1:5070;lr>", tokenRR},
	}}, StatusCode: 200}
	a.thigRestore(&resp.SipMessage, sip.HdrRecordRoute)
	if !strings.Contains(strings.Join(resp.GetHeaderValues(sip.HdrRecordRoute), " "), "scscf.ims.local") {
		t.Fatalf("response RR not restored: %v", resp.GetHeaderValues(sip.HdrRecordRoute))
	}
}
