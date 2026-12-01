// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package scscf

import (
	"testing"

	"github.com/TelcoFoundry/ims/libs/sip"
)

func req(method, ruri, body string, hdrs map[string]string) *sip.SipRequest {
	r := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}, Body: body},
		Method:     method, RequestURI: ruri,
	}
	for k, v := range hdrs {
		r.SetHeader(k, v)
	}
	return r
}

func sc(v int) *int { return &v }

// TestIFC_CNF_MethodAndSessionCase — the synthesized simple form:
// Method INVITE (group 0) AND SessionCase orig (group 1), CNF.
func TestIFC_CNF_MethodAndSessionCase(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{
		{Group: 0, Method: "INVITE"},
		{Group: 1, SessionCase: sc(CaseOriginating)},
	}}
	if !f.Matches(req("INVITE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("INVITE orig should match")
	}
	if f.Matches(req("INVITE", "sip:b@x", "", nil), CaseTerminating) {
		t.Fatal("INVITE term must NOT match an orig iFC")
	}
	if f.Matches(req("MESSAGE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("MESSAGE must not match a Method=INVITE iFC")
	}
}

// TestIFC_CNF_OrWithinGroup — one group, two SPTs = OR (INVITE or
// MESSAGE).
func TestIFC_CNF_OrWithinGroup(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{
		{Group: 0, Method: "INVITE"},
		{Group: 0, Method: "MESSAGE"},
	}}
	if !f.Matches(req("MESSAGE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("MESSAGE should match (INVITE OR MESSAGE)")
	}
	if f.Matches(req("BYE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("BYE should not match")
	}
}

// TestIFC_Negation — !MESSAGE (any method except MESSAGE).
func TestIFC_Negation(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{{Group: 0, Negated: true, Method: "MESSAGE"}}}
	if !f.Matches(req("INVITE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("INVITE should match !MESSAGE")
	}
	if f.Matches(req("MESSAGE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("MESSAGE should NOT match !MESSAGE")
	}
}

// TestIFC_RequestURIRegex.
func TestIFC_RequestURIRegex(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{{Group: 0, RequestURI: `sip:sos@`}}}
	if !f.Matches(req("INVITE", "sip:sos@ims.local", "", nil), CaseOriginating) {
		t.Fatal("sos RURI should match")
	}
	if f.Matches(req("INVITE", "sip:bob@ims.local", "", nil), CaseOriginating) {
		t.Fatal("bob RURI should not match sos pattern")
	}
}

// TestIFC_SIPHeaderContent — P-Asserted-Identity containing "alice".
func TestIFC_SIPHeaderContent(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{{Group: 0, Header: "P-Asserted-Identity", Content: "alice"}}}
	if !f.Matches(req("INVITE", "sip:b@x", "", map[string]string{"P-Asserted-Identity": "<sip:alice@ims.local>"}), CaseOriginating) {
		t.Fatal("PAI alice should match")
	}
	if f.Matches(req("INVITE", "sip:b@x", "", map[string]string{"P-Asserted-Identity": "<sip:bob@ims.local>"}), CaseOriginating) {
		t.Fatal("PAI bob should not match")
	}
}

// TestIFC_SDPLine — trigger on a video media line.
func TestIFC_SDPLine(t *testing.T) {
	f := ParsedIFC{SPTs: []ParsedSPT{{Group: 0, SDPLine: "m=video"}}}
	withVideo := "v=0\r\nm=audio 5000 RTP/AVP 0\r\nm=video 5002 RTP/AVP 99\r\n"
	audioOnly := "v=0\r\nm=audio 5000 RTP/AVP 0\r\n"
	if !f.Matches(req("INVITE", "sip:b@x", withVideo, nil), CaseOriginating) {
		t.Fatal("video SDP should match m=video")
	}
	if f.Matches(req("INVITE", "sip:b@x", audioOnly, nil), CaseOriginating) {
		t.Fatal("audio-only SDP should not match m=video")
	}
}

// TestIFC_DNF — OR of groups: (INVITE AND orig) OR (MESSAGE).
func TestIFC_DNF(t *testing.T) {
	f := ParsedIFC{DNF: true, SPTs: []ParsedSPT{
		{Group: 0, Method: "INVITE"},
		{Group: 0, SessionCase: sc(CaseOriginating)},
		{Group: 1, Method: "MESSAGE"},
	}}
	if !f.Matches(req("MESSAGE", "sip:b@x", "", nil), CaseTerminating) {
		t.Fatal("MESSAGE term should match via group 1")
	}
	if !f.Matches(req("INVITE", "sip:b@x", "", nil), CaseOriginating) {
		t.Fatal("INVITE orig should match via group 0")
	}
	if f.Matches(req("INVITE", "sip:b@x", "", nil), CaseTerminating) {
		t.Fatal("INVITE term should not match (group 0 needs orig, group 1 needs MESSAGE)")
	}
}

// TestParseUserData_RoundTrip — the rich XML the HSS emits parses back
// into an evaluable profile.
func TestParseUserData_RoundTrip(t *testing.T) {
	xml := `<?xml version="1.0"?><IMSSubscription><PrivateID>impi@x</PrivateID>` +
		`<ServiceProfile><PublicIdentity><Identity>sip:a@x</Identity></PublicIdentity>` +
		`<InitialFilterCriteria><Priority>0</Priority><TriggerPoint>` +
		`<ConditionTypeCNF>0</ConditionTypeCNF>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>0</Group><Method>INVITE</Method></SPT>` +
		`<SPT><ConditionNegated>0</ConditionNegated><Group>1</Group><SessionCase>0</SessionCase></SPT>` +
		`</TriggerPoint><ApplicationServer><ServerName>sip:as@x</ServerName>` +
		`<DefaultHandling>1</DefaultHandling></ApplicationServer></InitialFilterCriteria>` +
		`</ServiceProfile></IMSSubscription>`
	sp, err := ParseUserData([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	if len(sp.IFCs) != 1 || sp.IFCs[0].DefaultHandling != SessionTerminated {
		t.Fatalf("DefaultHandling not parsed: %+v", sp.IFCs)
	}
	ifc, _ := sp.NextIFC(0, req("INVITE", "sip:b@x", "", nil), CaseOriginating)
	if ifc == nil || ifc.AS != "sip:as@x" {
		t.Fatalf("orig INVITE should select the AS, got %+v", ifc)
	}
	if ifc, _ := sp.NextIFC(0, req("INVITE", "sip:b@x", "", nil), CaseTerminating); ifc != nil {
		t.Fatal("term INVITE should not match an orig iFC")
	}
}
