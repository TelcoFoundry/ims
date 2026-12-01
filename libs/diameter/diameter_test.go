// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package diameter

import (
	"context"
	"testing"
	"time"
)

// TestCodecRoundTrip: header + plain, vendor, and grouped AVPs
// survive Encode→Decode byte-identically in meaning (RFC 6733 §3/§4).
func TestCodecRoundTrip(t *testing.T) {
	m := &Message{Version: 1, Flags: FlagRequest | FlagProxiable,
		Code: CmdUserAuthorization, AppID: AppCx, HopByHop: 0xdeadbeef, EndToEnd: 0x0badf00d}
	m.AVPs = append(m.AVPs,
		NewAVP(AvpUserName, []byte("alice@ims.local")), // 15 bytes → padding exercised
		New3GPP(AvpPublicIdentity, []byte("sip:alice@ims.local")),
		NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(AppCx)),
		)),
	)
	got, err := Decode(m.Encode())
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Code != CmdUserAuthorization || got.AppID != AppCx ||
		got.HopByHop != 0xdeadbeef || got.EndToEnd != 0x0badf00d || !got.IsRequest() {
		t.Fatalf("header mismatch: %+v", got)
	}
	if got.Str(AvpUserName) != "alice@ims.local" {
		t.Fatalf("User-Name: %q", got.Str(AvpUserName))
	}
	pi := got.Get(AvpPublicIdentity)
	if pi == nil || pi.VendorID != Vendor3GPP || pi.Flags&AvpFlagVendor == 0 {
		t.Fatalf("Public-Identity vendor flags wrong: %+v", pi)
	}
	inner, err := got.Get(AvpVendorSpecificAppID).GroupedAVPs()
	if err != nil || len(inner) != 2 {
		t.Fatalf("grouped: %v %d", err, len(inner))
	}
}

// TestExperimentalResult: the grouped Experimental-Result AVP reads
// back via ResultOrExperimental (TS 29.229 §6.2 answer shape).
func TestExperimentalResult(t *testing.T) {
	m := &Message{Version: 1, Code: CmdUserAuthorization, AppID: AppCx}
	m.AVPs = append(m.AVPs, ExperimentalResult(ExpErrorIdentityNotRegistered))
	got, err := Decode(m.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if rc := got.ResultOrExperimental(); rc != ExpErrorIdentityNotRegistered {
		t.Fatalf("result = %d, want %d", rc, ExpErrorIdentityNotRegistered)
	}
}

// TestPeerHandshakeAndRequest: full CER/CEA over loopback TCP, then
// one application request/answer correlated by Hop-by-Hop (§6.2).
func TestPeerHandshakeAndRequest(t *testing.T) {
	serverNode := Node{OriginHost: "hss.test", OriginRealm: "test", AuthApps: []uint32{AppCx}}
	srv, err := Listen("127.0.0.1:0", serverNode, func(req *Message) *Message {
		ans := CxAnswer(serverNode, req)
		ans.AVPs = append(ans.AVPs, NewAVP(AvpResultCode, U32(ResultSuccess)))
		return ans
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	clientNode := Node{OriginHost: "scscf.test", OriginRealm: "test", AuthApps: []uint32{AppCx}}
	peer := Dial(srv.Addr().String(), clientNode, nil)
	defer peer.Close()

	deadline := time.Now().Add(5 * time.Second)
	for !peer.Open() {
		if time.Now().After(deadline) {
			t.Fatal("peer never opened (CER/CEA)")
		}
		time.Sleep(10 * time.Millisecond)
	}

	req := UAR{IMPI: "u@test", IMPU: "sip:u@test", VisitedNetwork: "test",
		AuthType: UATRegistration}.Build(clientNode, "test")
	ans, err := peer.Request(context.Background(), req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if ans.Uint(AvpResultCode) != ResultSuccess {
		t.Fatalf("answer result %d", ans.Uint(AvpResultCode))
	}
	if ans.Str(AvpSessionID) != req.Str(AvpSessionID) {
		t.Fatal("Session-Id not mirrored")
	}
}
