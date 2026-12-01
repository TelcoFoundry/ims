// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package diameter

import (
	"bytes"
	"testing"
)

var shNode = Node{OriginHost: "as.test", OriginRealm: "test", AuthApps: []uint32{AppSh}}

// TestShUDRRoundTrip: a UDR survives Build→Encode→Decode→Parse with
// its User-Identity, Data-Reference and Service-Indication intact.
func TestShUDRRoundTrip(t *testing.T) {
	m := UDR{PublicID: "sip:bob@ims.local", DataRef: DRRepositoryData, ServiceIndication: "voicemail"}.
		Build(shNode, "test")
	if m.AppID != AppSh || m.Code != CmdUserData {
		t.Fatalf("app/code = %d/%d", m.AppID, m.Code)
	}
	got, err := Decode(m.Encode())
	if err != nil {
		t.Fatal(err)
	}
	r := ParseUDR(got)
	if r.PublicID != "sip:bob@ims.local" || r.DataRef != DRRepositoryData || r.ServiceIndication != "voicemail" {
		t.Fatalf("parsed UDR = %+v", r)
	}
}

// TestShPURRoundTrip: a PUR carries the repository blob and its key.
func TestShPURRoundTrip(t *testing.T) {
	blob := []byte("<repo>state</repo>")
	m := PUR{PublicID: "sip:bob@ims.local", ServiceIndication: "voicemail", UserData: blob}.
		Build(shNode, "test")
	got, err := Decode(m.Encode())
	if err != nil {
		t.Fatal(err)
	}
	r := ParsePUR(got)
	if r.PublicID != "sip:bob@ims.local" || r.ServiceIndication != "voicemail" || !bytes.Equal(r.UserData, blob) {
		t.Fatalf("parsed PUR = %+v", r)
	}
}

// TestShSNRAndPNR: SNR carries the subscribe request type; PNR carries
// the changed data and addresses a Destination-Host.
func TestShSNRAndPNR(t *testing.T) {
	snr := SNR{PublicID: "sip:bob@ims.local", DataRef: DRRepositoryData,
		ServiceIndication: "voicemail", SubsReqType: SubsReqSubscribe}.Build(shNode, "test")
	got, _ := Decode(snr.Encode())
	if r := ParseSNR(got); r.SubsReqType != SubsReqSubscribe || r.DataRef != DRRepositoryData {
		t.Fatalf("parsed SNR = %+v", r)
	}

	pnr := PNR{PublicID: "sip:bob@ims.local", UserData: []byte("x")}.Build(shNode, "test", "as.test")
	gotP, _ := Decode(pnr.Encode())
	if gotP.Str(AvpDestinationHost) != "as.test" {
		t.Fatalf("PNR Destination-Host = %q", gotP.Str(AvpDestinationHost))
	}
	if ParsePNR(gotP).PublicID != "sip:bob@ims.local" {
		t.Fatal("PNR public id lost")
	}
}

// TestUserIdentityOf: extraction works from the grouped User-Identity
// AVP and falls back to a bare Public-Identity.
func TestUserIdentityOf(t *testing.T) {
	grouped := &Message{}
	grouped.AVPs = append(grouped.AVPs, userIdentityAVP("sip:carol@ims.local"))
	if got := UserIdentityOf(grouped); got != "sip:carol@ims.local" {
		t.Fatalf("grouped extraction = %q", got)
	}
	bare := &Message{}
	bare.AVPs = append(bare.AVPs, New3GPP(AvpPublicIdentity, []byte("sip:dan@ims.local")))
	if got := UserIdentityOf(bare); got != "sip:dan@ims.local" {
		t.Fatalf("bare fallback = %q", got)
	}
}
