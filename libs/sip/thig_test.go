// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import "testing"

// TestTHIGRoundTrip: entries survive Encrypt→Decrypt and a wrong key
// (or tampered token) fails to open.
func TestTHIGRoundTrip(t *testing.T) {
	th := NewTHIG("s3cr3t", "ibcf.ims.local:5070")
	if th == nil {
		t.Fatal("NewTHIG returned nil for a non-empty secret")
	}
	entries := []string{"<sip:scscf.ims.local;lr>", "<sip:icscf.ims.local;lr>"}
	token := th.Encrypt(entries)
	if token == "" {
		t.Fatal("empty token")
	}
	got, err := th.Decrypt(token)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if len(got) != 2 || got[0] != entries[0] || got[1] != entries[1] {
		t.Fatalf("round-trip mismatch: %v", got)
	}

	// A different secret must not decrypt the token (GCM auth).
	other := NewTHIG("different", "x")
	if _, err := other.Decrypt(token); err == nil {
		t.Fatal("token decrypted under the wrong key")
	}
	// A tampered token fails to authenticate.
	if _, err := th.Decrypt(token[:len(token)-2] + "AA"); err == nil {
		t.Fatal("tampered token authenticated")
	}
}

// TestTHIGDisabled: an empty secret disables topology hiding.
func TestTHIGDisabled(t *testing.T) {
	if NewTHIG("", "ibcf") != nil {
		t.Fatal("empty secret should disable THIG")
	}
}

// TestTHIGTokenSurvivesURIParam: the base64url token round-trips
// through a Record-Route URI parameter (no chars that break parsing).
func TestTHIGTokenSurvivesURIParam(t *testing.T) {
	th := NewTHIG("s3cr3t", "ibcf.ims.local:5070")
	token := th.Encrypt([]string{"<sip:scscf.ims.local;lr>", "<sip:pcscf.ims.local;lr>"})
	rr := "<sip:ibcf.ims.local:5070;lr;tokenized-by=ibcf.ims.local:5070;thig=" + token + ">"
	addr, err := ParseAddress(rr)
	if err != nil {
		t.Fatalf("parse token-RR: %v", err)
	}
	if addr.URI.Params["thig"] != token {
		t.Fatalf("thig param lost: %q vs %q", addr.URI.Params["thig"], token)
	}
	got, err := th.Decrypt(addr.URI.Params["thig"])
	if err != nil || len(got) != 2 {
		t.Fatalf("decrypt from param: %v %v", got, err)
	}
}
