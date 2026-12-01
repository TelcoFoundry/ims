// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import "testing"

func TestParseURI(t *testing.T) {
	cases := []struct {
		in         string
		scheme     string
		user, host string
		port       int
		lr, tel    bool
	}{
		{"sip:alice@ims.local", "sip", "alice", "ims.local", 0, false, false},
		{"sip:alice@127.0.0.1:5060;transport=udp", "sip", "alice", "127.0.0.1", 5060, false, false},
		{"sip:127.0.0.1:5062;lr;orig", "sip", "", "127.0.0.1", 5062, true, false},
		{"sips:bob@biloxi.com", "sips", "bob", "biloxi.com", 0, false, false},
		{"tel:+19995550001;phone-context=ims.local", "tel", "+19995550001", "", 0, false, true},
		{"sip:alice@[::1]:5090", "sip", "alice", "[::1]", 5090, false, false},
	}
	for _, c := range cases {
		u, err := ParseURI(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if u.Scheme != c.scheme || u.User != c.user || u.Host != c.host || u.Port != c.port ||
			u.HasLR() != c.lr || u.IsTel() != c.tel {
			t.Fatalf("%s → %+v", c.in, u)
		}
	}
	if _, err := ParseURI("http://example.com"); err == nil {
		t.Fatal("http scheme must be rejected (416 path)")
	}
}

func TestParseAddress(t *testing.T) {
	a, err := ParseAddress(`"Alice" <sip:alice@ims.local>;tag=abc123`)
	if err != nil {
		t.Fatal(err)
	}
	if a.Display != "Alice" || a.URI.User != "alice" || a.Params["tag"] != "abc123" {
		t.Fatalf("name-addr: %+v", a)
	}
	// Bare addr-spec with a tag: RFC 3261 From-style — tag is a
	// header param even without <>.
	b, err := ParseAddress("sip:bob@ims.local;tag=xyz")
	if err != nil {
		t.Fatal(err)
	}
	if b.Params["tag"] != "xyz" {
		t.Fatalf("bare tag: %+v", b)
	}
	if _, ok := b.URI.Params["tag"]; ok {
		t.Fatal("tag leaked into URI params")
	}
}

func TestPopVia(t *testing.T) {
	m := &SipMessage{Headers: map[string][]string{}}
	m.AddHeader(HdrVia, "SIP/2.0/UDP a:1;branch=z9hG4bK1", false)
	m.AddHeader(HdrVia, "SIP/2.0/UDP b:2;branch=z9hG4bK2", false)
	top := PopVia(m)
	if top != "SIP/2.0/UDP a:1;branch=z9hG4bK1" {
		t.Fatalf("popped %q", top)
	}
	if got := TopVia(m); got != "SIP/2.0/UDP b:2;branch=z9hG4bK2" {
		t.Fatalf("remaining %q", got)
	}
}
