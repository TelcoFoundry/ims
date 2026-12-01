// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package diameter

import (
	"context"
	"testing"
	"time"
)

func waitOpen(t *testing.T, p *Peer) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !p.Open() {
		if time.Now().After(deadline) {
			t.Fatal("peer never opened")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRealmRelay: a request for a foreign realm is relayed to the
// upstream peer that serves it and the answer flows back (RFC 6733
// §6.1.9).
func TestRealmRelay(t *testing.T) {
	// Backend home of "backend.net": answers UAR with a marker.
	backendNode := Node{OriginHost: "hss.backend.net", OriginRealm: "backend.net", AuthApps: []uint32{AppCx}}
	backend, err := Listen("127.0.0.1:0", backendNode, func(req *Message) *Message {
		ans := CxAnswer(backendNode, req)
		ans.AVPs = append(ans.AVPs,
			NewAVP(AvpResultCode, U32(ResultSuccess)),
			New3GPP(AvpServerName, []byte("sip:home@backend.net")),
		)
		return ans
	})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	// Relay for "relay.net": routes backend.net upstream.
	relayNode := Node{OriginHost: "dra.relay.net", OriginRealm: "relay.net", AuthApps: []uint32{AppCx}}
	upstream := Dial(backend.Addr().String(), relayNode, nil)
	defer upstream.Close()
	waitOpen(t, upstream)

	table := NewRealmTable()
	table.Add("backend.net", upstream)
	localHit := false
	relay, err := Listen("127.0.0.1:0", relayNode, RelayHandler(
		func(req *Message) *Message { localHit = true; return CxAnswer(relayNode, req) },
		table, "relay.net"))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	// Client dials the relay, asks for backend.net.
	clientNode := Node{OriginHost: "scscf.relay.net", OriginRealm: "relay.net", AuthApps: []uint32{AppCx}}
	client := Dial(relay.Addr().String(), clientNode, nil)
	defer client.Close()
	waitOpen(t, client)

	req := UAR{IMPI: "u@backend.net", IMPU: "sip:u@backend.net", VisitedNetwork: "backend.net",
		AuthType: UATRegistration}.Build(clientNode, "backend.net")
	ans, err := client.Request(context.Background(), req)
	if err != nil {
		t.Fatalf("relayed request: %v", err)
	}
	if ans.Uint(AvpResultCode) != ResultSuccess {
		t.Fatalf("relayed answer result = %d", ans.Uint(AvpResultCode))
	}
	if ans.Str(AvpServerName) != "sip:home@backend.net" {
		t.Fatalf("answer not from backend: %q", ans.Str(AvpServerName))
	}
	if localHit {
		t.Fatal("foreign-realm request wrongly handled locally")
	}
}

// TestRealmRelayUnrouted: a foreign realm with no route answers
// DIAMETER_REALM_NOT_SERVED.
func TestRealmRelayUnrouted(t *testing.T) {
	node := Node{OriginHost: "dra.relay.net", OriginRealm: "relay.net", AuthApps: []uint32{AppCx}}
	h := RelayHandler(func(req *Message) *Message { return CxAnswer(node, req) }, NewRealmTable(), "relay.net")
	req := UAR{IMPI: "u@x.net", IMPU: "sip:u@x.net", VisitedNetwork: "x.net", AuthType: UATRegistration}.
		Build(node, "unknown.net")
	ans := h(req)
	if ans.Uint(AvpResultCode) != ResultRealmNotServed {
		t.Fatalf("result = %d, want REALM_NOT_SERVED", ans.Uint(AvpResultCode))
	}
	if ans.Flags&FlagError == 0 {
		t.Fatal("error bit not set on routing failure")
	}
}

// TestRealmTableFailover: Route skips a closed peer.
func TestRealmTableFailover(t *testing.T) {
	table := NewRealmTable()
	// Two peers, neither dialed (not open) — Route returns nil.
	p1 := &Peer{}
	p2 := &Peer{}
	table.Add("r", p1)
	table.Add("r", p2)
	if table.Route("r") != nil {
		t.Fatal("Route returned a closed peer")
	}
	if table.Route("absent") != nil {
		t.Fatal("Route for an unknown realm should be nil")
	}
}
