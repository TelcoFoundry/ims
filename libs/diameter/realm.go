// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Realm-based routing — the RFC 6733 §2.7 routing table plus the
// relay-agent behaviour (§6.1) a Diameter Routing Agent applies.
//
// A server that is not the home of a request's Destination-Realm can
// RELAY it: look the realm up in the routing table, forward to an
// upstream peer for that realm, and return the peer's answer. This is
// what lets a DRA sit between the CSCFs and a multi-realm HSS estate
// without any CSCF knowing the topology.
//
// Spec anchors (RFC 6733, UNLOADED — SPECS.md):
//   - §2.7 routing table: {realm, application} → next-hop peer(s).
//   - §6.1.9 relaying: a relay forwards the request unchanged except
//     for adding a Route-Record and re-stamping hop-by-hop (Peer.Request
//     does the latter); the answer is returned toward the origin.
//   - §7.1.3 DIAMETER_UNABLE_TO_DELIVER (3002) / §7.1.3
//     DIAMETER_REALM_NOT_SERVED (3003) for unroutable requests.
package diameter

import (
	"context"
	"sync"
)

// Routing result codes (RFC 6733 §7.1.3).
const (
	ResultRealmNotServed = 3003
)

// RealmTable maps a Destination-Realm to the upstream peers that serve
// it. Selection within a realm is round-robin over the OPEN peers, so
// a dead upstream is skipped (failover) and load spreads.
type RealmTable struct {
	mu     sync.Mutex
	routes map[string][]*Peer
	next   map[string]int
}

// NewRealmTable returns an empty routing table.
func NewRealmTable() *RealmTable {
	return &RealmTable{routes: map[string][]*Peer{}, next: map[string]int{}}
}

// Add registers an upstream peer as a next hop for realm.
func (t *RealmTable) Add(realm string, p *Peer) {
	t.mu.Lock()
	t.routes[realm] = append(t.routes[realm], p)
	t.mu.Unlock()
}

// Route returns an open peer for realm, round-robin, or nil when none
// is registered/open.
func (t *RealmTable) Route(realm string) *Peer {
	t.mu.Lock()
	defer t.mu.Unlock()
	peers := t.routes[realm]
	if len(peers) == 0 {
		return nil
	}
	// Start at the round-robin cursor and return the first open peer.
	start := t.next[realm]
	for i := 0; i < len(peers); i++ {
		idx := (start + i) % len(peers)
		if peers[idx].Open() {
			t.next[realm] = (idx + 1) % len(peers)
			return peers[idx]
		}
	}
	return nil
}

// RelayHandler wraps a local handler with RFC 6733 §6.1.9 relay
// behaviour: a request whose Destination-Realm is not localRealm and
// which the table can route is forwarded upstream and its answer
// returned; an unroutable foreign realm answers DIAMETER_UNABLE_TO_
// DELIVER / DIAMETER_REALM_NOT_SERVED. Local-realm requests fall
// through to local.
func RelayHandler(local Handler, table *RealmTable, localRealm string) Handler {
	return func(req *Message) *Message {
		realm := req.Str(AvpDestinationRealm)
		if realm == "" || realm == localRealm {
			return local(req)
		}
		peer := table.Route(realm)
		if peer == nil {
			return routingError(req, ResultRealmNotServed)
		}
		// Preserve the client-link Hop-by-Hop / End-to-End: Peer.Request
		// re-stamps Hop-by-Hop for the UPSTREAM link, but the answer we
		// return must correlate to the DOWNSTREAM request the client
		// sent us (RFC 6733 §6.2 — Hop-by-Hop is per link).
		hbh, e2e := req.HopByHop, req.EndToEnd
		ans, err := peer.Request(context.Background(), req)
		if err != nil {
			ans = routingError(req, ResultUnableToDeliver)
		}
		ans.HopByHop = hbh
		ans.EndToEnd = e2e
		return ans
	}
}

// routingError builds an answer carrying a routing Result-Code.
func routingError(req *Message, code uint32) *Message {
	ans := req.Answer()
	ans.Flags |= FlagError
	ans.AVPs = append(ans.AVPs,
		NewAVP(AvpSessionID, []byte(req.Str(AvpSessionID))),
		NewAVP(AvpResultCode, U32(code)),
	)
	return ans
}
