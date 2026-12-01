// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package membership — HRW (rendezvous) hashing for shard ownership.
//
// Copied conceptually from the mmt-studio-core reference: every
// replica computes owner(shard) = argmax over members of
// FNV-1a(member ‖ shard). The map is a pure function of the member
// set, so replicas agree REGARDLESS of the order they learned about
// membership changes, and a member leaving moves only that member's
// shards (1/N of the space) — no ring rebalancing.
//
// The IMS core uses this for:
//   - S-CSCF assignment fallback when the HSS returns capabilities
//     instead of a server name (TS 29.228 §6.1.1: the I-CSCF selects
//     an S-CSCF when the HSS's Server-Capabilities leaves it a choice)
//   - statestore client-side sharding across N store endpoints
//
// Membership source: a static comma-separated env list in this repo
// (lab); an etcd-lease watch in the production overlay. The hash is
// deliberately the boring part — the availability characteristics
// come from where the member list comes from.
package membership

import "hash/fnv"

// Owner returns the member that owns key, or "" for an empty set.
func Owner(members []string, key string) string {
	best, bestScore := "", uint64(0)
	for _, m := range members {
		h := fnv.New64a()
		h.Write([]byte(m))
		h.Write([]byte{0}) // separator: "ab"+"c" must differ from "a"+"bc"
		h.Write([]byte(key))
		s := h.Sum64()
		// Tie-break on member name so every replica picks the same
		// winner even for the (astronomically rare) equal score.
		if best == "" || s > bestScore || (s == bestScore && m > best) {
			best, bestScore = m, s
		}
	}
	return best
}
