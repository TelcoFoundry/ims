// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package pcscf — Proxy-CSCF, the access-edge SIP proxy.
//
// The P-CSCF is the UE's first IMS contact point (TS 23.228 §4.6.1;
// procedures TS 24.229 §5.2). Everything the core trusts about a
// subscriber's traffic is established HERE:
//
//	register.go  REGISTER path (§5.2.2): Path insertion (RFC 3327),
//	             P-Visited-Network-ID + P-Charging-Vector stamping,
//	             sec-agree negotiation (RFC 3329 / TS 33.203 §7),
//	             ck/ik extraction+removal from the 401 (TS 33.203
//	             §6.1.1), Service-Route capture from the 200
//	             (RFC 3608), registration-path records in the state
//	             tier
//	session.go   originating requests (§5.2.6.3): source-address
//	             admission against the registration record, identity
//	             assertion (P-Asserted-Identity from the registered
//	             default IMPU / validated P-Preferred-Identity,
//	             RFC 3325), Service-Route enforcement toward the
//	             S-CSCF; terminating requests (§5.2.6.4): delivery
//	             to the registered UE address
//
// Also here (added across the P0/P1 feature program):
//
//	media.go     Rx/N5 media authorization (TS 23.228 §5.4a /
//	             TS 29.514): the P-CSCF is the AF, opening an Npcf
//	             app session per call leg at answer and releasing it
//	             at BYE; plus the reg-event SUBSCRIBE toward the
//	             S-CSCF (§5.2.3) and network-initiated-dereg path
//	             teardown on a terminated NOTIFY
//	session.go   emergency detection (§5.2.10): urn:service:sos and
//	             dialled emergency numbers route to the E-CSCF,
//	             anonymous SOS included; overload shedding
//
// STATELESS CONTRACT: registration-path records (Service-Route, UE
// address, asserted identities) live in the state tier (realm
// "pcscf") keyed by contact URI and by UE source address. Any
// replica serves any UE packet; the Path URI advertises the cluster
// address (docs/ARCHITECTURE-AT-500M.md §3).
//
// # Out of scope (see SPECS.md deferral table)
//
//   - IPsec ESP SAs toward the UE (TS 33.203 §7): sec-agree headers
//     are negotiated and verified, but this profile selects the
//     unprotected port; the ESP transforms are an OS integration
//   - SIPS/TLS on the access leg
package pcscf
