// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package scscf — Serving-CSCF.
//
// The S-CSCF is the IMS registrar and session-control function
// (TS 23.228 §4.6.3; procedures TS 24.229 §5.4):
//
//	registrar.go  REGISTER handling — IMS-AKA challenge via Cx MAR,
//	              Digest-AKAv1-MD5 verification (RFC 3310), Cx SAR
//	              server assignment, binding storage, Service-Route /
//	              P-Associated-URI emission (§5.4.1)
//	profile.go    Cx User-Data XML → service profile; iFC evaluation
//	              (TS 29.228 Annex B trigger points)
//	session.go    originating (§5.4.3.2) and terminating (§5.4.3.3)
//	              request handling: served-user identification,
//	              identity assertion, ISC application-server chaining
//	              with ODI tokens, ENUM (RFC 6116) for tel URIs,
//	              binding fork for terminating, BGCF breakout, MRF
//	              conference-PSI routing, session timers, restoration
//	regevent.go   reg-event notifier (§5.4.2.1, RFC 3680 reginfo) over
//	              the RFC 6665 framework
//	cxpush.go     HSS-initiated RTR/PPR (TS 29.228 §6.1.7/§6.1.2.1):
//	              eviction + reg-event terminate, profile refresh
//	charging.go   TS 32.260 CTF: ECUR session at answer, interim
//	              reports, release at BYE
//	registrar.go  also: C4 re-auth skip (§5.4.1.4), SIP-Digest
//	              fallback, GRUU (RFC 5627)
//
// STATELESS CONTRACT: every registration binding, auth challenge
// context, service profile, ODI continuation, subscription, and
// charging context lives in the state tier (realm "scscf") under
// deterministic IDs. Any S-CSCF replica serves any request; the
// Service-Route/Path URIs carry the CLUSTER address, not a pod
// identity (docs/ARCHITECTURE-AT-500M.md §3).
//
// # Out of scope (see SPECS.md deferral table)
//
//   - Sh toward application servers (TS 29.328/329)
//   - Full TS 23.380 HSS-assisted P-CSCF restoration (session.go does
//     restoration-lite: a 408 terminating final invalidates bindings)
package scscf
