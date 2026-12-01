// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package hss — Home Subscriber Server (Cx front end).
//
// Architectural posture: the HSS is the DURABLE-tier owner for IMS
// subscription data (credentials, IMPU sets, service profiles) and
// the registrar-state referee (which S-CSCF serves which IMPU). It
// speaks Diameter Cx (TS 29.228/29.229) to the I-CSCF and S-CSCF:
//
//	UAR/UAA  registration authorization + S-CSCF selection input
//	MAR/MAA  IMS-AKA vectors (Milenage) OR SIP-Digest H(A1) for
//	         non-ISIM subscribers
//	SAR/SAA  server assignment + user-profile (iFC) download, incl.
//	         UNREGISTERED_USER for unregistered-state services (§6.1.6)
//	LIR/LIA  terminating location query, incl. UNREGISTERED_SERVICE
//	RTR/PPR  HSS-initiated eviction / profile push (push.go, TS 29.228
//	         §6.1.7/§6.1.2.1) via the /deregister and /pushprofile
//	         admin endpoints
//
// Subscriber records live in the pluggable state tier (realm "hss":
// storage "sub" keyed by IMPI, "impu" keyed by IMPU); provisioning
// via JSON file or the admin HTTP endpoint. SLF-lite sharding lives
// on the CLIENT side (libs/diameter CxPool): the Cx front ends shard
// by identity behind an HRW peer set — see docs/ARCHITECTURE-AT-500M
// §4 and SPECS.md.
//
// # Out of scope (see SPECS.md deferral table)
//
//   - Sh (TS 29.328/29.329) toward application servers
//   - A standalone SLF/Dx redirect NF (§8): sharding is client-side
package hss
