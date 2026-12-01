// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package icscf — Interrogating-CSCF.
//
// The I-CSCF is the home network's published entry point (TS 23.228
// §4.6.4): a topology-hiding-free query-and-forward proxy that owns
// exactly two decisions, both answered over Cx:
//
//	REGISTER          → Cx UAR (TS 29.228 §6.1.1): may this user
//	                    register, and WHICH S-CSCF takes them —
//	                    the HSS's stored assignment, or a local
//	                    selection (§6.1.2 Server-Capabilities case)
//	                    over the configured S-CSCF set by HRW hash
//	                    of the IMPI so every I-CSCF replica picks
//	                    the SAME S-CSCF with no coordination
//	                    (platform/membership).
//	other initial     → Cx LIR (TS 29.228 §6.1.5): which S-CSCF
//	                    serves the Request-URI; on
//	                    UNREGISTERED_SERVICE (§6.1.6) the I-CSCF
//	                    HRW-selects an S-CSCF to run unregistered-
//	                    state terminating services; 480 when the user
//	                    is known but has none, 404 when unknown.
//
// The I-CSCF holds NO session state at all — it does not Record-
// Route (TS 24.229 §5.3.2.1: the I-CSCF does not need to remain in
// the path). Any replica handles any request; scale is a pure
// replica count (docs/ARCHITECTURE-AT-500M.md §3).
//
// THIG (RFC 3323-era topology hiding, TS 24.229 §5.3.3) is out of
// scope — an IBCF owns network-boundary concerns in this
// architecture.
package icscf
