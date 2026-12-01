# Spec policy and inventory

This repo carries the same machine-enforced spec-citation culture as
mmt-studio-core: every `TS NN.NNN §x.y` / `RFC NNNN §x.y` comment in
Go source is scanned by `tools/speccheck` (`make speccheck`). A cited
RFC section that does not exist in the local text is a **build
failure**. Citing a document that is not in `specs/` is reported as
`UNLOADED` — allowed (this list documents why), and `SPECCHECK_STRICT=1`
escalates it for CI runs that must be airtight.

Rules for writing citations (unchanged from the reference repo):

1. Verify the TS/RFC number before citing — never from memory alone.
2. Cite the clause you implemented, not the chapter that mentions it.
3. A deliberate deviation cites the clause AND says how it deviates.
4. Stubs are labelled honestly at the definition site and listed here.

## Loaded (in `specs/`)

| Document | Path |
|---|---|
| TS 23.228 IMS Stage 2 | `specs/3gpp/ims-voice/ts_123228v190600p__IMS-Architecture.pdf` |
| TS 24.229 IMS SIP/SDP Stage 3 | `specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf` |
| TS 23.167 IMS emergency | `specs/3gpp/ims-voice/ts_123167v190101p__IMS-Emergency.pdf` |
| TS 24.147 conferencing | `specs/3gpp/ims-voice/ts_124147v190000p__IMS-Conferencing.pdf` |
| TS 24.604/607/608/610/611/615/629 MMTel SS | `specs/3gpp/ims-voice/ts_1246*.pdf` |
| TS 24.080 / TS 24.390 USSD | `specs/3gpp/ims-voice/` |
| TS 29.002 MAP | `specs/3gpp/ims-voice/ts_129002v190100p__MAP.pdf` |
| TS 33.203 IMS access security | `specs/3gpp/security/ts_133203v190100p__IMS-Access-Security.pdf` |
| TS 33.102 / TS 35.205 / TS 35.206 AKA + Milenage | `specs/3gpp/security-algs/` |
| TS 23.003 numbering (IMPI/IMPU) | `specs/3gpp/numbering/ts_123003v190600p__Numbering-IMPI-IMPU.pdf` |
| RFC 3261 SIP | `specs/ietf/rfc3261.txt` |
| RFC 3264 offer/answer, RFC 4566 SDP | `specs/ietf/` |
| RFC 3310 Digest AKA, RFC 4169 AKAv2 | `specs/ietf/` |
| RFC 3515 REFER, RFC 3550 RTP, RFC 3840 caps, RFC 7807 | `specs/ietf/` |

## Cited but UNLOADED — with the implementation status

| Document | Why it is cited | Status |
|---|---|---|
| TS 29.228 / TS 29.229 Cx | `libs/diameter/cx.go`, `nf/hss` | Implemented from the §6.1 procedure tables + §6.3 AVP codes; PDFs not yet fetched into `specs/` |
| TS 29.328 / TS 29.329 Sh | `libs/diameter/sh.go`, `nf/hss/sh.go` | UDR/UDA, PUR/PUA, SNR/SNA, PNR/PNA over Diameter app 16777217. HSS serves RepositoryData (transparent, keyed by Service-Indication), IMSPublicIdentity/InitialFilterCriteria (Cx User-Data XML), IMSUserState, S-CSCFName, MSISDN; PUR stores repository data and fires PNR to subscribed AS. **Deferred**: LocationInformation/ChargingInformation refs, full Sh-Data XML schema (TS 29.328 Annex C), an AS client consumer |
| RFC 6733 Diameter base | `libs/diameter` | Implemented subset: header/AVP codec, CER/CEA, DWR/DWA, DPR/DPA, hop-by-hop correlation, realm routing table + relay-agent behaviour (§2.7/§6.1.9, `realm.go`: round-robin/failover, per-link Hop-by-Hop). NOT implemented: peer election §5.6.4, redirect agents |
| RFC 3263 SIP server location | `libs/sip/resolve.go` | Implemented: NAPTR→SRV→A over the lab DNS + static tables + IP-literal/port shortcuts. RFC 2782 weighted selection within a priority; `ResolveAll` returns the ordered candidate list and the proxy fails over to the next next-hop on a silent Timer B/F timeout (§4.3). UDP-only profile |
| RFC 3327 Path | P-CSCF/S-CSCF | Implemented |
| RFC 3608 Service-Route | S-CSCF/P-CSCF/UE | Implemented |
| RFC 3325 P-Asserted-Identity | P-CSCF/S-CSCF | Implemented (trust domain = the whole lab core) |
| RFC 3329 sec-agree | P-CSCF | Header negotiation implemented; **IPsec ESP SAs are not established** (OS integration deferred; TS 33.203 §7) |
| RFC 7315 P-headers | all CSCFs | Implemented subset: Path-adjacent P-headers listed in `headers_ims.go` |
| RFC 6116 ENUM | S-CSCF + nf/enumdns | Implemented (constant-regexp form of §3.4.3) |
| RFC 1035/2782/3403/3596 DNS | `libs/dnslite` | Implemented subset: A/AAAA/SRV/NAPTR, decompression-on-read |
| RFC 5502 P-Served-User | S-CSCF ISC | Implemented (sescase/regstate params) |
| RFC 6665 SUBSCRIBE/NOTIFY | doc references only | **Not implemented** (reg-event package deferred) |
| TS 32.260 IMS charging | `nf/scscf/charging.go` | Implemented subset: ECUR session charging at the S-CSCF CTF (create at answer, release at BYE with duration); interim reporting + registration events deferred |
| TS 32.290 / TS 32.291 Nchf | `libs/nchf` | Implemented subset: ChargingDataRequest create/release with MultipleUnitUsage (time units) + IMSChargingInformation; field names verified against the peer's vendored TS 32.291 OpenAPI |
| TS 28.532 MnS | `platform/mns` | Implemented against the mmt-studio-bss-oss mns-northbound surface: FaultMnS alarm POST (X.733 severities) + ProvMnS MOI PUT |
| TS 28.541 5GC NRM | `platform/mns` MOI classes | IMS NF MOI classes modelled after the NRM's P-CSCF NF-instance shape |
| TS 23.218, TS 29.163, TS 29.214, TS 29.598, TS 33.501, RFC 3323/3326/3339/3966 | referenced for context | See per-file comments |

## Feature program P0/P1/P2 — what these added

The following were built out across the P0 (voice-launch), P1
(service breadth), and P2 (carrier-grade finish) slices. All are
exercised by the e2e suite (`e2e/p0_test.go`, `p1_test.go`,
`p2_test.go`) unless noted.

| Area | Where | Notes |
|---|---|---|
| SIP over TCP | `libs/sip/transport_tcp.go` | RFC 3261 §18.1.1 oversize + §18.2.2 same-connection responses; per-connection write serialization; graceful UDP-only degrade |
| SIPS (SIP over TLS) | `libs/sip/transport_tls.go` | RFC 3261 §26.2 listener; accepted TLS conns share the TCP pool so §18.2.2 same-connection responses + reuse are transparent. Self-signed lab cert or `PCSCF_TLS_CERT`/`_KEY`; P-CSCF Gm edge via `PCSCF_SIPS_PORT`. **Deferred**: proactively dialing a sips: next hop with no established connection (trust-domain core uses TCP/UDP) |
| §16.6 step 6 route postprocessing | `libs/sip/proxy.go` (`wireDest`) | Loose routes (;lr) plus the strict-route Request-URI↔Route rewrite for a pre-RFC-3261 element in the recorded path |
| §8.2.2.2 merged requests | `libs/sip/endpoint.go` (`DetectMergedRequests`) | 482 Loop Detected on a re-converged fork; UAS-only, enabled on the MRF focus. Proxies never do it (a CSCF re-processes one request under different branches) |
| RFC 6665 event framework | `libs/sip/events.go` | SUBSCRIBE/NOTIFY substrate hosting reg / conference / presence packages |
| reg-event package | `nf/scscf/regevent.go` | TS 24.229 §5.4.2.1 + RFC 3680 reginfo; P-CSCF subscribes (§5.2.3) and tears the path down on terminated NOTIFY |
| Cx RTR/PPR push | `libs/diameter/cx.go`, `nf/scscf/cxpush.go`, `nf/hss/push.go` | TS 29.228 §6.1.7/§6.1.2.1; HSS admin `/deregister` `/pushprofile` |
| Re-auth skip on re-REGISTER | `nf/scscf/registrar.go` | TS 24.229 §5.4.1.4 (ceiling C4), default on |
| Session timers + interim charging | `nf/scscf/session.go`, `charging.go` | RFC 4028 insertion; TS 32.260 timer-based interim updates via the sweeper |
| P-CSCF restoration-lite | `nf/scscf/session.go` | 408 terminating final invalidates bindings (TS 23.380 flavour) |
| Rx/N5 media authorization | `libs/npcf`, `nf/pcfsim`, `nf/pcscf/media.go` | TS 29.514 app sessions per leg at answer/BYE |
| PRACK / UPDATE / preconditions | `nf/mgcf/mgcf.go` | RFC 3262/3311/3312 at the MGCF UA |
| Overload control | `libs/sip/endpoint.go` | 503 + Retry-After above OverloadRPS (RFC 7339 posture) |
| MMTel TAS | `nf/tas` | TS 24.604/607/608/611/615 (CDIV [CFU/CFB/CFNRy]/OIR/TIR/OCB/ICB/CW) + Ut/XCAP (TS 24.623). CDIV forwarding-loop protection (History-Info hop count, TAS_MAX_DIVERSIONS) |
| THIG topology hiding | `libs/sip/thig.go`, `nf/ibcf` | TS 24.229 §5.10.4: AES-256-GCM tokenisation of the internal Record-Route chain toward an untrusted peer (IBCF_THIG_SECRET), restored on in-dialog Route and on responses |
| Conferencing | `nf/mrf`, `nf/mrf/mrfp` | TS 24.147 / RFC 4579 focus + RFC 4575 event package + RFC 3515 REFER; ported L16 mixer |
| MRFP RTCP SR/RR | `nf/mrf/mrfp/rtcp.go` | RFC 3550 §6.4 Sender/Receiver Reports over the rtcp-mux'd port (RFC 5761): sender info + reception report block (loss fraction/cumulative, ext highest seq, §A.8 jitter, LSR/DLSR). **Deferred**: RFC 3611 RTCP-XR |
| SMS over IMS | `nf/smsc` | TS 24.341-shaped store-and-forward AS |
| Emergency | `nf/ecscf`, `nf/pcscf` | TS 23.167 + TS 24.229 §5.2.10 detection; RFC 5031 service URNs |
| IBCF (NNI) | `nf/ibcf` | TS 24.229 §5.10 II-NNI screening |
| Unregistered-user services | `nf/hss`, `nf/icscf`, `nf/scscf` | TS 29.228 §6.1.6 UNREGISTERED_SERVICE → S-CSCF profile fetch |
| SLF-lite HSS sharding | `libs/diameter/cx.go` `CxPool` | TS 29.228 §8 client-side HRW shard set (ceiling C2) |
| MGCF SIP-trunk mode | `nf/mgcf` | breakout to a trunk peer (the TS 29.163 alternative) |
| SIP Digest fallback | `nf/hss`, `nf/scscf` | non-ISIM subscribers, RFC 2617 over Cx SIP-Digest |
| GRUU | `nf/scscf/registrar.go` | RFC 5627 pub-gruu at registration |
| Number portability | `nf/bgcf` | RFC 4694 ;rn routing-number override |
| Presence | `nf/presence` | RFC 3903/3856/3863 PUBLISH + presence event package |
| VES diagnostics | `platform/ves`, `nf/pcscf` | sipSignaling events for emergency sessions |

## Re-audit hardening — correctness/depth fixes

A two-agent re-audit of the whole tree drove a second correctness
pass. What it closed (all test-covered):

| Area | Where | Notes |
|---|---|---|
| iFC engine depth | `nf/scscf/profile.go`, `nf/hss/cx.go` | rich SPTs (Method / Request-URI / SIP-Header / SessionCase / SDP-line), CNF+DNF groups with negation, and DefaultHandling (TS 23.218 §6.3: an AS failure is skipped under SESSION_CONTINUED, relayed under SESSION_TERMINATED). `ForwardOpts.Intercept` in `libs/sip/proxy.go` is the suppress-and-resume mechanism |
| AKA SQN re-sync | `nf/hss/cx.go`, `nf/scscf/registrar.go`, `libs/diameter/cx.go` | TS 33.102 §6.3.5: UE `auts=` → resync MAR (RAND+AUTS) → HSS f5*/f1* recovery → fresh vector |
| HSS roaming + barring | `nf/hss/cx.go` | per-subscriber allowed visited networks; barring → DIAMETER_AUTHORIZATION_REJECTED (was the roaming code) |
| SIP dialog §12 | `libs/sip/dialog.go` | UAC route set reversed; remote target taken from Contact |
| FSM sync-over-stopped | `libs/fsm/fsm.go` | Send/Stop fenced by a RWMutex + drain-on-exit — a synchronous caller never hangs on a stopped machine |
| Event CSeq / reg version | `libs/sip/events.go`, `platform/state` | atomic `Incr` counter in the state tier; NOTIFY CSeq + reginfo version no longer race across replicas |
| State-tier durability | `platform/state/durable.go` | WAL + periodic snapshot (STATESTORE_DATA_DIR / STATESTORE_SNAPSHOT_SECS); crash-recoverable single-node persistence with TTL-honouring replay. **Deferred**: a replicated log (Raft) for cross-node strong durability |
| State-tier replication | `platform/state/replicated.go` | async primary/backup mirroring to STATESTORE_REPLICAS over the Nudsf HTTP surface; removes the single-statestore SPOF (eventual consistency; Incr advances backups monotonically) |
| Diameter watchdog | `libs/diameter/peer.go` | tracks unanswered DWRs, closes after two (real failover); `Server.peers` leak + `Close` race fixed |
| IBCF trust boundary | `nf/ibcf/ibcf.go` | ingress strips injected P-Asserted-Identity from untrusted peers; egress honours Privacy: id |
| TAS ACR | `nf/tas` | 433 Anonymity Disallowed (RFC 5079) for withheld-identity callers |
| MGCF CANCEL | `nf/mgcf` | a CANCEL during ringing now aborts with 487 instead of answering |
| MRF video | `nf/mrf` | the compositor is wired — a participant offering m=video is mixed |
| Timeout deregistration | `nf/scscf/dereg.go` | expired registrations reported to the HSS (SAR TIMEOUT_DEREGISTRATION) so registrar state doesn't diverge |
| SMSC retry cap | `nf/smsc` | messages drop after MaxAttempts instead of retrying to validity expiry |
| Transport goroutine bound | `libs/sip/transport.go` | a semaphore caps concurrent dispatch (backpressure, not unbounded growth) |

## Deliberate deferrals (the honest-stub table)

| Area | Where | What would finish it |
|---|---|---|
| IPsec toward UE | `nf/pcscf` | TS 33.203 §7 ESP transforms via OS/XFRM; sec-agree plumbing already in place |
| MGCF CS side (real ISUP) | `nf/mgcf` | TS 29.163 SIP↔ISUP mapping + an IM-MGW (H.248); the SIP-trunk mode is the accepted alternative |
| CFNRy true ring timer | `nf/tas` | Implemented in the UE-assisted 302 flavour on a no-answer final (408/480/487); the mid-ring (~20s) cancellation needs a B2BUA TAS, same as CFB |
| Full TS 23.380 P-CSCF restoration | `nf/scscf` | HSS-assisted restoration; today a 408 terminating final does restoration-lite (binding invalidation) |
| LRF (real location) | `nf/ecscf` | TS 23.167 §6.5 HELD/LoST; today PSAP selection is a static route table |
| SRVCC / SCC-AS / T-ADS | — | TS 23.237/23.292 — moot until a real CS side exists |
| THIG Via + ingress direction | `nf/ibcf` | Record-Route topology hiding is implemented (encrypted token, restored on Route/Record-Route); initial-transaction Via hiding and peer→core direction need the same transform on the other leg |
| Sh non-transparent extras | `nf/hss` | UDR/PUR/SNR/PNR + RepositoryData/user-state/iFC/S-CSCF-name/MSISDN serve today; LocationInformation/ChargingInformation data refs, the full Sh-Data XML schema (TS 29.328 Annex C), and an AS-side consumer remain |
| Cross-node state consensus | `platform/state` | Durable is single-node crash recovery (WAL + snapshot) and Replicated is async primary/backup; strong cross-node durability needs a replicated log (Raft) |
| presence authorization rules | `nf/presence` | pres-rules XCAP (TS 24.623) — trust-domain watchers admitted for now |
| RCS (MSRP, file transfer) | — | GSMA RCC.07 |
| PDF clause verification | `tools/speccheck` | reference repo greps inside PDFs; this port checks presence only (RFC texts get full section checks) |
| Diameter Ro/Rf, CDR files (TS 32.297/298) | — | charging is Nchf-only by architecture decision (the BSS/OSS has no Ro/Rf/CDR ingest either) |
