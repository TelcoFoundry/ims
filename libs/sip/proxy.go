// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Stateful proxy behaviour — RFC 3261 §16, as profiled for CSCFs by
// TS 24.229 §5.2 (P-CSCF), §5.3 (I-CSCF), §5.4 (S-CSCF).
//
// Spec anchor: specs/ietf/rfc3261.txt §16 "Proxy Behavior".
//
// Implemented pipeline for one forwarded request:
//
//	§16.3  request validation      → Validate()
//	§16.4  route info preprocessing → PreprocessRoutes()
//	§16.5  target determination     → the NF's business logic
//	§16.6  request forwarding       → Forward(): copy, Max-Forwards−1,
//	       optional Record-Route, push Via w/ new branch, resolve
//	       (RFC 3263), client transaction per branch
//	§16.7  response processing      → forkCtx: provisionals forwarded
//	       immediately; best final response chosen; CANCEL of losing
//	       branches on 2xx/6xx; 408 synthesized on branch timeout
//	§16.8  Timer C                  → per-INVITE-branch guard timer
//	§16.10 CANCEL processing        → CancelBranches()
//
// §16.6 step 6 route postprocessing handles BOTH loose routes (;lr,
// the IMS norm) and strict routes (the Request-URI↔Route rewrite for
// a pre-RFC-3261 element in the recorded path) — see wireDest.
// RFC 3263 §4.3 failover: Forward resolves the whole candidate list
// and a branch that times out with no response retries the next hop.
//
// Departures, all recorded in SPECS.md:
//   - Best-final-response selection uses lowest-status-code with 6xx
//     precedence rather than the full §16.7.6 class ranking table.
//   - Merged-request handling (§8.2.2.2, 482 Loop Detected) is UAS
//     behaviour, implemented in endpoint.go behind DetectMergedRequests
//     and enabled only on terminating UAs (a proxy must NOT do it: a
//     CSCF re-processes one request under different branches).
package sip

import (
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var pxlog = logger.Get("ims.sip.proxy")

// TimerC per RFC 3261 §16.8: "MUST be larger than 3 minutes".
const TimerC = 3*time.Minute + 5*time.Second

// Validate performs §16.3 request validation. A non-nil response is
// the error response the caller must send; nil means valid.
func (ep *Endpoint) Validate(req *SipRequest) *SipResponse {
	// §16.3 item 2: URI scheme we understand.
	if _, err := ParseURI(req.RequestURI); err != nil {
		return BuildResponse(req, 416)
	}
	// §16.3 item 3: Max-Forwards.
	if mf := req.GetHeader(HdrMaxForwards); mf != "" {
		if n, err := strconv.Atoi(mf); err == nil && n <= 0 {
			return BuildResponse(req, 483)
		}
	}
	return nil
}

// PreprocessRoutes performs §16.4: while the topmost Route header
// field value is this proxy, remove it (we have been visited).
// Consecutive self entries are all consumed — they arise from
// dialogs established before Record-Route collapsing, and forwarding
// to oneself is never useful. Returns the first popped Route value,
// "" if none (the first entry carries the ;orig/;odi markers).
func (ep *Endpoint) PreprocessRoutes(req *SipRequest) string {
	popped := ""
	for {
		routes := req.GetHeaderValues(HdrRoute)
		if len(routes) == 0 {
			return popped
		}
		addr, err := ParseAddress(routes[0])
		if err != nil || !ep.isSelf(addr.URI.Host, addr.URI.Port) {
			return popped
		}
		if popped == "" {
			popped = routes[0]
		}
		rest := append([]string{}, routes[1:]...)
		for k := range req.Headers {
			if lower(k) == "route" {
				delete(req.Headers, k)
			}
		}
		for _, r := range rest {
			req.AddHeader(HdrRoute, r, false)
		}
	}
}

// ForwardOpts tunes one Forward call.
type ForwardOpts struct {
	// RecordRoute inserts this element into the dialog route set
	// (§16.6 step 4) — CSCFs that must stay in the signalling path
	// (P-CSCF: TS 24.229 §5.2.6.3; S-CSCF: §5.4.3.2) set this.
	RecordRoute bool
	// ExtraHeaders are set on every forwarded copy (P-CSCF asserted
	// identity, S-CSCF P-Charging-Vector, …). nil value = delete.
	ExtraHeaders map[string]*string
	// OnFinal, if non-nil, observes the winning final response just
	// before it is forwarded upstream (S-CSCF charging hooks, dialog
	// tracking). May mutate it.
	OnFinal func(resp *SipResponse)

	// RewriteResponse, if non-nil, is invoked on EVERY response
	// (provisional and final) after our Via is popped and before it is
	// relayed upstream. The IBCF uses it to restore THIG-tokenised
	// Record-Route/Via entries so the internal side sees real routing
	// while the peer saw only the token.
	RewriteResponse func(resp *SipResponse)

	// Intercept, if non-nil, is consulted for the winning FINAL
	// response before it is relayed upstream. Returning false
	// SUPPRESSES the relay: the server transaction is left open and
	// the caller takes over (e.g. the S-CSCF resuming iFC evaluation
	// after an AS failure with DefaultHandling = SESSION_CONTINUED,
	// TS 23.218 §6.3). Returning true (or a nil Intercept) relays
	// normally. The caller MUST eventually respond to the server
	// transaction when it suppresses.
	Intercept func(resp *SipResponse) bool
}

// Target is one §16.5 target: the URI the copy is sent toward. If
// NextHop is non-empty the request is SENT to NextHop (Route-style
// forwarding) while the Request-URI stays RequestURI.
type Target struct {
	RequestURI string // new Request-URI ("" = keep incoming)
	NextHop    string // URI to resolve for the wire destination ("" = RequestURI)
}

// forkCtx tracks one forwarded request's branches (§16.7 "response
// context").
type forkCtx struct {
	ep        *Endpoint
	serverTx  ServerTx
	opts      ForwardOpts
	mu        sync.Mutex
	branches  map[string]*forkBranch
	pending   int
	bestFinal *SipResponse
	done      bool
}

type forkBranch struct {
	branch string
	base   *SipRequest // pre-Via request, re-copied for each failover attempt
	req    *SipRequest // base + our pushed Via (this attempt)
	addr   *net.UDPAddr
	// cands is the ordered RFC 3263 next-hop list; cand indexes the
	// attempt currently in flight. On a silent Timer B/F timeout the
	// branch fails over to cand+1 (§4.3).
	cands          []*net.UDPAddr
	cand           int
	gotProvisional bool // target answered ≥1xx → alive, do not fail over
	invTxn         *InviteClientTxn
	nonTxn         *NonInviteClientTxn
	final          *SipResponse
	timerC         *time.Timer
	cancelled      bool
}

// Forward implements §16.6 for a set of targets. It answers the
// server transaction autonomously from aggregated branch responses;
// the caller is done after this call succeeds. Returns the number of
// live branches (0 → a 500-class response was already sent).
func (ep *Endpoint) Forward(tx ServerTx, targets []Target, opts ForwardOpts) int {
	req := tx.Request()
	fc := &forkCtx{ep: ep, serverTx: tx, opts: opts, branches: map[string]*forkBranch{}}

	launched := 0
	for _, tgt := range targets {
		copyReq := copyRequest(req)

		// §16.6 step 2: Request-URI update.
		if tgt.RequestURI != "" {
			copyReq.RequestURI = tgt.RequestURI
		}
		// §16.6 step 3: Max-Forwards − 1 (add 70 if absent).
		decrementMaxForwards(copyReq)
		// §16.6 step 4: Record-Route. A CSCF traversed twice in one
		// request (S-CSCF orig+term, P-CSCF both edges) would insert
		// two IDENTICAL adjacent entries — legal but it turns every
		// in-dialog request into a pointless self-hop. Collapse:
		// skip insertion when the topmost Record-Route is already us.
		if opts.RecordRoute {
			already := false
			if rrs := copyReq.GetHeaderValues(HdrRecordRoute); len(rrs) > 0 {
				if a, err := ParseAddress(rrs[0]); err == nil && ep.isSelf(a.URI.Host, a.URI.Port) {
					already = true
				}
			}
			if !already {
				copyReq.AddHeader(HdrRecordRoute, "<"+ep.Self()+">", true)
			}
		}
		for k, v := range opts.ExtraHeaders {
			if v == nil {
				deleteHeader(&copyReq.SipMessage, k)
			} else {
				copyReq.SetHeader(k, *v)
			}
		}

		// Wire destination + §16.6 step 6 route postprocessing: a
		// loose route on top is the dest untouched; a STRICT route
		// triggers the Request-URI↔Route rewrite (wireDest).
		dest := ep.wireDest(copyReq, tgt.NextHop)
		destURI, err := ParseURI(dest)
		if err != nil {
			pxlog.Warnf("forward: bad target %q: %v", dest, err)
			continue
		}
		// RFC 3263 §4.3: resolve the full candidate list so a branch
		// that times out with no response can fail over to the next.
		cands, err := ep.Resolver.ResolveAll(destURI)
		if err != nil {
			pxlog.Warnf("forward: resolve %q: %v", dest, err)
			continue
		}
		if fc.launchBranch(copyReq, cands, 0) {
			launched++
		}
	}

	if launched == 0 {
		tx.Respond(BuildResponse(req, 500))
		return 0
	}
	return launched
}

// wireDest computes a branch's next-hop URI and applies RFC 3261
// §16.6 step 6 route postprocessing to req in place. An explicit
// next hop wins. Otherwise the topmost Route decides: a loose route
// (;lr) is the dest and the route set is left intact; a STRICT route
// (no ;lr — a pre-RFC-3261 element in the recorded path) triggers the
// rewrite — the current Request-URI is appended to the Route set as
// its last value, the strict route is promoted into the Request-URI
// and removed from the set, and the dest becomes that Request-URI.
func (ep *Endpoint) wireDest(req *SipRequest, nextHop string) string {
	if nextHop != "" {
		return nextHop
	}
	routes := req.GetHeaderValues(HdrRoute)
	if len(routes) == 0 {
		return req.RequestURI
	}
	top, err := ParseAddress(routes[0])
	if err != nil {
		return req.RequestURI
	}
	if top.URI.HasLR() {
		return top.URI.String() // loose routing: route set untouched
	}
	// Strict route rewrite (§16.6 step 6).
	rest := append(routes[1:], "<"+req.RequestURI+">")
	setHeaderValues(&req.SipMessage, HdrRoute, rest)
	req.RequestURI = top.URI.String()
	return req.RequestURI
}

// launchBranch fires request base at candidate cands[idx], wiring a
// client transaction whose silent Timer B/F timeout fails over to
// cands[idx+1] (RFC 3263 §4.3). Each attempt is its own transaction
// with its own Via branch (§16.6 step 8). Returns true when launched.
func (fc *forkCtx) launchBranch(base *SipRequest, cands []*net.UDPAddr, idx int) bool {
	if idx >= len(cands) {
		return false
	}
	ep := fc.ep
	addr := cands[idx]

	copyReq := copyRequest(base)
	branch := GenerateBranch()
	copyReq.AddHeader(HdrVia, BuildVia("UDP", ep.ViaHost, ep.ViaPort, branch), true)

	fb := &forkBranch{branch: branch, base: base, req: copyReq, addr: addr, cands: cands, cand: idx}
	send := func(r *SipRequest) {
		if err := ep.Transport.Send(r.Serialize(), addr); err != nil {
			pxlog.Warnf("branch %s send: %v", branch, err)
		}
	}
	if copyReq.Method == "INVITE" {
		fb.invTxn = NewInviteClientTxn(copyReq, false, send)
		fb.invTxn.OnTerminated = func() { fc.onBranchTerminated(branch) }
		fb.invTxn.reap = func() { ep.Txns.Remove(fb.invTxn.Branch(), fb.invTxn.Method()) }
		// §16.8 Timer C: CANCEL a branch stuck in early state.
		fb.timerC = time.AfterFunc(TimerC, func() { fc.timeoutBranch(branch) })
	} else {
		fb.nonTxn = NewNonInviteClientTxn(copyReq, false, send)
		fb.nonTxn.OnTerminated = func() { fc.onBranchTerminated(branch) }
		fb.nonTxn.reap = func() { ep.Txns.Remove(fb.nonTxn.Branch(), fb.nonTxn.Method()) }
	}

	fc.mu.Lock()
	fc.branches[branch] = fb
	fc.pending++
	fc.mu.Unlock()

	ep.mu.Lock()
	ep.forks[branch] = fc
	ep.mu.Unlock()

	if fb.invTxn != nil {
		ep.Txns.Add(fb.invTxn)
		fb.invTxn.Fire()
	} else {
		ep.Txns.Add(fb.nonTxn)
		fb.nonTxn.Fire()
	}
	return true
}

// onResponse handles a response arriving for one of our branches
// (called from Endpoint.handleResponse with OUR Via still on top).
func (fc *forkCtx) onResponse(branch string, resp *SipResponse) {
	fc.mu.Lock()
	fb := fc.branches[branch]
	fc.mu.Unlock()
	if fb == nil {
		return
	}

	// Drive the client transaction FSM (retransmit absorption, ACK
	// generation for 3xx–6xx).
	// §16.7 step 3: remove our Via before upstream forwarding.
	fwd := copyResponse(resp)
	PopVia(&fwd.SipMessage)
	// THIG (or any per-response) rewrite, applied once so both the
	// provisional relay and the recorded final carry it.
	if fc.opts.RewriteResponse != nil {
		fc.opts.RewriteResponse(fwd)
	}

	switch {
	case resp.StatusCode < 200:
		// Any provisional proves the target is alive: pin the branch so
		// a later Timer B/F timeout does not fail it over (§4.3).
		fc.mu.Lock()
		fb.gotProvisional = true
		fc.mu.Unlock()
		if fb.invTxn != nil {
			fb.invTxn.ReceiveResponse(resp)
		} else if fb.nonTxn != nil {
			fb.nonTxn.ReceiveResponse(resp)
		}
		// §16.7 step 5: forward provisionals (except 100) upstream.
		if resp.StatusCode > 100 {
			fc.serverTx.Respond(fwd)
		}
		if fb.timerC != nil {
			// §16.8: reset Timer C on provisionals.
			fb.timerC.Reset(TimerC)
		}
	default:
		// ORDERING IS LOAD-BEARING: record the final on the branch
		// BEFORE driving the FSM. A 2xx terminates the INVITE client
		// transaction immediately (§17.1.1.2), and its OnTerminated
		// callback fires on the FSM goroutine — if it observed
		// fb.final == nil it would synthesize a spurious 408 for a
		// branch that just answered (a race the e2e charging test
		// caught: alice received 408 while bob's 200 was in flight).
		recorded := fc.record(fb, fwd)
		if fb.invTxn != nil {
			fb.invTxn.ReceiveResponse(resp)
		} else if fb.nonTxn != nil {
			fb.nonTxn.ReceiveResponse(resp)
		}
		if recorded {
			fc.aggregate(fb, fwd)
		} else if resp.StatusCode < 300 && fb.req.Method == "INVITE" {
			// Retransmitted 2xx: relay upstream (§16.7 — the proxy
			// never ACKs, so the UAS retransmits until the UAC's
			// end-to-end ACK lands; absorbing these would make ACK
			// loss unrecoverable).
			fc.serverTx.Respond(fwd)
		}
	}
}

// record marks the branch answered. Returns false when the branch
// already had a final (retransmission or lost race) — the caller
// must then skip aggregation.
func (fc *forkCtx) record(fb *forkBranch, fwd *SipResponse) bool {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fb.final != nil {
		return false
	}
	fb.final = fwd
	fc.pending--
	if fb.timerC != nil {
		fb.timerC.Stop()
	}
	return true
}

// aggregate runs the §16.7 best-response contest for one newly
// recorded final response.
func (fc *forkCtx) aggregate(fb *forkBranch, fwd *SipResponse) {
	fc.mu.Lock()
	code := fwd.StatusCode

	// §16.7: a 2xx or 6xx ends the contest; CANCEL the others.
	winner := false
	switch {
	case fc.done:
		// Late 2xx on another branch after we already answered: for
		// INVITE, RFC 3261 §16.7 step 5 forwards ALL 2xx upstream
		// (the UAC picks the dialog and BYEs the extras).
		if code >= 200 && code < 300 && fb.req.Method == "INVITE" {
			fc.mu.Unlock()
			fc.serverTx.Respond(fwd)
			return
		}
	case code >= 200 && code < 300:
		winner = true
	case code >= 600:
		winner = true
	case fc.pending == 0:
		// All branches answered: pick the best (lowest code, prefer
		// what we already stored).
		winner = true
		best := fwd
		for _, b := range fc.branches {
			if b.final != nil && b.final.StatusCode < best.StatusCode {
				best = b.final
			}
		}
		fwd = best
	default:
		if fc.bestFinal == nil || code < fc.bestFinal.StatusCode {
			fc.bestFinal = fwd
		}
	}

	if !winner {
		fc.mu.Unlock()
		return
	}
	fc.done = true
	fc.mu.Unlock()

	fc.cancelOthers(fb)
	// §16.7 + TS 23.218 §6.3: an Intercept may suppress the relay so
	// the TU (S-CSCF) can re-drive iFC on the still-open server
	// transaction after an AS failure (DefaultHandling continued).
	if fc.opts.Intercept != nil && !fc.opts.Intercept(fwd) {
		fc.cleanup()
		return
	}
	if fc.opts.OnFinal != nil {
		fc.opts.OnFinal(fwd)
	}
	fc.serverTx.Respond(fwd)
	fc.cleanup()
}

// onBranchTerminated fires when a client transaction dies. If it
// never produced a final response (Timer B/F fired), synthesize 408
// per §16.7 step 2 ("a response context … timeout"). The record
// call re-checks under the fork lock, so a response that raced this
// callback (see onResponse ordering note) wins and the 408 is
// discarded.
func (fc *forkCtx) onBranchTerminated(branch string) {
	fc.mu.Lock()
	fb := fc.branches[branch]
	if fb == nil || fb.final != nil || fc.done {
		fc.mu.Unlock()
		return
	}
	// RFC 3263 §4.3: the transaction timed out (Timer B/F) with no
	// final. If the target was fully silent (not even a provisional)
	// and a further resolved candidate remains, retire this branch and
	// fail over to the next next-hop rather than giving up on the URI.
	if !fb.gotProvisional && fb.cand+1 < len(fb.cands) {
		base, cands, next := fb.base, fb.cands, fb.cand+1
		delete(fc.branches, branch)
		fc.pending--
		fc.mu.Unlock()
		fc.ep.mu.Lock()
		delete(fc.ep.forks, branch)
		fc.ep.mu.Unlock()
		if fc.launchBranch(base, cands, next) {
			return
		}
		// Could not launch (should not happen): fall through to 408.
	} else {
		fc.mu.Unlock()
	}
	timeout := BuildResponse(fb.req, 408)
	PopVia(&timeout.SipMessage) // remove our Via: BuildResponse copied the pushed one
	if fc.record(fb, timeout) {
		fc.aggregate(fb, timeout)
	}
}

// timeoutBranch is Timer C firing: CANCEL the branch (§16.8).
func (fc *forkCtx) timeoutBranch(branch string) {
	fc.mu.Lock()
	fb := fc.branches[branch]
	fc.mu.Unlock()
	if fb == nil || fb.final != nil {
		return
	}
	fc.cancelBranch(fb)
}

func (fc *forkCtx) cancelOthers(winner *forkBranch) {
	fc.mu.Lock()
	var losers []*forkBranch
	for _, b := range fc.branches {
		if b != winner && b.final == nil && b.invTxn != nil {
			losers = append(losers, b)
		}
	}
	fc.mu.Unlock()
	for _, b := range losers {
		fc.cancelBranch(b)
	}
}

// cancelBranch sends CANCEL for an INVITE branch (§9.1: same
// Request-URI, Call-ID, From, To, one Via — the branch being
// cancelled — CSeq number with CANCEL method).
func (fc *forkCtx) cancelBranch(fb *forkBranch) {
	fc.mu.Lock()
	if fb.cancelled || fb.invTxn == nil {
		fc.mu.Unlock()
		return
	}
	fb.cancelled = true
	fc.mu.Unlock()

	cancel := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{}},
		Method:     "CANCEL",
		RequestURI: fb.req.RequestURI,
	}
	cancel.SetHeader(HdrVia, TopVia(&fb.req.SipMessage))
	cancel.SetHeader(HdrFrom, fb.req.GetHeader(HdrFrom))
	cancel.SetHeader(HdrTo, fb.req.GetHeader(HdrTo))
	cancel.SetHeader(HdrCallID, fb.req.GetHeader(HdrCallID))
	num, _ := CSeqParts(&fb.req.SipMessage)
	cancel.SetHeader(HdrCSeq, num+" CANCEL")
	cancel.SetHeader(HdrMaxForwards, "70")
	cancel.SetHeader(HdrContentLength, "0")
	fc.ep.Transport.Send(cancel.Serialize(), fb.addr)
}

// CancelBranches implements §16.10: upstream sent us CANCEL for a
// request we forked. Returns true if a matching fork context existed.
func (ep *Endpoint) CancelBranches(inviteBranch string) bool {
	// Find the fork context whose SERVER transaction carries this
	// branch (the upstream INVITE's top Via branch).
	ep.mu.Lock()
	var fc *forkCtx
	for _, cand := range ep.forks {
		if cand.serverTx.Branch() == inviteBranch {
			fc = cand
			break
		}
	}
	ep.mu.Unlock()
	if fc == nil {
		return false
	}
	fc.mu.Lock()
	var open []*forkBranch
	for _, b := range fc.branches {
		if b.final == nil {
			open = append(open, b)
		}
	}
	fc.mu.Unlock()
	for _, b := range open {
		fc.cancelBranch(b)
	}
	return true
}

func (fc *forkCtx) cleanup() {
	// Keep fork entries until the client txns terminate on their own
	// timers (they absorb retransmits); just detach Timer Cs.
	fc.mu.Lock()
	defer fc.mu.Unlock()
	for _, b := range fc.branches {
		if b.timerC != nil {
			b.timerC.Stop()
		}
	}
	// Drop the fork index after 64*T1 — by then all retransmissions
	// are dead (§17.1.1.2 Timer B bound).
	branches := make([]string, 0, len(fc.branches))
	for br := range fc.branches {
		branches = append(branches, br)
	}
	time.AfterFunc(64*T1, func() {
		fc.ep.mu.Lock()
		for _, br := range branches {
			delete(fc.ep.forks, br)
		}
		fc.ep.mu.Unlock()
	})
}

// ForwardStateless forwards a request with no transaction state —
// the ACK-for-2xx path (§16.6 note: ACK is forwarded like a request
// but never spawns a client transaction, §17.1.1.1 end-to-end ACK).
// Route preprocessing, Max-Forwards, and a Via push still apply.
func (ep *Endpoint) ForwardStateless(req *SipRequest) {
	ep.PreprocessRoutes(req)
	decrementMaxForwards(req)
	// §16.6 step 6 route postprocessing (strict-route rewrite included).
	dest := ep.wireDest(req, "")
	destURI, err := ParseURI(dest)
	if err != nil {
		pxlog.Warnf("stateless forward: bad target %q: %v", dest, err)
		return
	}
	addr, err := ep.Resolver.Resolve(destURI)
	if err != nil {
		pxlog.Warnf("stateless forward: resolve %q: %v", dest, err)
		return
	}
	req.AddHeader(HdrVia, BuildVia("UDP", ep.ViaHost, ep.ViaPort, GenerateBranch()), true)
	ep.Transport.Send(req.Serialize(), addr)
}

// ── small helpers ─────────────────────────────────────────────────

func copyRequest(req *SipRequest) *SipRequest {
	out := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{}, Body: req.Body},
		Method:     req.Method,
		RequestURI: req.RequestURI,
	}
	for k, vs := range req.Headers {
		out.Headers[k] = append([]string{}, vs...)
	}
	return out
}

func copyResponse(resp *SipResponse) *SipResponse {
	out := &SipResponse{
		SipMessage: SipMessage{Headers: map[string][]string{}, Body: resp.Body},
		StatusCode: resp.StatusCode,
		Reason:     resp.Reason,
	}
	for k, vs := range resp.Headers {
		out.Headers[k] = append([]string{}, vs...)
	}
	return out
}

func decrementMaxForwards(req *SipRequest) {
	mf := req.GetHeader(HdrMaxForwards)
	if mf == "" {
		req.SetHeader(HdrMaxForwards, "70")
		return
	}
	if n, err := strconv.Atoi(mf); err == nil {
		req.SetHeader(HdrMaxForwards, strconv.Itoa(n-1))
	}
}

func deleteHeader(m *SipMessage, name string) {
	ln := lower(name)
	for k := range m.Headers {
		if lower(k) == ln {
			delete(m.Headers, k)
		}
	}
}

// setHeaderValues replaces every value of a header with vals (removing
// the header entirely when vals is empty). Used for the §16.6 step 6
// Route-set rewrite, which needs to set a multi-value header at once.
func setHeaderValues(m *SipMessage, name string, vals []string) {
	deleteHeader(m, name)
	if len(vals) > 0 {
		m.Headers[name] = vals
	}
}
