// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Endpoint — the shared SIP front end of every CSCF.
//
// One Endpoint owns a transport, a transaction table, and the demux
// that RFC 3261 prescribes:
//
//	request  → §17.2.3 server-transaction matching (top-Via branch +
//	           sent-by + method; CANCEL/ACK match their INVITE txn):
//	           retransmissions are absorbed by the existing FSM, new
//	           requests surface to the NF's OnRequest with a fresh
//	           server transaction.
//	response → §18.1.2/§17.1.3: the topmost Via MUST be ours (else
//	           the response is silently dropped); after PopVia the
//	           response is routed to the proxy fork context created
//	           when we forwarded the request (proxy.go), or to the
//	           NF's OnResponse for requests the NF itself originated
//	           as a UAC.
//
// §18.2.1 "received" processing: when a request's top Via sent-by
// differs from the source IP, the ;received= parameter is stamped so
// responses route back over the NAT/LB path the request actually
// took. §18.2.2: responses are sent to received/rport when present.
package sip

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var eplog = logger.Get("ims.sip.endpoint")

// ServerTx abstracts the two server-transaction kinds for NF code.
type ServerTx interface {
	Request() *SipRequest
	Branch() string
	// Respond dispatches provisional (1xx) vs final automatically.
	Respond(resp *SipResponse)
	// Source is the network peer the request came from.
	Source() *net.UDPAddr
}

type inviteServerTx struct {
	txn *InviteServerTxn
	src *net.UDPAddr
}

func (t *inviteServerTx) Request() *SipRequest { return t.txn.Request() }
func (t *inviteServerTx) Branch() string       { return t.txn.Branch() }
func (t *inviteServerTx) Source() *net.UDPAddr { return t.src }
func (t *inviteServerTx) Respond(resp *SipResponse) {
	switch {
	case resp.StatusCode < 200:
		t.txn.SendProvisional(resp)
	case resp.StatusCode < 300:
		t.txn.Send2xx(resp)
	default:
		t.txn.SendFinalError(resp)
	}
}

type nonInviteServerTx struct {
	txn *NonInviteServerTxn
	req *SipRequest
	src *net.UDPAddr
}

func (t *nonInviteServerTx) Request() *SipRequest { return t.req }
func (t *nonInviteServerTx) Branch() string       { return t.txn.Branch() }
func (t *nonInviteServerTx) Source() *net.UDPAddr { return t.src }
func (t *nonInviteServerTx) Respond(resp *SipResponse) {
	if resp.StatusCode < 200 {
		t.txn.SendProvisional(resp)
	} else {
		t.txn.SendFinal(resp)
	}
}

// Endpoint is a SIP listening point + transaction core for one NF.
type Endpoint struct {
	Transport *SipTransport
	Txns      *TransactionManager
	Resolver  *Resolver

	// ViaHost/ViaPort go into Via/Record-Route/Path headers this
	// element emits — the address peers can reach US at.
	ViaHost string
	ViaPort int

	// OnRequest is the NF's TU entry point for NEW requests (never
	// retransmissions; never ACK for 2xx — see OnStrayACK).
	OnRequest func(tx ServerTx)

	// OnStrayACK: ACK that matched no transaction (= ACK for a 2xx,
	// which is end-to-end per §17.1.1.1). Proxies forward it along
	// the Route set.
	OnStrayACK func(req *SipRequest, src *net.UDPAddr)

	// OnResponse: response whose top Via was ours but which matched
	// no proxy fork — a response to a request this NF originated as
	// a UAC (e.g. NOTIFY, third-party REGISTER).
	OnResponse func(resp *SipResponse, src *net.UDPAddr)

	// DetectMergedRequests enables RFC 3261 §8.2.2.2 merged-request
	// handling (482 Loop Detected). This is UAS behaviour and MUST be
	// left off for proxies: a CSCF legitimately re-processes one
	// request under different branches (S-CSCF originating then
	// terminating for an intra-server call), which is not a merge.
	// Pure application servers (a terminating UA) set it.
	DetectMergedRequests bool

	// OverloadRPS caps NEW initial requests per second; 0 disables.
	// Above the cap the endpoint sheds with 503 + Retry-After
	// (RFC 3261 §21.5.4; the overload-control posture RFC 7339
	// motivates — feedback loops are the production follow-up).
	// Retransmissions, in-dialog requests, ACK and CANCEL are never
	// shed: rejecting those only amplifies load.
	OverloadRPS int

	mu    sync.Mutex
	forks map[string]*forkCtx // client-branch → fork context (proxy.go)
	// mergeGuard tracks in-progress server transactions by their
	// §8.2.2.2 merged-request identity (From-tag+Call-ID+CSeq) → the
	// top-Via branch that first arrived. A second arrival under the
	// same identity but a different branch is a re-converged fork.
	mergeGuard map[string]string

	loadWindow int64 // unix second of the current window
	loadCount  int64 // initial requests admitted this window
}

// NewEndpoint wires an Endpoint onto host:port (UDP).
func NewEndpoint(host string, port int) *Endpoint {
	ep := &Endpoint{
		Txns:       NewTransactionManager(),
		ViaHost:    host,
		ViaPort:    port,
		forks:      map[string]*forkCtx{},
		mergeGuard: map[string]string{},
	}
	ep.Transport = NewSipTransport(host, port, ep.dispatch)
	return ep
}

func (ep *Endpoint) Start() error {
	if err := ep.Transport.Start(); err != nil {
		return err
	}
	if ep.ViaPort == 0 {
		// Port 0 = kernel-assigned (tests); discover the real one so
		// emitted Vias are routable.
		if a := ep.Transport.LocalAddr(); a != nil {
			ep.ViaPort = a.Port
		}
	}
	return nil
}

func (ep *Endpoint) Stop() { ep.Transport.Stop() }

// dispatch is the transport handler — one goroutine per datagram.
func (ep *Endpoint) dispatch(msg interface{}, addr *net.UDPAddr) {
	switch m := msg.(type) {
	case *SipRequest:
		ep.handleRequest(m, addr)
	case *SipResponse:
		ep.handleResponse(m, addr)
	}
}

func (ep *Endpoint) handleRequest(req *SipRequest, src *net.UDPAddr) {
	top := TopVia(&req.SipMessage)
	branch := extractBranch(top)

	// §18.2.1: stamp ;received= when sent-by ≠ source IP.
	if top != "" {
		if host, _ := viaSentBy(top); host != src.IP.String() && !strings.Contains(top, ";received=") {
			vs := req.GetHeaderValues(HdrVia)
			vs[0] = top + ";received=" + src.IP.String()
		}
	}

	// §17.2.3 matching. ACK and CANCEL match the INVITE transaction.
	switch req.Method {
	case "ACK":
		if t := ep.Txns.Get(branch, "INVITE"); t != nil {
			if ist, ok := t.(*InviteServerTxn); ok {
				ist.ReceiveAck() // ACK for a final error response
				return
			}
		}
		if ep.OnStrayACK != nil {
			ep.OnStrayACK(req, src) // ACK for 2xx: end-to-end
		}
		return
	case "CANCEL":
		// CANCEL gets its own server transaction (§9.2), and the TU
		// is told so it can cancel the matching INVITE processing.
		if t := ep.Txns.Get(branch, "CANCEL"); t != nil {
			if nist, ok := t.(*NonInviteServerTxn); ok {
				nist.ReceiveRetransmit()
				return
			}
		}
	default:
		if t := ep.Txns.Get(branch, req.Method); t != nil {
			// §17.2.3: only a SERVER transaction absorbs a request
			// retransmission. A client transaction under the same
			// key means this element forwarded a request to itself
			// (possible before Record-Route collapsing) — treat the
			// arrival as a new request, never drop it silently.
			switch st := t.(type) {
			case *InviteServerTxn:
				st.ReceiveRetransmit()
				return
			case *NonInviteServerTxn:
				st.ReceiveRetransmit()
				return
			}
		}
	}

	// Overload shedding — only NEW initial requests (no To tag), and
	// never the methods that end work rather than start it.
	if ep.OverloadRPS > 0 && req.Method != "ACK" && req.Method != "CANCEL" && req.Method != "BYE" {
		if to, err := ParseAddress(req.GetHeader(HdrTo)); err == nil {
			if _, inDialog := to.Params["tag"]; !inDialog && !ep.admitLoad() {
				resp := BuildResponse(req, 503)
				resp.SetHeader("Retry-After", "5")
				ToTag(resp)
				if err := ep.Transport.Send(resp.Serialize(), respAddr(resp, src)); err != nil {
					eplog.Warnf("shed 503: %v", err)
				}
				return
			}
		}
	}

	// §8.2.2.2 merged requests: an initial request (no To tag) sharing
	// From-tag + Call-ID + CSeq with an already-open server transaction
	// on a DIFFERENT top-Via branch is a fork that re-converged on us.
	// Answer all but the first with 482 Loop Detected. (The IMS P→I→S
	// chain rarely forks upstream, but an AS retargeting or a
	// misconfigured peer can, and a UAS core must be robust to it.)
	mkey := ""
	if ep.DetectMergedRequests && noToTag(req) {
		mkey = mergeKey(req)
	}
	if mkey != "" {
		ep.mu.Lock()
		owner, seen := ep.mergeGuard[mkey]
		if seen && owner != branch {
			ep.mu.Unlock()
			resp := BuildResponse(req, 482)
			ToTag(resp)
			if err := ep.Transport.SendResponseTo(resp.Serialize(), src, respAddr(resp, src)); err != nil {
				eplog.Warnf("send 482: %v", err)
			}
			return
		}
		if !seen {
			ep.mergeGuard[mkey] = branch
		}
		ep.mu.Unlock()
	}
	reapMerge := func() {
		if mkey == "" {
			return
		}
		ep.mu.Lock()
		if ep.mergeGuard[mkey] == branch {
			delete(ep.mergeGuard, mkey)
		}
		ep.mu.Unlock()
	}

	// New request → new server transaction bound to the source addr.
	// §18.2.2: a TCP-received request is answered on its connection
	// (SendResponseTo tries the src-keyed connection first).
	sendTo := func(resp *SipResponse) {
		if err := ep.Transport.SendResponseTo(resp.Serialize(), src, respAddr(resp, src)); err != nil {
			eplog.Warnf("send response: %v", err)
		}
	}
	var tx ServerTx
	if req.Method == "INVITE" {
		ist := NewInviteServerTxn(req, false, sendTo)
		ist.reap = func() { ep.Txns.Remove(ist.Branch(), ist.Method()); reapMerge() }
		ep.Txns.Add(ist)
		tx = &inviteServerTx{txn: ist, src: src}
	} else {
		nist := NewNonInviteServerTxn(req, false, sendTo)
		nist.reap = func() { ep.Txns.Remove(nist.Branch(), nist.Method()); reapMerge() }
		ep.Txns.Add(nist)
		tx = &nonInviteServerTx{txn: nist, req: req, src: src}
	}
	if ep.OnRequest != nil {
		ep.OnRequest(tx)
	}
}

func (ep *Endpoint) handleResponse(resp *SipResponse, src *net.UDPAddr) {
	top := TopVia(&resp.SipMessage)
	branch := extractBranch(top)

	// §18.1.2: the top Via must be ours, or the response is dropped.
	host, port := viaSentBy(top)
	if !ep.isSelf(host, port) {
		eplog.Warnf("response top Via %q is not us — dropped", top)
		return
	}

	// Client-transaction bookkeeping (retransmit absorption, ACK for
	// error finals) happens through the fork context or UAC txn.
	ep.mu.Lock()
	fc := ep.forks[branch]
	ep.mu.Unlock()
	if fc != nil {
		fc.onResponse(branch, resp)
		return
	}

	// UAC case: match a bare client transaction.
	_, method := CSeqParts(&resp.SipMessage)
	if t := ep.Txns.Get(branch, method); t != nil {
		switch ct := t.(type) {
		case *InviteClientTxn:
			ct.ReceiveResponse(resp)
		case *NonInviteClientTxn:
			ct.ReceiveResponse(resp)
		}
		PopVia(&resp.SipMessage)
		if ep.OnResponse != nil {
			ep.OnResponse(resp, src)
		}
		return
	}
	eplog.Debugf("response for unknown branch %s — dropped", branch)
}

// noToTag reports whether the request is out-of-dialog (no To tag),
// the precondition for §8.2.2.2 merged-request handling.
func noToTag(req *SipRequest) bool {
	to, err := ParseAddress(req.GetHeader(HdrTo))
	if err != nil {
		return false
	}
	_, has := to.Params["tag"]
	return !has
}

// mergeKey builds the §8.2.2.2 merged-request identity: Call-ID +
// From-tag + CSeq. "" when a component is missing (cannot merge).
func mergeKey(req *SipRequest) string {
	callID := req.GetHeader(HdrCallID)
	from, err := ParseAddress(req.GetHeader(HdrFrom))
	if err != nil || callID == "" {
		return ""
	}
	fromTag := from.Params["tag"]
	if fromTag == "" {
		return ""
	}
	return callID + "|" + fromTag + "|" + req.GetHeader(HdrCSeq)
}

// admitLoad implements the per-second admission window.
func (ep *Endpoint) admitLoad() bool {
	now := time.Now().Unix()
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.loadWindow != now {
		ep.loadWindow = now
		ep.loadCount = 0
	}
	ep.loadCount++
	return ep.loadCount <= int64(ep.OverloadRPS)
}

func (ep *Endpoint) isSelf(host string, port int) bool {
	if port == 0 {
		port = 5060
	}
	if port != ep.ViaPort {
		return false
	}
	if host == ep.ViaHost {
		return true
	}
	// Accept our bound IP vs hostname mismatches (lab convenience).
	return host == "127.0.0.1" || ep.ViaHost == "127.0.0.1" || ep.ViaHost == "0.0.0.0"
}

// viaSentBy extracts host, port from "SIP/2.0/UDP host:port;branch=…".
func viaSentBy(via string) (string, int) {
	fields := strings.Fields(via)
	if len(fields) < 2 {
		return "", 0
	}
	hp := fields[1]
	if semi := strings.Index(hp, ";"); semi >= 0 {
		hp = hp[:semi]
	}
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		return hp, 0
	}
	p, _ := strconv.Atoi(portStr)
	return host, p
}

// respAddr picks where to send a response: §18.2.2 — received/rport
// if present in the top Via, else the transaction's source address.
func respAddr(resp *SipResponse, fallback *net.UDPAddr) *net.UDPAddr {
	via := TopVia(&resp.SipMessage)
	if via == "" {
		return fallback
	}
	recv := extractParam(via, "received")
	rport := extractParam(via, "rport")
	host, port := viaSentBy(via)
	if recv != "" {
		host = recv
	}
	if rport != "" {
		if p, err := strconv.Atoi(rport); err == nil {
			port = p
		}
	}
	if port == 0 {
		port = 5060
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}
	}
	return fallback
}

// SendRequest transmits an NF-originated (UAC) request through a new
// client transaction toward the given URI. The caller receives the
// response via Endpoint.OnResponse. A Via for this element is pushed.
func (ep *Endpoint) SendRequest(req *SipRequest, target URI) error {
	addr, err := ep.Resolver.Resolve(target)
	if err != nil {
		return err
	}
	branch := GenerateBranch()
	req.AddHeader(HdrVia, BuildVia("UDP", ep.ViaHost, ep.ViaPort, branch), true)
	send := func(r *SipRequest) {
		if err := ep.Transport.Send(r.Serialize(), addr); err != nil {
			eplog.Warnf("UAC send: %v", err)
		}
	}
	if req.Method == "INVITE" {
		ct := NewInviteClientTxn(req, false, send)
		ct.SendRequest = send
		ct.reap = func() { ep.Txns.Remove(ct.Branch(), ct.Method()) }
		ep.Txns.Add(ct)
		ct.Fire()
	} else {
		ct := NewNonInviteClientTxn(req, false, send)
		ct.reap = func() { ep.Txns.Remove(ct.Branch(), ct.Method()) }
		ep.Txns.Add(ct)
		ct.Fire()
	}
	return nil
}

// SendStateless transmits a message with no transaction (ACK for
// 2xx, stateless response relay).
func (ep *Endpoint) SendStateless(data []byte, addr *net.UDPAddr) error {
	return ep.Transport.Send(data, addr)
}

// Self returns this element's URI with ;lr, for Record-Route / Path /
// Service-Route construction.
func (ep *Endpoint) Self() string {
	return fmt.Sprintf("sip:%s:%d;lr", ep.ViaHost, ep.ViaPort)
}
