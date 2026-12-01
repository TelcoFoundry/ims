// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package mgcf — Media Gateway Control Function (PSTN edge).
//
// The MGCF terminates SIP for calls breaking out to the CS domain
// (TS 23.228 §5.10; SIP profile TS 24.229 §5.7A; the ISUP↔SIP
// mapping itself is TS 29.163). Two modes:
//
//	UA mode (default)   the CS side is SIMULATED — no IM-MGW, no real
//	                    ISUP/BICC (TS 29.163 mapping is the deferred
//	                    milestone, SPECS.md). Real: the SIP UAS —
//	                    100 → optional reliable 183+PRACK (RFC 3262) →
//	                    180 → 200 with SDP (RFC 3312 preconditions when
//	                    offered), UPDATE, ACK/BYE. Test numbers behave
//	                    per MGCF_BUSY_PREFIX / MGCF_NOANSWER_PREFIX so
//	                    the fork's 486/480 aggregation is testable.
//	trunk mode          MGCF_TRUNK_URI set: the MGCF is a PROXY toward
//	                    a carrier SIP trunk / ITSP — the accepted
//	                    alternative to a real ISUP interface for SIP-
//	                    to-SIP breakout (SPECS.md).
//
// In both modes the MGCF is a TS 32.260 charging CTF for the breakout
// leg (charge opened on the answered final, released at BYE).
package mgcf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/libs/nchf"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.mgcf")

type Config struct {
	SIPHost        string
	SIPPort        int
	ProbeAddr      string
	MetricsAddr    string
	RingDelay      time.Duration
	BusyPrefix     string // dialled prefix that simulates 486
	NoAnswerPrefix string // dialled prefix that simulates 480 after ringing
	MNSEndpoint    string // BSS/OSS mns-northbound; "" = disabled
	// CHFEndpoint: the MGCF is a CTF for the breakout leg
	// (TS 32.260 — IMS charging names the MGCF an applicable node).
	// "" = charging disabled.
	CHFEndpoint string
	// TrunkURI switches the MGCF to SIP-trunk breakout: instead of
	// simulating a CS answer, every call is proxied to this trunk
	// peer (a carrier SBC / ITSP). "" = the simulated-CS lab UA.
	// This is the accepted alternative to TS 29.163 SIP↔ISUP
	// mapping recorded in SPECS.md — breakout without a CS domain.
	TrunkURI string
}

func ConfigFromEnv() Config {
	return Config{
		SIPHost:        config.String("MGCF_SIP_HOST", "127.0.0.1"),
		SIPPort:        config.Int("MGCF_SIP_PORT", 5065),
		ProbeAddr:      config.String("MGCF_PROBE_ADDR", ":8086"),
		MetricsAddr:    config.String("MGCF_METRICS_ADDR", ":9096"),
		RingDelay:      config.Duration("MGCF_RING_DELAY", 100*time.Millisecond),
		BusyPrefix:     config.String("MGCF_BUSY_PREFIX", "+99986"),
		NoAnswerPrefix: config.String("MGCF_NOANSWER_PREFIX", "+99980"),
		MNSEndpoint:    config.String("MNS_ENDPOINT", ""),
		CHFEndpoint:    config.String("MGCF_CHF_ENDPOINT", ""),
		TrunkURI:       config.String("MGCF_TRUNK_URI", ""),
	}
}

type App struct {
	cfg    Config
	ep     *sip.Endpoint
	mgr    *lifecycle.Manager
	mCalls *metrics.Counter

	// prackWait holds per-call channels signalled when the PRACK for
	// a reliable 183 arrives (RFC 3262 §3).
	prackMu   sync.Mutex
	prackWait map[string]chan struct{}

	// cancelled marks call-ids CANCELled during ringing (with the
	// mark time) so the answer goroutine aborts (UA mode) and the
	// sweeper can drop orphans.
	cancelMu  sync.Mutex
	cancelled map[string]time.Time

	// chf + per-call charging sessions (MGCF is Pattern-A stateful:
	// the simulated CS leg pins the call to this instance anyway).
	chf    *nchf.Client
	chgMu  sync.Mutex
	charge map[string]*chgLeg // call-id → open charging session
}

type chgLeg struct {
	ref      string
	answered time.Time
	number   string
}

// sweepStale bounds the in-memory charge/cancelled maps: a lost BYE
// or an orphaned cancel marker would otherwise grow them without
// bound. Anything older than the max session age is force-released
// (charge) or dropped (cancelled). Called on a ticker.
func (a *App) sweepStale() {
	cutoff := time.Now().Add(-24 * time.Hour)
	a.chgMu.Lock()
	var release []string
	for id, leg := range a.charge {
		if leg.answered.Before(cutoff) {
			release = append(release, id)
		}
	}
	a.chgMu.Unlock()
	for _, id := range release {
		a.releaseCharge(id) // force-release the leaked leg
	}
	// cancelled markers are consumed by the answer goroutine within
	// RingDelay; any older than a minute are orphans (busy-prefix
	// early return, or a CANCEL with no matching INVITE).
	minAgo := time.Now().Add(-time.Minute)
	a.cancelMu.Lock()
	for id, when := range a.cancelled {
		if when.Before(minAgo) {
			delete(a.cancelled, id)
		}
	}
	a.cancelMu.Unlock()
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New(), prackWait: map[string]chan struct{}{},
		cancelled: map[string]time.Time{}, charge: map[string]*chgLeg{}}
	a.chf = nchf.New(cfg.CHFEndpoint, "mgcf")
	reg := metrics.NewRegistry()
	a.mCalls = reg.Counter("mgcf_calls_total", "PSTN-leg INVITEs handled")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{}
	a.ep.OnRequest = a.handle
	// Trunk mode is a proxy: relay end-to-end ACKs (RFC 3261
	// §13.2.2.4); UA mode absorbs them in handle().
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) {
		if a.cfg.TrunkURI != "" {
			a.ep.ForwardStateless(req)
		}
	}

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	sweepStop := make(chan struct{})
	a.mgr.Register(lifecycle.Func{
		CompName: "sweeper",
		StartFunc: func(context.Context) error {
			go func() {
				t := time.NewTicker(time.Minute)
				defer t.Stop()
				for {
					select {
					case <-sweepStop:
						return
					case <-t.C:
						a.sweepStale()
					}
				}
			}()
			return nil
		},
		StopFunc: func(context.Context) error { close(sweepStop); return nil },
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))

	// BSS/OSS management plane (platform/mns): no-op when unset.
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   cfg.MNSEndpoint,
		ClassName:  "MGCFFunction",
		InstanceID: fmt.Sprintf("mgcf:%d", cfg.SIPPort),
	}, map[string]any{
		"sipHost": cfg.SIPHost,
		"sipPort": cfg.SIPPort,
	}, healthReg))
	return a
}

func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()

	// SIP-trunk breakout mode: proxy toward the trunk peer, keeping
	// the CTF role (charging on the answered final).
	if a.cfg.TrunkURI != "" {
		a.ep.PreprocessRoutes(req)
		if req.Method == "CANCEL" {
			branch := ""
			if via := sip.TopVia(&req.SipMessage); via != "" {
				branch = viaBranch(via)
			}
			tx.Respond(sip.BuildResponse(req, 200))
			a.ep.CancelBranches(branch)
			return
		}
		inDialog := false
		if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
			_, inDialog = toAddr.Params["tag"]
		}
		if req.Method == "INVITE" && !inDialog {
			a.mCalls.Inc()
			tx.Respond(sip.BuildResponse(req, 100))
		}
		var onFinal func(*sip.SipResponse)
		if req.Method == "INVITE" && !inDialog {
			number := ""
			if u, err := sip.ParseURI(req.RequestURI); err == nil {
				number = u.User
			}
			r := req
			n := number
			onFinal = func(resp *sip.SipResponse) {
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					go a.openCharge(r, n)
				}
			}
		}
		if req.Method == "BYE" {
			callID := req.GetHeader(sip.HdrCallID)
			onFinal = func(resp *sip.SipResponse) {
				if resp.StatusCode < 300 {
					go a.releaseCharge(callID)
				}
			}
		}
		targets := []sip.Target{{NextHop: a.cfg.TrunkURI}}
		if inDialog {
			targets = []sip.Target{{}}
		}
		a.ep.Forward(tx, targets, sip.ForwardOpts{
			RecordRoute: req.Method == "INVITE" && !inDialog,
			OnFinal:     onFinal,
		})
		return
	}

	switch req.Method {
	case "INVITE":
		a.mCalls.Inc()
		a.answerCall(tx)
	case "BYE", "OPTIONS":
		resp := sip.BuildResponse(req, 200)
		sip.ToTag(resp)
		tx.Respond(resp)
		if req.Method == "BYE" {
			go a.releaseCharge(req.GetHeader(sip.HdrCallID))
		}
	case "PRACK":
		// RFC 3262 §3: acknowledge the reliable provisional and
		// release the held call flow.
		resp := sip.BuildResponse(req, 200)
		sip.ToTag(resp)
		tx.Respond(resp)
		a.prackMu.Lock()
		if ch, ok := a.prackWait[req.GetHeader(sip.HdrCallID)]; ok {
			close(ch)
			delete(a.prackWait, req.GetHeader(sip.HdrCallID))
		}
		a.prackMu.Unlock()
	case "UPDATE":
		// RFC 3311 §5.2 — pre-answer session modification. Echo an
		// SDP answer; with preconditions (RFC 3312 §5) the UPDATE is
		// the caller confirming its resources — our (simulated) CS
		// side is always ready, so the answer confirms local QoS.
		resp := sip.BuildResponse(req, 200)
		sip.ToTag(resp)
		if req.Body != "" {
			sdp := a.sdpAnswer(strings.Contains(req.Body, "a=des:qos"))
			resp.Body = sdp
			resp.SetHeader(sip.HdrContentType, "application/sdp")
			resp.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
		}
		tx.Respond(resp)
	case "CANCEL":
		// RFC 3261 §9.2: 200 to the CANCEL, and mark the in-progress
		// call cancelled so the ringing goroutine aborts instead of
		// answering a call the caller already gave up on.
		tx.Respond(sip.BuildResponse(req, 200))
		a.cancelMu.Lock()
		a.cancelled[req.GetHeader(sip.HdrCallID)] = time.Now()
		a.cancelMu.Unlock()
	default:
		tx.Respond(sip.BuildResponse(req, 405))
	}
}

// sdpAnswer renders the gateway's audio answer; withQoS adds the
// RFC 3312 precondition attributes (current status met on our side —
// the CS bearer needs no PS resource reservation).
func (a *App) sdpAnswer(withQoS bool) string {
	sdp := fmt.Sprintf("v=0\r\no=mgcf 0 0 IN IP4 %s\r\ns=pstn\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio 4000 RTP/AVP 8 0\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\n",
		a.cfg.SIPHost, a.cfg.SIPHost)
	if withQoS {
		sdp += "a=curr:qos local sendrecv\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos none remote sendrecv\r\na=conf:qos remote sendrecv\r\n"
	}
	return sdp
}

func (a *App) answerCall(tx sip.ServerTx) {
	req := tx.Request()
	number := ""
	if u, err := sip.ParseURI(req.RequestURI); err == nil {
		number = u.User
	}

	tx.Respond(sip.BuildResponse(req, 100))

	if strings.HasPrefix(number, a.cfg.BusyPrefix) {
		resp := sip.BuildResponse(req, 486)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	// Reliable provisional path (RFC 3262; TS 24.229 §5.7A profiles
	// 100rel at the MGCF): a UAC that Supported/Require's 100rel gets
	// a reliable 183 with the SDP answer (and RFC 3312 precondition
	// attributes when the offer carried them), then we hold until
	// PRACK before ringing/answering.
	// RFC 3261 §12.1.1: a UAS MUST copy Record-Route into dialog-
	// forming responses — the UAC builds its in-dialog Route set
	// (PRACK, UPDATE, BYE) from THIS.
	copyRR := func(resp *sip.SipResponse) {
		for _, rr := range req.GetHeaderValues(sip.HdrRecordRoute) {
			resp.AddHeader(sip.HdrRecordRoute, rr, false)
		}
	}

	contact := fmt.Sprintf("<sip:mgw@%s:%d>", a.cfg.SIPHost, a.cfg.SIPPort)
	toTag := ""
	if wants100rel(req) {
		sess := sip.BuildResponse(req, 183)
		copyRR(sess)
		toTag = sip.ToTag(sess)
		sess.SetHeader(sip.HdrRequire, "100rel")
		sess.SetHeader(sip.HdrRSeq, "1")
		// RFC 3262 §3 + RFC 3261 §12.1.1: a reliable provisional
		// establishes the early dialog — it MUST carry Contact (the
		// UAC's PRACK targets it).
		sess.SetHeader(sip.HdrContact, contact)
		sdp := a.sdpAnswer(strings.Contains(req.Body, "a=des:qos"))
		sess.Body = sdp
		sess.SetHeader(sip.HdrContentType, "application/sdp")
		sess.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))

		ch := make(chan struct{})
		a.prackMu.Lock()
		a.prackWait[req.GetHeader(sip.HdrCallID)] = ch
		a.prackMu.Unlock()
		tx.Respond(sess)
		select {
		case <-ch: // PRACK arrived
		case <-time.After(4 * time.Second):
			// §3: retransmission/timeout handling is the txn layer's
			// job; a UAC that never PRACKs gets the call anyway in
			// this gateway (interop posture, logged).
			log.Warnf("no PRACK for %s — continuing", logger.Redact(number))
			a.prackMu.Lock()
			delete(a.prackWait, req.GetHeader(sip.HdrCallID))
			a.prackMu.Unlock()
		}
	}

	ring := sip.BuildResponse(req, 180)
	copyRR(ring)
	ring.SetHeader(sip.HdrContact, contact)
	if toTag == "" {
		toTag = sip.ToTag(ring)
	} else {
		ring.SetHeader(sip.HdrTo, req.GetHeader(sip.HdrTo)+";tag="+toTag)
	}
	tx.Respond(ring)

	go func() {
		time.Sleep(a.cfg.RingDelay)
		// A CANCEL that arrived during ringing aborts the answer
		// (RFC 3261 §9.2: the callee stops ringing and 487s the
		// INVITE). Without this the cancelled call answers anyway.
		callID := req.GetHeader(sip.HdrCallID)
		a.cancelMu.Lock()
		_, cancelled := a.cancelled[callID]
		delete(a.cancelled, callID)
		a.cancelMu.Unlock()
		if cancelled {
			resp := sip.BuildResponse(req, 487)
			resp.SetHeader(sip.HdrTo, req.GetHeader(sip.HdrTo)+";tag="+toTag)
			tx.Respond(resp)
			return
		}
		if strings.HasPrefix(number, a.cfg.NoAnswerPrefix) {
			resp := sip.BuildResponse(req, 480)
			resp.SetHeader(sip.HdrTo, req.GetHeader(sip.HdrTo)+";tag="+toTag)
			tx.Respond(resp)
			return
		}
		ok := sip.BuildResponse(req, 200)
		copyRR(ok)
		ok.SetHeader(sip.HdrTo, req.GetHeader(sip.HdrTo)+";tag="+toTag)
		ok.SetHeader(sip.HdrContact, fmt.Sprintf("<sip:mgw@%s:%d>", a.cfg.SIPHost, a.cfg.SIPPort))
		ok.SetHeader(sip.HdrContentType, "application/sdp")
		// Static SDP answer: one PCMA/PCMU audio stream on the
		// simulated gateway port (RFC 4566 syntax —
		// specs/ietf/rfc4566.txt; payload types RFC 3550 static
		// table: specs/ietf/rfc3550.txt).
		sdp := a.sdpAnswer(false)
		ok.Body = sdp
		ok.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
		log.Infof("answered PSTN leg for %s", logger.Redact(number))
		tx.Respond(ok)
		go a.openCharge(req, number)
	}()
}

// openCharge — TS 32.260: the MGCF charges the breakout leg (ECUR,
// same shape as the S-CSCF CTF but node MGCF).
func (a *App) openCharge(req *sip.SipRequest, number string) {
	if !a.chf.Enabled() {
		return
	}
	callID := req.GetHeader(sip.HdrCallID)
	icid := ""
	if pcv := req.GetHeader(sip.HdrPChargingVector); pcv != "" {
		const key = "icid-value="
		if i := strings.Index(pcv, key); i >= 0 {
			icid = pcv[i+len(key):]
			if j := strings.IndexAny(icid, "; "); j >= 0 {
				icid = icid[:j]
			}
		}
	}
	ims := &nchf.IMSChargingInformation{
		IMSNodeFunctionality: nchf.NodeMGCF, RoleOfNode: nchf.RoleTerminating,
		UserSessionID: callID, CalledPartyAddress: req.RequestURI,
		ImsChargingIdentifier: icid,
		TimeStamps:            time.Now().UTC().Format(time.RFC3339),
	}
	if pai := req.GetHeader(sip.HdrPAssertedIdentity); pai != "" {
		ims.CallingPartyAddresses = []string{pai}
	}
	served := req.RequestURI
	ref := a.chf.Create(served, []nchf.MultipleUnitUsage{{
		RatingGroup:   200, // PSTN-breakout rating group (operator policy)
		RequestedUnit: &nchf.RequestedUnit{Time: 300},
	}}, ims)
	if ref == "" {
		return
	}
	a.chgMu.Lock()
	a.charge[callID] = &chgLeg{ref: ref, answered: time.Now(), number: number}
	a.chgMu.Unlock()
}

func (a *App) releaseCharge(callID string) {
	a.chgMu.Lock()
	leg := a.charge[callID]
	delete(a.charge, callID)
	a.chgMu.Unlock()
	if leg == nil || !a.chf.Enabled() {
		return
	}
	a.chf.Release(leg.ref, "tel:"+leg.number, []nchf.MultipleUnitUsage{{
		RatingGroup: 200,
		UsedUnitContainer: []nchf.UsedUnitContainer{{
			Time:             uint32(time.Since(leg.answered).Seconds()),
			TriggerTimestamp: time.Now().UTC().Format(time.RFC3339),
		}},
	}}, &nchf.IMSChargingInformation{
		IMSNodeFunctionality: nchf.NodeMGCF, RoleOfNode: nchf.RoleTerminating,
		UserSessionID: callID,
		TimeStamps:    time.Now().UTC().Format(time.RFC3339),
	})
}

func viaBranch(via string) string {
	for _, p := range strings.Split(via, ";") {
		if strings.HasPrefix(strings.TrimSpace(p), "branch=") {
			return strings.TrimPrefix(strings.TrimSpace(p), "branch=")
		}
	}
	return ""
}

// wants100rel reports whether the UAC supports or requires reliable
// provisionals (RFC 3262 §3: Supported or Require carries "100rel").
func wants100rel(req *sip.SipRequest) bool {
	for _, h := range []string{sip.HdrSupported, sip.HdrRequire} {
		for _, v := range req.GetHeaderValues(h) {
			if strings.Contains(strings.ToLower(v), "100rel") {
				return true
			}
		}
	}
	return false
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
