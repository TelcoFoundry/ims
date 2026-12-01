// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package tas — MMTel Telephony Application Server on ISC.
//
// The TAS sits on the ISC interface: the S-CSCF's iFC route
// initial requests here with P-Served-User and an ODI Route back
// (TS 24.229 §5.4.3.2/§5.4.3.3; TS 23.218 §6.3). Executed services
// this slice, with the defining clauses:
//
//	OIR   TS 24.607 §4.5.2.6: originating identity restriction —
//	      insert Privacy: id so terminating elements withhold the
//	      asserted identity (RFC 3323/3325).
//	OCB   TS 24.611 §4.5.2.6 (BAOC/BAOIC): originating barring —
//	      reject with 603 Decline. BAOIC applies to targets outside
//	      the home country code (prefix rule, operator-configured).
//	ICB   TS 24.611 §4.5.2.7 (BAIC + ACR): terminating barring —
//	      603 Decline; ACR rejects Privacy:id callers with 433.
//	ACR   TS 24.611 §4.5.2.7: reject a caller who withheld identity
//	      (Privacy: id / anonymous PAI) with 433 (RFC 5079).
//	CDIV  TS 24.604 §4.5.2.6: CFU executed on the terminating leg —
//	      retarget the Request-URI to the forwarding target, add
//	      History-Info/Diversion context, and route the NEW leg as
//	      originated by the diverting user (;orig — CDIV creates an
//	      originating leg per §4.5.2.6.2). CFB executes when the
//	      terminating continuation answers 486. CFNRy (forward on no
//	      reply) is NOT executed here — it needs the fork's no-answer
//	      timer wired into the terminating leg; the config row exists
//	      (store.go) but the trigger is a recorded deferral (SPECS.md).
//	TIR   TS 24.608 §4.5.2.3: withhold connected-line identity —
//	      strip P-Asserted-Identity from responses. (Executed on
//	      the response path of terminating requests.)
//	CW    TS 24.615 §4.5.2.1: communication-waiting indication —
//	      informational; the busy decision lives in the UE. The TAS
//	      adds an Alert-Info urn (ported store keeps the flag).
//
// Configuration comes in over Ut/XCAP (xcap.go, TS 24.623) or the
// JSON admin API; state lives in the state tier (store.go).
package tas

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
	"github.com/TelcoFoundry/ims/platform/state"
)

var log = logger.Get("ims.tas")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string // also serves XCAP/Ut + admin JSON
	MetricsAddr string
	// HomeCountryPrefix marks calls as domestic for BAOIC ("+1").
	HomeCountryPrefix string
	// MaxDiversions caps the CDIV forwarding chain (TS 24.604
	// §4.5.2.6 forwarding-loop / hop-count protection). 0 → default 5.
	MaxDiversions int
	StateEnd      string
	MNSEndpoint   string
	StaticHosts   string
	DNSServer     string
}

func ConfigFromEnv() Config {
	return Config{
		SIPHost:           config.String("TAS_SIP_HOST", "127.0.0.1"),
		SIPPort:           config.Int("TAS_SIP_PORT", 5067),
		ProbeAddr:         config.String("TAS_PROBE_ADDR", ":8089"),
		MetricsAddr:       config.String("TAS_METRICS_ADDR", ":9099"),
		HomeCountryPrefix: config.String("TAS_HOME_COUNTRY_PREFIX", "+1"),
		MaxDiversions:     config.Int("TAS_MAX_DIVERSIONS", 5),
		StateEnd:          config.String("STATE_ENDPOINT", ""),
		MNSEndpoint:       config.String("MNS_ENDPOINT", ""),
		StaticHosts:       config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:         config.String("IMS_DNS_SERVER", ""),
	}
}

type App struct {
	cfg   Config
	ep    *sip.Endpoint
	store *Store
	mgr   *lifecycle.Manager

	mExec *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{
		cfg:   cfg,
		store: &Store{S: state.Open(cfg.StateEnd)},
		mgr:   lifecycle.New(),
	}
	reg := metrics.NewRegistry()
	a.mExec = reg.Counter("tas_service_executions_total", "supplementary services executed")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.OnRequest = a.handle
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) { a.ep.ForwardStateless(req) }

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	healthReg := health.NewRegistry()
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, a.probeMux(healthReg)))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint: cfg.MNSEndpoint, ClassName: "TASFunction",
		InstanceID: fmt.Sprintf("tas:%d", cfg.SIPPort),
	}, map[string]any{"sipHost": cfg.SIPHost, "sipPort": cfg.SIPPort}, healthReg))
	return a
}

// handle processes one ISC request. The served user and session
// case come from P-Served-User (RFC 5502; the S-CSCF stamps it).
func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	a.ep.PreprocessRoutes(req)

	// In-dialog: pass through on the Route set.
	if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
		if _, has := toAddr.Params["tag"]; has {
			a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{})
			return
		}
	}
	if req.Method == "CANCEL" {
		tx.Respond(sip.BuildResponse(req, 200))
		return
	}

	served, sescase := servedUser(req)
	profile := a.store.Get(served)

	if sescase == "orig" {
		a.executeOriginating(tx, profile, served)
		return
	}
	a.executeTerminating(tx, profile, served)
}

// executeOriginating — OIR, OCB (TS 24.607/24.611 clause map in the
// package doc).
func (a *App) executeOriginating(tx sip.ServerTx, p *SSProfile, served string) {
	req := tx.Request()

	if _, on := p.ActiveService(BAOC); on {
		a.mExec.Inc()
		log.Infof("BAOC: rejecting originating %s from %s", req.Method, logger.Redact(served))
		resp := sip.BuildResponse(req, 603)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}
	if _, on := p.ActiveService(BAOIC); on && a.isInternational(req.RequestURI) {
		a.mExec.Inc()
		log.Infof("BAOIC: rejecting international %s from %s", req.Method, logger.Redact(served))
		resp := sip.BuildResponse(req, 603)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	extra := map[string]*string{}
	if _, on := p.ActiveService(OIR); on {
		a.mExec.Inc()
		priv := "id" // RFC 3323/3325: withhold the asserted identity
		extra[sip.HdrPrivacy] = &priv
	}
	a.forwardBack(tx, extra, nil)
}

// executeTerminating — ICB/ACR, CDIV, TIR, CW.
func (a *App) executeTerminating(tx sip.ServerTx, p *SSProfile, served string) {
	req := tx.Request()

	if _, on := p.ActiveService(BAIC); on {
		a.mExec.Inc()
		resp := sip.BuildResponse(req, 603)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}
	// ACR — Anonymous Communication Rejection (TS 24.611 §4.5.2.7):
	// when active, a caller who withheld their identity (Privacy: id,
	// or an anonymous P-Asserted-Identity) is rejected with 433
	// Anonymity Disallowed (RFC 5079).
	if _, on := p.ActiveService(ACR); on {
		priv := strings.ToLower(req.GetHeader(sip.HdrPrivacy))
		pai := strings.ToLower(req.GetHeader(sip.HdrPAssertedIdentity))
		if strings.Contains(priv, "id") || strings.Contains(priv, "user") ||
			pai == "" || strings.Contains(pai, "anonymous") {
			a.mExec.Inc()
			resp := sip.BuildResponse(req, 433)
			resp.Reason = "Anonymity Disallowed"
			sip.ToTag(resp)
			tx.Respond(resp)
			return
		}
	}
	// CDIV CFU (TS 24.604 §4.5.2.6): unconditional diversion.
	if cfg, on := p.ActiveService(CFU); on && req.Method == "INVITE" {
		a.mExec.Inc()
		a.divert(tx, served, cfg.ForwardingTarget, "unconditional")
		return
	}

	// CFB (busy) and CFNRy (no reply) both watch the terminating
	// continuation's winning final and, on their trigger condition,
	// redirect the caller to the forwarding target (§4.5.2.6). Mutating
	// the winning final into a NEW leg is not possible post-fork, so
	// this profile signals the target in a 302 the caller's UA recurses
	// on (TS 24.604 Annex A flow B — UE-assisted; a B2BUA TAS would
	// originate the leg itself). Handled together so both conditions
	// are covered when both services are active.
	cfbCfg, cfbOn := p.ActiveService(CFB)
	cfnryCfg, cfnryOn := p.ActiveService(CFNRy)
	if (cfbOn || cfnryOn) && req.Method == "INVITE" {
		a.forwardBack(tx, nil, func(resp *sip.SipResponse) {
			switch {
			case cfbOn && resp.StatusCode == 486:
				a.redirectFinal(resp, served, cfbCfg.ForwardingTarget, "CFB", "busy")
			case cfnryOn && isNoReply(resp.StatusCode):
				a.redirectFinal(resp, served, cfnryCfg.ForwardingTarget, "CFNRy", "no-reply")
			}
		})
		return
	}

	extra := map[string]*string{}
	if _, on := p.ActiveService(CW); on {
		a.mExec.Inc()
		// TS 24.615 §4.5.2.1: communication-waiting indication toward
		// the terminating UE.
		ai := "<urn:alert:service:call-waiting>"
		extra["Alert-Info"] = &ai
	}
	var onFinal func(*sip.SipResponse)
	if _, on := p.ActiveService(TIR); on {
		onFinal = func(resp *sip.SipResponse) {
			a.mExec.Inc()
			// TS 24.608 §4.5.2.3: withhold connected-line identity.
			for k := range resp.Headers {
				if strings.EqualFold(k, sip.HdrPAssertedIdentity) {
					delete(resp.Headers, k)
				}
			}
		}
	}
	a.forwardBack(tx, extra, onFinal)
}

// isNoReply reports whether a final response counts as a CFNRy "no
// reply" condition: the terminating side never answered — a timed-out
// transaction (proxy-synthesized 408), 480 Temporarily Unavailable, or
// a 487 from a give-up CANCEL.
func isNoReply(code int) bool { return code == 408 || code == 480 || code == 487 }

// redirectFinal rewrites the winning final into a 302 toward target
// (the UE-assisted CDIV flavour), used by CFB/CFNRy.
func (a *App) redirectFinal(resp *sip.SipResponse, served, target, svc, reason string) {
	a.mExec.Inc()
	log.Infof("%s: %s %s → diverting to %s", svc, logger.Redact(served), reason, logger.Redact(target))
	resp.StatusCode = 302
	resp.Reason = sip.StatusText(302)
	resp.SetHeader(sip.HdrContact, "<"+target+">")
}

// diversionDepth counts prior diversions from the History-Info chain
// (RFC 7044): each retargeting appends an hi-entry, so the number of
// entries is the CDIV hop count seen so far.
func diversionDepth(req *sip.SipRequest) int {
	n := 0
	for _, h := range req.GetHeaderValues("History-Info") {
		for _, e := range strings.Split(h, ",") {
			if strings.TrimSpace(e) != "" {
				n++
			}
		}
	}
	return n
}

// appendHistoryInfo extends the incoming History-Info chain with the
// served→target retargeting entry (RFC 7044; the ;rc marks a
// retargeting cause), preserving prior entries for loop visibility.
func appendHistoryInfo(req *sip.SipRequest, served, target string) string {
	existing := strings.Join(req.GetHeaderValues("History-Info"), ", ")
	idx := diversionDepth(req) + 1
	entry := fmt.Sprintf("<%s>;index=%d, <%s>;index=%d.1;rc", served, idx, target, idx)
	if existing != "" {
		return existing + ", " + entry
	}
	return entry
}

// divert retargets the request and sends it back as a NEW
// originating leg from the diverting user (TS 24.604 §4.5.2.6.2).
func (a *App) divert(tx sip.ServerTx, served, target, reason string) {
	req := tx.Request()
	// TS 24.604 §4.5.2.6 forwarding-loop protection: cap the CDIV hop
	// count. At the limit the diversion is not executed — reject the
	// session rather than extend a loop.
	max := a.cfg.MaxDiversions
	if max <= 0 {
		max = 5
	}
	if diversionDepth(req) >= max {
		a.mExec.Inc()
		resp := sip.BuildResponse(req, 480)
		resp.Reason = "Diversion Limit Exceeded"
		sip.ToTag(resp)
		tx.Respond(resp)
		log.Warnf("CDIV loop protection: %s depth %d ≥ max %d — diversion refused",
			logger.Redact(served), diversionDepth(req), max)
		return
	}
	routes := req.GetHeaderValues(sip.HdrRoute)
	if len(routes) == 0 {
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	// The remaining top Route is the S-CSCF ODI entry. Replace it
	// with the plain ;orig route so the S-CSCF runs ORIGINATING
	// processing for the diverted-to leg (ENUM/BGCF for tel
	// targets included).
	odiRoute, err := sip.ParseAddress(routes[0])
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	scscfURI := odiRoute.URI
	scscfURI.Params = map[string]string{"lr": "", "orig": ""}
	newRoute := "<" + scscfURI.String() + ">"

	// Diversion context: History-Info (RFC 7044 flavour, accumulated
	// across the chain for loop visibility) + legacy Diversion.
	hist := appendHistoryInfo(req, served, target)
	div := fmt.Sprintf("<%s>;reason=%s", served, reason)

	log.Infof("CDIV %s: %s → %s", reason, logger.Redact(served), logger.Redact(target))
	a.ep.Forward(tx, []sip.Target{{RequestURI: target}}, sip.ForwardOpts{
		ExtraHeaders: map[string]*string{
			sip.HdrRoute:       &newRoute,
			"History-Info":     &hist,
			"Diversion":        &div,
			sip.HdrPServedUser: nil, // the S-CSCF re-asserts for the new leg
		},
	})
}

// forwardBack continues the ISC chain (the remaining Route is the
// S-CSCF's ODI entry).
func (a *App) forwardBack(tx sip.ServerTx, extra map[string]*string, onFinal func(*sip.SipResponse)) {
	a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{
		ExtraHeaders: extra,
		OnFinal:      onFinal,
	})
}

func (a *App) isInternational(ruri string) bool {
	uri, err := sip.ParseURI(ruri)
	if err != nil {
		return false
	}
	num := uri.User
	if !strings.HasPrefix(num, "+") {
		return false // no country context → domestic by policy
	}
	return !strings.HasPrefix(num, a.cfg.HomeCountryPrefix)
}

// servedUser extracts (impu, sescase) from P-Served-User (RFC 5502
// §4: ;sescase=orig|term;regstate=…).
func servedUser(req *sip.SipRequest) (string, string) {
	psu := req.GetHeader(sip.HdrPServedUser)
	if psu == "" {
		// Fallback: terminating for the Request-URI.
		return req.RequestURI, "term"
	}
	addr, err := sip.ParseAddress(psu)
	if err != nil {
		return req.RequestURI, "term"
	}
	sescase := addr.Params["sescase"]
	if sescase == "" {
		sescase = "term"
	}
	return addr.URI.String(), sescase
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
func (a *App) SS() *Store                      { return a.store }
