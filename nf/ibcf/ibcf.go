// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package ibcf — Interconnection Border Control Function (NNI edge).
//
// Spec anchors:
//   - TS 23.228 §4.14/§5.19 IBCF role (loaded PDF).
//   - TS 24.229 §5.10 IBCF procedures (loaded PDF): screening of
//     SIP signalling at the II-NNI, trust-domain enforcement.
//   - TS 29.165 (UNLOADED): the II-NNI profile — the header
//     screening table below is its Annex-A-shaped subset.
//
// Direction model: RURI in a home domain ⇒ INGRESS (peer → us,
// route to the I-CSCF); anything else ⇒ EGRESS (us → the peer's
// next hop).
//
// Screening:
//
//	EGRESS  strip the intra-operator P-headers that must never
//	        cross the NNI: P-Charging-Vector, P-Charging-Function-
//	        Addresses, P-Served-User, P-Access-Network-Info, and
//	        Security-* (TS 24.229 §5.10.3); P-Asserted-Identity is
//	        KEPT only toward trusted peers (RFC 3325 Spec(T)),
//	        stripped otherwise (with Privacy honoured either way).
//	INGRESS strip P-Asserted-Identity/P-Served-User claims from
//	        untrusted sources (identity must be asserted inside OUR
//	        trust domain), plus any P-Charging-* a peer injected.
//	BOTH    method allowlist — anything else answers 405.
//
// THIG (topology hiding, TS 24.229 §5.10.4): with IBCF_THIG_SECRET
// set, the internal Record-Route chain is encrypted into a single
// token entry toward the peer (thig=…;tokenized-by=…) and restored on
// in-dialog requests (Route) and on responses (Record-Route), so the
// peer never sees internal CSCF identities while routing still works.
// Residual (SPECS.md): initial-transaction Via hiding and ingress-
// direction (peer→core) topology hiding need the same treatment on the
// other leg; the transform (libs/sip/thig.go) is direction-agnostic.
package ibcf

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.ibcf")

// allowedMethods is the II-NNI method profile.
var allowedMethods = map[string]bool{
	"INVITE": true, "ACK": true, "BYE": true, "CANCEL": true,
	"UPDATE": true, "PRACK": true, "OPTIONS": true, "MESSAGE": true,
	"SUBSCRIBE": true, "NOTIFY": true, "REFER": true,
}

// egressStrip: never cross the NNI outbound.
var egressStrip = []string{
	sip.HdrPChargingVector, sip.HdrPChargingFunctionAddr,
	sip.HdrPServedUser, sip.HdrPAccessNetworkInfo,
	sip.HdrSecurityClient, sip.HdrSecurityServer, sip.HdrSecurityVerify,
}

// ingressStrip: intra-operator P-headers never accepted from outside
// (a peer must not inject our charging / served-user / access-network
// context, nor a sec-agree the access edge owns) — TS 24.229 §5.10.3.
var ingressStrip = []string{
	sip.HdrPChargingVector, sip.HdrPChargingFunctionAddr,
	sip.HdrPServedUser, sip.HdrPAccessNetworkInfo,
	sip.HdrSecurityClient, sip.HdrSecurityServer, sip.HdrSecurityVerify,
}

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	// HomeDomains decide direction (ingress vs egress).
	HomeDomains []string
	// ICSCFURI is the ingress next hop into our network.
	ICSCFURI string
	// PeerURI is the egress next hop (the peer network's IBCF).
	PeerURI string
	// TrustedPeer keeps P-Asserted-Identity on egress (Spec(T)).
	TrustedPeer bool
	// THIGSecret enables topology hiding (TS 24.229 §5.10.4): the
	// internal Record-Route chain is encrypted into a token toward the
	// peer and restored on the way back. "" = disabled.
	THIGSecret  string
	MNSEndpoint string
	StaticHosts string
	DNSServer   string
}

func ConfigFromEnv() Config {
	var domains []string
	for _, d := range strings.Split(config.String("IMS_HOME_DOMAINS", config.String("IMS_HOME_DOMAIN", "ims.local")), ",") {
		if d = strings.TrimSpace(d); d != "" {
			domains = append(domains, d)
		}
	}
	return Config{
		SIPHost:     config.String("IBCF_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("IBCF_SIP_PORT", 5070),
		ProbeAddr:   config.String("IBCF_PROBE_ADDR", ":8092"),
		MetricsAddr: config.String("IBCF_METRICS_ADDR", ":9102"),
		HomeDomains: domains,
		ICSCFURI:    config.String("IBCF_ICSCF_URI", "sip:127.0.0.1:5061;lr"),
		PeerURI:     config.String("IBCF_PEER_URI", ""),
		TrustedPeer: config.Bool("IBCF_TRUSTED_PEER", false),
		THIGSecret:  config.String("IBCF_THIG_SECRET", ""),
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
	}
}

type App struct {
	cfg      Config
	ep       *sip.Endpoint
	mgr      *lifecycle.Manager
	thig     *sip.THIG // nil = topology hiding disabled
	mIngress *metrics.Counter
	mEgress  *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New()}
	// THIG gateway identity = our SIP host:port (the only element the
	// peer should see); token entries are tagged tokenized-by=this.
	a.thig = sip.NewTHIG(cfg.THIGSecret, fmt.Sprintf("%s:%d", cfg.SIPHost, cfg.SIPPort))
	reg := metrics.NewRegistry()
	a.mIngress = reg.Counter("ibcf_ingress_requests_total", "NNI ingress requests")
	a.mEgress = reg.Counter("ibcf_egress_requests_total", "NNI egress requests")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.OnRequest = a.handle

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint: cfg.MNSEndpoint, ClassName: "IBCFFunction",
		InstanceID: fmt.Sprintf("ibcf:%d", cfg.SIPPort),
	}, map[string]any{"sipHost": cfg.SIPHost, "sipPort": cfg.SIPPort,
		"trustedPeer": cfg.TrustedPeer, "peerUri": cfg.PeerURI}, healthReg))
	return a
}

func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	// THIG: a request arriving from the peer carries our token in its
	// Route set — restore the internal entries before route processing.
	if a.thig != nil {
		a.thigRestore(&req.SipMessage, sip.HdrRoute)
	}
	a.ep.PreprocessRoutes(req)

	if req.Method == "CANCEL" {
		branch := branchOf(req)
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branch)
		return
	}
	if !allowedMethods[req.Method] {
		// II-NNI method screening.
		resp := sip.BuildResponse(req, 405)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	// In-dialog: screen and pass along the Route set.
	inDialog := false
	if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
		_, inDialog = toAddr.Params["tag"]
	}
	if req.Method == "INVITE" && !inDialog {
		tx.Respond(sip.BuildResponse(req, 100))
	}

	ingress := a.isHome(req.RequestURI)
	extra := map[string]*string{}
	if ingress {
		a.mIngress.Inc()
		for _, h := range ingressStrip {
			extra[h] = nil
		}
		// TS 24.229 §5.10.3 / RFC 3325 §5: a network-asserted
		// identity is only trustworthy inside OUR trust domain. From
		// an UNTRUSTED peer, strip any P-Asserted-Identity /
		// P-Preferred-Identity the peer injected — otherwise a peer
		// forges an identity into the core. A trusted interconnect
		// peer (Spec(T)) keeps its asserted identity.
		if !a.cfg.TrustedPeer {
			extra[sip.HdrPAssertedIdentity] = nil
			extra[sip.HdrPPreferredIdentity] = nil
		}
	} else {
		a.mEgress.Inc()
		for _, h := range egressStrip {
			extra[h] = nil
		}
		// RFC 3323/3325 §7: honour the user's privacy on egress even
		// toward a trusted peer — Privacy: id (or ;user) means the
		// asserted identity must NOT leave the trust domain.
		privacy := strings.ToLower(req.GetHeader(sip.HdrPrivacy))
		restricted := strings.Contains(privacy, "id") || strings.Contains(privacy, "header")
		if !a.cfg.TrustedPeer || restricted {
			extra[sip.HdrPAssertedIdentity] = nil
		}
	}

	var targets []sip.Target
	switch {
	case inDialog:
		targets = []sip.Target{{}}
	case ingress:
		targets = []sip.Target{{NextHop: a.cfg.ICSCFURI}}
	case a.cfg.PeerURI != "":
		targets = []sip.Target{{NextHop: a.cfg.PeerURI}}
	default:
		resp := sip.BuildResponse(req, 404)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}
	recordRoute := !inDialog && (req.Method == "INVITE" || req.Method == "SUBSCRIBE")
	opts := sip.ForwardOpts{RecordRoute: recordRoute, ExtraHeaders: extra}
	// THIG on egress: hide the internal Record-Route chain behind a
	// token and restore it on responses coming back (TS 24.229
	// §5.10.4). We manage Record-Route ourselves here, so Forward must
	// not add another entry.
	if a.thig != nil && !ingress && recordRoute {
		if a.thigTokenizeRR(req) {
			opts.RecordRoute = false
			opts.RewriteResponse = func(resp *sip.SipResponse) {
				a.thigRestore(&resp.SipMessage, sip.HdrRecordRoute)
			}
		}
	}
	a.ep.Forward(tx, targets, opts)
}

// thigTokenizeRR replaces the internal Record-Route chain with the
// IBCF's own entry plus one encrypted token entry (TS 24.229 §5.10.4).
// Toward the peer the route set becomes [IBCF, token]; the token is
// restored to the internal entries on the way back. Returns false when
// there is nothing to hide.
func (a *App) thigTokenizeRR(req *sip.SipRequest) bool {
	rrs := req.GetHeaderValues(sip.HdrRecordRoute)
	if len(rrs) == 0 {
		return false
	}
	token := a.thig.Encrypt(rrs)
	if token == "" {
		return false
	}
	self := fmt.Sprintf("sip:%s:%d;lr", a.cfg.SIPHost, a.cfg.SIPPort)
	req.SetHeader(sip.HdrRecordRoute, "<"+self+">")
	req.AddHeader(sip.HdrRecordRoute,
		fmt.Sprintf("<%s;tokenized-by=%s;thig=%s>", self, a.thig.Host(), token), false)
	return true
}

// thigRestore finds a tokenized entry in the named header (Route on a
// request, Record-Route on a response) and splices the decrypted
// internal entries back in its place, restoring real routing for the
// internal side.
func (a *App) thigRestore(m *sip.SipMessage, name string) {
	vals := m.GetHeaderValues(name)
	for i, v := range vals {
		addr, err := sip.ParseAddress(v)
		if err != nil {
			continue
		}
		tok := addr.URI.Params["thig"]
		if tok == "" || addr.URI.Params["tokenized-by"] != a.thig.Host() {
			continue
		}
		restored, err := a.thig.Decrypt(tok)
		if err != nil {
			log.Warnf("THIG: token failed to decrypt (%v) — dropped", err)
			return
		}
		out := append(append([]string{}, vals[:i]...), restored...)
		out = append(out, vals[i+1:]...)
		m.SetHeader(name, out[0])
		for _, r := range out[1:] {
			m.AddHeader(name, r, false)
		}
		return
	}
}

func (a *App) isHome(ruri string) bool {
	uri, err := sip.ParseURI(ruri)
	if err != nil || uri.IsTel() {
		return false
	}
	for _, d := range a.cfg.HomeDomains {
		if strings.EqualFold(uri.Host, d) {
			return true
		}
	}
	return false
}

func branchOf(req *sip.SipRequest) string {
	via := sip.TopVia(&req.SipMessage)
	for _, p := range strings.Split(via, ";") {
		if strings.HasPrefix(strings.TrimSpace(p), "branch=") {
			return strings.TrimPrefix(strings.TrimSpace(p), "branch=")
		}
	}
	return ""
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
