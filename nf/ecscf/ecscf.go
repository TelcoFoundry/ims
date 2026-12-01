// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package ecscf — Emergency CSCF.
//
// Spec anchors:
//   - TS 23.167 §6.2 (E-CSCF role) / §7.1 (emergency session
//     establishment) —
//     specs/3gpp/ims-voice/ts_123167v190101p__IMS-Emergency.pdf:
//     the P-CSCF detects an emergency session and routes it to an
//     E-CSCF, which selects a PSAP (with LRF assistance) and
//     forwards.
//   - TS 24.229 §5.11 E-CSCF procedures (loaded PDF).
//
// LRF: this profile's "location to routing" step is a static PSAP
// route table keyed by the service URN's subservice
// (urn:service:sos.police → its PSAP, bare sos → the default).
// A real LRF (lost/HELD dialog, TS 23.167 §6.5) is the recorded
// deferral in SPECS.md — the route-table interface is where it
// plugs in.
//
// The E-CSCF never rejects for lack of registration or identity —
// TS 23.167 §7.4: emergency sessions from UEs without credentials
// ("anonymous SOS") proceed.
package ecscf

import (
	"context"
	"fmt"
	"net"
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

var log = logger.Get("ims.ecscf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	// PSAPRoutes maps a service-URN subservice ("", "police",
	// "fire", …) to the PSAP's SIP URI. Env: ECSCF_PSAP_ROUTES
	// "=sip:psap@host,police=sip:police-psap@host".
	PSAPRoutes  map[string]string
	MNSEndpoint string
	StaticHosts string
	DNSServer   string
}

func ConfigFromEnv() Config {
	routes := map[string]string{}
	for k, v := range sip.ParseStaticHosts(config.String("ECSCF_PSAP_ROUTES", "")) {
		routes[k] = v
	}
	return Config{
		SIPHost:     config.String("ECSCF_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("ECSCF_SIP_PORT", 5069),
		ProbeAddr:   config.String("ECSCF_PROBE_ADDR", ":8091"),
		MetricsAddr: config.String("ECSCF_METRICS_ADDR", ":9101"),
		PSAPRoutes:  routes,
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
	}
}

type App struct {
	cfg  Config
	ep   *sip.Endpoint
	mgr  *lifecycle.Manager
	mEmg *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New()}
	reg := metrics.NewRegistry()
	a.mEmg = reg.Counter("ecscf_emergency_sessions_total", "emergency sessions routed")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.OnRequest = a.handle
	// 2xx ACK is end-to-end (RFC 3261 §13.2.2.4) — relay along the
	// Route set toward the PSAP.
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) { a.ep.ForwardStateless(req) }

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
		Endpoint: cfg.MNSEndpoint, ClassName: "ECSCFFunction",
		InstanceID: fmt.Sprintf("ecscf:%d", cfg.SIPPort),
	}, map[string]any{"sipHost": cfg.SIPHost, "sipPort": cfg.SIPPort}, healthReg))
	return a
}

func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	a.ep.PreprocessRoutes(req)

	if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
		if _, has := toAddr.Params["tag"]; has {
			a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{})
			return
		}
	}
	if req.Method == "CANCEL" {
		branch := ""
		if via := sip.TopVia(&req.SipMessage); via != "" {
			branch = extractBranchParam(via)
		}
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branch)
		return
	}
	if req.Method == "INVITE" {
		tx.Respond(sip.BuildResponse(req, 100))
	}

	// PSAP selection (TS 23.167 §7.1 step: E-CSCF determines the
	// PSAP; LRF plug-point — see package doc).
	sub := subservice(req.RequestURI)
	psap := a.cfg.PSAPRoutes[sub]
	if psap == "" {
		psap = a.cfg.PSAPRoutes[""]
	}
	if psap == "" {
		log.Errorf("no PSAP route for %q — emergency session failed", sub)
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	a.mEmg.Inc()
	log.Infof("emergency session (%s) → %s", sub, psap)
	a.ep.Forward(tx, []sip.Target{{RequestURI: psap}}, sip.ForwardOpts{
		RecordRoute: req.Method == "INVITE",
	})
}

// subservice extracts the urn:service:sos subservice ("" for bare
// sos or dialled emergency numbers).
func subservice(ruri string) string {
	if strings.HasPrefix(ruri, "urn:service:sos.") {
		return strings.TrimPrefix(ruri, "urn:service:sos.")
	}
	return ""
}

func extractBranchParam(via string) string {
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
