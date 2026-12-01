// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// I-CSCF composition + request routing.
//
// Env (empty ⇒ shown default):
//
//	ICSCF_SIP_HOST     "127.0.0.1"
//	ICSCF_SIP_PORT     "5061"
//	ICSCF_PROBE_ADDR   ":8082"
//	ICSCF_METRICS_ADDR ":9092"
//	ICSCF_HSS_ADDR     "127.0.0.1:3868"
//	ICSCF_SCSCF_SET    "sip:127.0.0.1:5062"  comma-sep S-CSCF pool
//	IMS_HOME_DOMAIN    "ims.local"
//	IMS_STATIC_HOSTS   ""   IMS_DNS_SERVER ""   STATE_ENDPOINT n/a
package icscf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/membership"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.icscf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	HSSAddr     string
	SCSCFSet    []string
	HomeDomain  string
	StaticHosts string
	DNSServer   string
	MNSEndpoint string   // BSS/OSS mns-northbound; "" = disabled
	HSSAddrs    []string // SLF-lite shard set; empty = just HSSAddr
}

func ConfigFromEnv() Config {
	set := []string{}
	for _, s := range strings.Split(config.String("ICSCF_SCSCF_SET", "sip:127.0.0.1:5062"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			set = append(set, s)
		}
	}
	c := Config{
		SIPHost:     config.String("ICSCF_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("ICSCF_SIP_PORT", 5061),
		ProbeAddr:   config.String("ICSCF_PROBE_ADDR", ":8082"),
		MetricsAddr: config.String("ICSCF_METRICS_ADDR", ":9092"),
		HSSAddr:     config.String("ICSCF_HSS_ADDR", "127.0.0.1:3868"),
		SCSCFSet:    set,
		HomeDomain:  config.String("IMS_HOME_DOMAIN", "ims.local"),
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
	}
	for _, s := range strings.Split(config.String("ICSCF_HSS_ADDRS", ""), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.HSSAddrs = append(c.HSSAddrs, s)
		}
	}
	return c
}

type App struct {
	cfg  Config
	ep   *sip.Endpoint
	cx   *diameter.CxPool
	mgr  *lifecycle.Manager
	node diameter.Node

	mUAR *metrics.Counter
	mLIR *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{
		cfg: cfg,
		mgr: lifecycle.New(),
		node: diameter.Node{
			OriginHost:  fmt.Sprintf("icscf.%s", cfg.HomeDomain),
			OriginRealm: cfg.HomeDomain,
			AuthApps:    []uint32{diameter.AppCx},
		},
	}
	reg := metrics.NewRegistry()
	a.mUAR = reg.Counter("icscf_uar_total", "UAR queries")
	a.mLIR = reg.Counter("icscf_lir_total", "LIR queries")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.OnRequest = a.handleRequest
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) { a.ep.ForwardStateless(req) }

	healthReg := health.NewRegistry()
	healthReg.Register("hss-peer", func() error {
		if a.cx == nil || !a.cx.Open() {
			return fmt.Errorf("no open Cx peer")
		}
		return nil
	})

	a.mgr.Register(lifecycle.Func{
		CompName: "cx-peers",
		StartFunc: func(context.Context) error {
			addrs := cfg.HSSAddrs
			if len(addrs) == 0 {
				addrs = []string{cfg.HSSAddr}
			}
			a.cx = diameter.NewCxPool(addrs, a.node, cfg.HomeDomain, nil)
			for i := 0; i < 40 && !a.cx.Open(); i++ {
				time.Sleep(50 * time.Millisecond)
			}
			return nil
		},
		StopFunc: func(context.Context) error {
			if a.cx != nil {
				a.cx.Close()
			}
			return nil
		},
	})
	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))

	// BSS/OSS management plane (platform/mns): no-op when unset.
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   cfg.MNSEndpoint,
		ClassName:  "ICSCFFunction",
		InstanceID: fmt.Sprintf("icscf.%s:%d", cfg.HomeDomain, cfg.SIPPort),
	}, map[string]any{
		"sipHost":  cfg.SIPHost,
		"sipPort":  cfg.SIPPort,
		"hssAddr":  cfg.HSSAddr,
		"scscfSet": strings.Join(cfg.SCSCFSet, ","),
	}, healthReg))
	return a
}

// handleRequest — TS 24.229 §5.3.1 (REGISTER) / §5.3.2 (other).
func (a *App) handleRequest(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	a.ep.PreprocessRoutes(req)

	switch req.Method {
	case "REGISTER":
		a.routeRegister(tx)
	case "CANCEL":
		branch := topBranch(req)
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branch)
	default:
		if req.Method == "INVITE" {
			tx.Respond(sip.BuildResponse(req, 100))
		}
		a.routeInitial(tx)
	}
}

// routeRegister — TS 24.229 §5.3.1.2: UAR, then forward the REGISTER
// to the selected S-CSCF.
func (a *App) routeRegister(tx sip.ServerTx) {
	req := tx.Request()
	a.mUAR.Inc()

	toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo))
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	impu := toAddr.URI.String()
	auth := sip.ParseAuthorization(req.GetHeader(sip.HdrAuthorization))
	impi := auth["username"]
	if impi == "" {
		impi = toAddr.URI.User + "@" + toAddr.URI.Host
	}
	visited := req.GetHeader(sip.HdrPVisitedNetworkID)
	if visited == "" {
		visited = a.cfg.HomeDomain
	}
	authType := uint32(diameter.UATRegistration)
	if isDeregister(req) {
		authType = diameter.UATDeRegistration
	}

	uaa, err := a.cx.UAR(context.Background(), diameter.UAR{
		IMPI: impi, IMPU: impu, VisitedNetwork: visited, AuthType: authType,
	})
	if err != nil {
		log.Errorf("UAR: %v", err)
		tx.Respond(sip.BuildResponse(req, 504))
		return
	}
	switch uaa.Result {
	// Note: DIAMETER_FIRST_REGISTRATION (2001) shares its value with
	// DIAMETER_SUCCESS — one case covers both (TS 29.229 §6.2).
	case diameter.ResultSuccess,
		diameter.ExpSubsequentRegistration, diameter.ExpServerSelection:
		// authorized
	case diameter.ExpErrorUserUnknown, diameter.ExpErrorIdentitiesDontMatch:
		// TS 24.229 §5.3.1.2: user unknown → 403 (the UE's IMPI/IMPU
		// pair is not provisioned — a 404 would invite retry storms).
		tx.Respond(sip.BuildResponse(req, 403))
		return
	case diameter.ExpErrorRoamingNotAllowed:
		tx.Respond(sip.BuildResponse(req, 403))
		return
	default:
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}

	scscf := uaa.ServerName
	if scscf == "" {
		// HSS left the choice to us (§6.1.2 capabilities case):
		// HRW over the configured set keyed by IMPI — deterministic
		// across every I-CSCF replica.
		scscf = membership.Owner(a.cfg.SCSCFSet, impi)
	}
	if scscf == "" {
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	log.Infof("REGISTER %s → %s", logger.Redact(impu), scscf)
	a.ep.Forward(tx, []sip.Target{{NextHop: scscf}}, sip.ForwardOpts{})
}

// routeInitial — TS 24.229 §5.3.2.1: LIR, forward to the serving
// S-CSCF.
func (a *App) routeInitial(tx sip.ServerTx) {
	req := tx.Request()
	a.mLIR.Inc()

	uri, err := sip.ParseURI(req.RequestURI)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	uri.Params = map[string]string{}
	impu := uri.String()

	lia, err := a.cx.LIR(context.Background(), diameter.LIR{IMPU: impu})
	if err != nil {
		log.Errorf("LIR: %v", err)
		tx.Respond(sip.BuildResponse(req, 504))
		return
	}
	switch lia.Result {
	case diameter.ResultSuccess:
	case diameter.ExpUnregisteredService:
		// TS 29.228 §6.1.6 unregistered-state services: WE pick the
		// S-CSCF (HRW keyed by IMPU — every replica agrees) and it
		// fetches the profile with SAR UNREGISTERED_USER.
		scscf := membership.Owner(a.cfg.SCSCFSet, impu)
		if scscf == "" {
			tx.Respond(sip.BuildResponse(req, 500))
			return
		}
		log.Infof("%s %s → %s (unregistered services)", req.Method, logger.Redact(impu), scscf)
		a.ep.Forward(tx, []sip.Target{{NextHop: scscf}}, sip.ForwardOpts{})
		return
	case diameter.ExpErrorIdentityNotRegistered:
		tx.Respond(sip.BuildResponse(req, 480))
		return
	case diameter.ExpErrorUserUnknown:
		tx.Respond(sip.BuildResponse(req, 404))
		return
	default:
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	log.Infof("%s %s → %s", req.Method, logger.Redact(impu), lia.ServerName)
	a.ep.Forward(tx, []sip.Target{{NextHop: lia.ServerName}}, sip.ForwardOpts{})
}

func isDeregister(req *sip.SipRequest) bool {
	if e := req.GetHeader(sip.HdrExpires); e == "0" {
		return true
	}
	if c := req.GetHeader(sip.HdrContact); c != "" {
		if addr, err := sip.ParseAddress(c); err == nil && addr.Params["expires"] == "0" {
			return true
		}
	}
	return false
}

func topBranch(req *sip.SipRequest) string {
	via := sip.TopVia(&req.SipMessage)
	for _, part := range strings.Split(via, ";") {
		if strings.HasPrefix(strings.TrimSpace(part), "branch=") {
			return strings.TrimSpace(part)[len("branch="):]
		}
	}
	return ""
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
