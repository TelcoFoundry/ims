// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF composition.
//
// Env (empty ⇒ shown default):
//
//	SCSCF_SIP_HOST     "127.0.0.1"   address peers reach us at (Via/Service-Route)
//	SCSCF_SIP_PORT     "5062"
//	SCSCF_PROBE_ADDR   ":8083"
//	SCSCF_METRICS_ADDR ":9093"
//	SCSCF_HSS_ADDR     "127.0.0.1:3868"  Diameter Cx peer
//	SCSCF_ICSCF_URI    "sip:127.0.0.1:5061;lr"
//	SCSCF_BGCF_URI     "sip:127.0.0.1:5064;lr"
//	IMS_HOME_DOMAIN    "ims.local"    realm + WWW-Authenticate realm
//	IMS_HOME_DOMAINS   ""             extra served domains, comma-sep
//	IMS_DNS_SERVER     ""             lab DNS/ENUM ("" = ENUM off)
//	IMS_ENUM_ZONE      "e164.arpa"
//	IMS_STATIC_HOSTS   ""             RFC 3263 static overrides
//	STATE_ENDPOINT     ""             "" = in-process memory store
//	SCSCF_MAX_EXPIRES  "3600s"
package scscf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/libs/nchf"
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

var log = logger.Get("ims.scscf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	HSSAddr     string
	ICSCFURI    string
	BGCFURI     string
	HomeDomain  string
	HomeDomains []string
	DNSServer   string
	ENUMZone    string
	StaticHosts string
	StateEnd    string
	MaxExpires  time.Duration
	// CHFEndpoint is the Nchf converged-charging base URL (the
	// BSS/OSS charging-mediation or a CHF). "" = charging disabled,
	// byte-identical pre-charging behaviour.
	CHFEndpoint string
	// MNSEndpoint is the BSS/OSS mns-northbound base URL for FaultMnS
	// alarms + ProvMnS MOI registration. "" = disabled.
	MNSEndpoint string
	// ReauthReregister restores full IMS-AKA on every re-REGISTER
	// (pre-C4 behaviour). Default false = TS 24.229 §5.4.1.4 skip.
	ReauthReregister bool
	// OverloadRPS caps admitted initial requests/second; 0 = no cap.
	OverloadRPS int
	// SessionMaxHours bounds a call's charging/session context when
	// no BYE arrives and the UA never refreshes (RFC 4028 backstop).
	SessionMaxHours int
	// MRFURI routes conference PSIs (sip:conf-*, conference-factory)
	// to the MRF (TS 24.147). "" = conference URIs route like any
	// other home-domain URI (→ 404 at the I-CSCF).
	MRFURI string
	// HSSAddrs is the sharded HSS peer set (SLF-lite, ceiling C2).
	// Empty = just HSSAddr.
	HSSAddrs []string
}

func ConfigFromEnv() Config {
	c := Config{
		SIPHost:          config.String("SCSCF_SIP_HOST", "127.0.0.1"),
		SIPPort:          config.Int("SCSCF_SIP_PORT", 5062),
		ProbeAddr:        config.String("SCSCF_PROBE_ADDR", ":8083"),
		MetricsAddr:      config.String("SCSCF_METRICS_ADDR", ":9093"),
		HSSAddr:          config.String("SCSCF_HSS_ADDR", "127.0.0.1:3868"),
		ICSCFURI:         config.String("SCSCF_ICSCF_URI", "sip:127.0.0.1:5061;lr"),
		BGCFURI:          config.String("SCSCF_BGCF_URI", "sip:127.0.0.1:5064;lr"),
		HomeDomain:       config.String("IMS_HOME_DOMAIN", "ims.local"),
		DNSServer:        config.String("IMS_DNS_SERVER", ""),
		ENUMZone:         config.String("IMS_ENUM_ZONE", "e164.arpa"),
		StaticHosts:      config.String("IMS_STATIC_HOSTS", ""),
		StateEnd:         config.String("STATE_ENDPOINT", ""),
		MaxExpires:       config.Duration("SCSCF_MAX_EXPIRES", 3600*time.Second),
		CHFEndpoint:      config.String("SCSCF_CHF_ENDPOINT", ""),
		MNSEndpoint:      config.String("MNS_ENDPOINT", ""),
		ReauthReregister: config.Bool("SCSCF_REAUTH_REREGISTER", false),
		OverloadRPS:      config.Int("SCSCF_OVERLOAD_RPS", 0),
		SessionMaxHours:  config.Int("SCSCF_SESSION_MAX_HOURS", 24),
		MRFURI:           config.String("SCSCF_MRF_URI", ""),
	}
	c.HSSAddrs = splitCSV(config.String("SCSCF_HSS_ADDRS", ""))
	c.HomeDomains = append([]string{c.HomeDomain, c.SIPHost}, splitCSV(config.String("IMS_HOME_DOMAINS", ""))...)
	return c
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type appMetrics struct {
	registrations *metrics.Counter
	challenges    *metrics.Counter
	sessions      *metrics.Counter
}

type App struct {
	cfg    Config
	ep     *sip.Endpoint
	st     state.Store
	cx     *diameter.CxPool
	chf    *nchf.Client
	events *sip.EventServer
	mgr    *lifecycle.Manager
	m      appMetrics
	node   diameter.Node
}

func New(cfg Config) *App {
	a := &App{
		cfg: cfg,
		st:  state.Open(cfg.StateEnd),
		mgr: lifecycle.New(),
		node: diameter.Node{
			OriginHost:  fmt.Sprintf("scscf.%s", cfg.HomeDomain),
			OriginRealm: cfg.HomeDomain,
			AuthApps:    []uint32{diameter.AppCx},
		},
	}

	reg := metrics.NewRegistry()
	a.m = appMetrics{
		registrations: reg.Counter("scscf_registrations_total", "successful registrations"),
		challenges:    reg.Counter("scscf_challenges_total", "401 challenges issued"),
		sessions:      reg.Counter("scscf_sessions_total", "initial requests routed"),
	}

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true // RFC 3261 §18.1.1 oversize path
	a.ep.OverloadRPS = cfg.OverloadRPS
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.initEvents()
	a.ep.OnRequest = func(tx sip.ServerTx) {
		switch tx.Request().Method {
		case "REGISTER":
			a.handleRegister(tx)
		case "SUBSCRIBE":
			// Only the reg package terminates HERE (TS 24.229
			// §5.4.2.1); other packages (conference, presence) are
			// somebody else's — proxy them like any session.
			ev := strings.TrimSpace(strings.SplitN(tx.Request().GetHeader(sip.HdrEvent), ";", 2)[0])
			if ev == "reg" {
				a.events.HandleSubscribe(tx)
				return
			}
			a.handleSession(tx)
		default:
			a.handleSession(tx)
		}
	}
	// ACK for 2xx is end-to-end (RFC 3261 §17.1.1.1): forward it
	// statelessly along its Route set.
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) {
		a.ep.ForwardStateless(req)
	}

	healthReg := health.NewRegistry()
	healthReg.Register("state", a.touchStore)
	healthReg.Register("hss-peer", func() error {
		if a.cx == nil || !a.cx.Open() {
			return fmt.Errorf("no open Cx peer")
		}
		return nil
	})

	a.mgr.Register(lifecycle.Func{
		CompName: "cx-peers",
		StartFunc: func(context.Context) error {
			// SLF-lite HSS shard set (TS 29.228 §8 — CxPool doc).
			// Single address ⇒ identical to the pre-pool behaviour.
			// The push handler serves HSS-initiated RTR/PPR arriving
			// over any of these connections (cxpush.go).
			addrs := cfg.HSSAddrs
			if len(addrs) == 0 {
				addrs = []string{cfg.HSSAddr}
			}
			a.cx = diameter.NewCxPool(addrs, a.node, cfg.HomeDomain, a.cxPushHandler)
			// Wait briefly for CER/CEA so the first REGISTER doesn't
			// race the handshake; keep booting either way — /readyz
			// gates traffic, and the peers reconnect forever.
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
	// Subscription expiry + interim-charging sweeps (regevent.go,
	// charging.go). One ticker, 15s lab cadence — the production
	// substrate is the timer wheel.
	sweepStop := make(chan struct{})
	a.mgr.Register(lifecycle.Func{
		CompName: "sweeper",
		StartFunc: func(context.Context) error {
			go func() {
				t := time.NewTicker(15 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-sweepStop:
						return
					case <-t.C:
						a.events.SweepExpired()
						a.sweepCharging()
						a.sweepDeregistrations()
					}
				}
			}()
			return nil
		},
		StopFunc: func(context.Context) error { close(sweepStop); return nil },
	})

	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, a.probeMux(healthReg)))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))

	// CTF toward the CHF/charging-mediation (charging.go). Disabled
	// client when the endpoint is unset — call sites need no guard.
	a.chf = nchf.New(cfg.CHFEndpoint, "scscf."+cfg.HomeDomain)

	// BSS/OSS management plane: MOI registration + alarm watcher.
	// Registered LAST so every health check above is already in the
	// registry when the watcher takes its first sweep.
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   cfg.MNSEndpoint,
		ClassName:  "SCSCFFunction",
		InstanceID: fmt.Sprintf("scscf.%s:%d", cfg.HomeDomain, cfg.SIPPort),
	}, map[string]any{
		"sipHost":    cfg.SIPHost,
		"sipPort":    cfg.SIPPort,
		"homeDomain": cfg.HomeDomain,
		"hssAddr":    cfg.HSSAddr,
		"icscfUri":   cfg.ICSCFURI,
		"bgcfUri":    cfg.BGCFURI,
		"chfUri":     cfg.CHFEndpoint,
	}, healthReg))
	return a
}

func (a *App) probeMux(healthReg *health.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	return mux
}

// serverName is the Server-Name AVP value the HSS stores for us —
// the CLUSTER URI, identical across replicas (TS 29.228 §6.1.3:
// Server-Name identifies the S-CSCF, not the pod).
func (a *App) serverName() string { return fmt.Sprintf("sip:%s:%d", a.cfg.SIPHost, a.cfg.SIPPort) }

func (a *App) selfURI() string { return fmt.Sprintf("sip:%s:%d;lr", a.cfg.SIPHost, a.cfg.SIPPort) }

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }

// Endpoint exposes the SIP endpoint (e2e tests discover the port).
func (a *App) Endpoint() *sip.Endpoint { return a.ep }
