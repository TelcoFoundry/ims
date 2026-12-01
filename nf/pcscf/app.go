// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P-CSCF composition.
//
// Env (empty ⇒ shown default):
//
//	PCSCF_SIP_HOST     "127.0.0.1"
//	PCSCF_SIP_PORT     "5060"
//	PCSCF_PROBE_ADDR   ":8084"
//	PCSCF_METRICS_ADDR ":9094"
//	PCSCF_ICSCF_URI    "sip:127.0.0.1:5061;lr"   home entry point
//	IMS_HOME_DOMAIN    "ims.local"
//	PCSCF_VISITED_NET  ""    P-Visited-Network-ID ("" = home domain)
//	PCSCF_SIPS_PORT    "0"   SIPS/TLS access edge (0 = off; e.g. 5061)
//	PCSCF_TLS_CERT     ""    PCSCF_TLS_KEY "" ("" = self-signed lab cert)
//	IMS_STATIC_HOSTS   ""   IMS_DNS_SERVER ""   STATE_ENDPOINT ""
package pcscf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/TelcoFoundry/ims/libs/npcf"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
	"github.com/TelcoFoundry/ims/platform/state"
	"github.com/TelcoFoundry/ims/platform/ves"
)

var log = logger.Get("ims.pcscf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	ICSCFURI    string
	HomeDomain  string
	VisitedNet  string
	StaticHosts string
	DNSServer   string
	StateEnd    string
	MNSEndpoint string // BSS/OSS mns-northbound; "" = disabled
	PCFEndpoint string // Npcf policy authorization; "" = disabled
	OverloadRPS int    // initial-request admission cap; 0 = off
	// ECSCFURI routes detected emergency sessions (TS 24.229
	// §5.2.10). "" = no emergency handling (pre-E-CSCF behaviour).
	ECSCFURI         string
	EmergencyNumbers []string // dialled digits treated as emergency
	// VESEndpoint: BSS/OSS event-management collector for
	// sipSignaling diagnostics. "" = disabled.
	VESEndpoint string
	// SIPSPort binds a SIPS (TLS) listener for the Gm access edge
	// (RFC 3261 §26.2.1). 0 = disabled. TLSCertFile/TLSKeyFile use a
	// real certificate; left empty a self-signed lab cert is minted.
	SIPSPort    int
	TLSCertFile string
	TLSKeyFile  string
}

func ConfigFromEnv() Config {
	c := Config{
		SIPHost:     config.String("PCSCF_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("PCSCF_SIP_PORT", 5060),
		ProbeAddr:   config.String("PCSCF_PROBE_ADDR", ":8084"),
		MetricsAddr: config.String("PCSCF_METRICS_ADDR", ":9094"),
		ICSCFURI:    config.String("PCSCF_ICSCF_URI", "sip:127.0.0.1:5061;lr"),
		HomeDomain:  config.String("IMS_HOME_DOMAIN", "ims.local"),
		VisitedNet:  config.String("PCSCF_VISITED_NET", ""),
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
		StateEnd:    config.String("STATE_ENDPOINT", ""),
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
		PCFEndpoint: config.String("PCSCF_PCF_ENDPOINT", ""),
		OverloadRPS: config.Int("PCSCF_OVERLOAD_RPS", 0),
		ECSCFURI:    config.String("PCSCF_ECSCF_URI", ""),
		VESEndpoint: config.String("PCSCF_VES_ENDPOINT", ""),
		SIPSPort:    config.Int("PCSCF_SIPS_PORT", 0),
		TLSCertFile: config.String("PCSCF_TLS_CERT", ""),
		TLSKeyFile:  config.String("PCSCF_TLS_KEY", ""),
	}
	for _, n := range strings.Split(config.String("PCSCF_EMERGENCY_NUMBERS", "112,911"), ",") {
		if n = strings.TrimSpace(n); n != "" {
			c.EmergencyNumbers = append(c.EmergencyNumbers, n)
		}
	}
	if c.VisitedNet == "" {
		c.VisitedNet = c.HomeDomain
	}
	return c
}

type App struct {
	cfg Config
	ep  *sip.Endpoint
	st  state.Store
	rx  *npcf.Client
	ves *ves.Emitter
	mgr *lifecycle.Manager

	mReg  *metrics.Counter
	mOrig *metrics.Counter
	mTerm *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, st: state.Open(cfg.StateEnd), mgr: lifecycle.New()}

	reg := metrics.NewRegistry()
	a.mReg = reg.Counter("pcscf_registers_total", "REGISTER requests relayed")
	a.mOrig = reg.Counter("pcscf_originating_total", "originating initial requests")
	a.mTerm = reg.Counter("pcscf_terminating_total", "terminating initial requests")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.Transport.EnableTCP = true // RFC 3261 §18.1.1 oversize path
	if cfg.SIPSPort > 0 {
		// Gm access edge: terminate UE SIPS here (RFC 3261 §26.2.1).
		a.ep.Transport.EnableTLS = true
		a.ep.Transport.TLSPort = cfg.SIPSPort
		a.ep.Transport.TLSCertFile = cfg.TLSCertFile
		a.ep.Transport.TLSKeyFile = cfg.TLSKeyFile
	}
	a.ep.OverloadRPS = cfg.OverloadRPS
	a.ep.OnRequest = a.handleRequest
	a.ep.OnStrayACK = func(req *sip.SipRequest, src *net.UDPAddr) { a.forwardStrayACK(req, src) }

	// AF role toward the PCF (media.go). Disabled when unset.
	a.rx = npcf.New(cfg.PCFEndpoint)
	// VES diagnostics toward the BSS/OSS spine. Disabled when unset.
	a.ves = ves.New(cfg.VESEndpoint, "pcscf."+cfg.HomeDomain)

	healthReg := health.NewRegistry()
	healthReg.Register("state", func() error {
		_, err := a.st.List(pcscfRealm, "reg", "\x00nonexistent")
		if err != nil && err != state.ErrNotFound {
			return err
		}
		return nil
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
		ClassName:  "PCSCFFunction",
		InstanceID: fmt.Sprintf("pcscf.%s:%d", cfg.HomeDomain, cfg.SIPPort),
	}, map[string]any{
		"sipHost":  cfg.SIPHost,
		"sipPort":  cfg.SIPPort,
		"icscfUri": cfg.ICSCFURI,
	}, healthReg))
	return a
}

func (a *App) handleRequest(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	switch req.Method {
	case "REGISTER":
		a.handleRegister(tx)
	case "NOTIFY":
		// reg-event NOTIFY from the S-CSCF (media.go); everything
		// else falls through to normal session admission.
		if strings.HasPrefix(strings.TrimSpace(req.GetHeader(sip.HdrEvent)), "reg") {
			a.handleRegNotify(tx)
			return
		}
		a.handleSession(tx)
	case "CANCEL":
		branch := topBranch(req)
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branch)
	default:
		if req.Method == "INVITE" {
			tx.Respond(sip.BuildResponse(req, 100))
		}
		a.handleSession(tx)
	}
}

func topBranch(req *sip.SipRequest) string {
	via := sip.TopVia(&req.SipMessage)
	if b := indexParam(via, "branch"); b != "" {
		return b
	}
	return ""
}

func indexParam(s, name string) string {
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] != ';' {
			i++
		}
		part := s[:i]
		if len(part) > len(name)+1 && part[:len(name)+1] == name+"=" {
			return part[len(name)+1:]
		}
		if i == len(s) {
			break
		}
		s = s[i+1:]
	}
	return ""
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
