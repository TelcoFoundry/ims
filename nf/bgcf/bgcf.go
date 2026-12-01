// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package bgcf — Breakout Gateway Control Function.
//
// The BGCF selects where a session leaves the IMS toward the CS
// domain / PSTN (TS 23.228 §5.10 "Interworking with PSTN"; procedures
// TS 24.229 §5.6): either an MGCF in this network, or (when the
// breakout should happen elsewhere) the BGCF of another network.
//
// Selection input in this profile is a longest-prefix table over the
// E.164 number in the Request-URI:
//
//	BGCF_ROUTES  "+1=sip:mgcf-us…,+49=sip:mgcf-de…,*=sip:mgcf…"
//
// A '*' key is the default route. No table match and no default ⇒
// 404 with a Reason of "no breakout route" — a misrouted call must
// fail loudly at the routing element, not time out at a gateway.
//
// The BGCF holds no session state and does not Record-Route
// (TS 24.229 §5.6.1: it need not remain in the path); replicas are
// fungible.
package bgcf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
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

var log = logger.Get("ims.bgcf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	Routes      map[string]string // prefix ("+1", "*") → next-hop URI
	StaticHosts string
	DNSServer   string
	MNSEndpoint string // BSS/OSS mns-northbound; "" = disabled
}

func ConfigFromEnv() Config {
	routes := map[string]string{}
	for _, pair := range strings.Split(config.String("BGCF_ROUTES", "*=sip:127.0.0.1:5065"), ",") {
		pair = strings.TrimSpace(pair)
		if eq := strings.Index(pair, "="); eq > 0 {
			routes[pair[:eq]] = pair[eq+1:]
		}
	}
	return Config{
		SIPHost:     config.String("BGCF_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("BGCF_SIP_PORT", 5064),
		ProbeAddr:   config.String("BGCF_PROBE_ADDR", ":8085"),
		MetricsAddr: config.String("BGCF_METRICS_ADDR", ":9095"),
		Routes:      routes,
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
	}
}

type App struct {
	cfg      Config
	ep       *sip.Endpoint
	mgr      *lifecycle.Manager
	prefixes []string // longest-first
	mRouted  *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New()}
	for p := range cfg.Routes {
		if p != "*" {
			a.prefixes = append(a.prefixes, p)
		}
	}
	sort.Slice(a.prefixes, func(i, j int) bool { return len(a.prefixes[i]) > len(a.prefixes[j]) })

	reg := metrics.NewRegistry()
	a.mRouted = reg.Counter("bgcf_routed_total", "sessions routed to breakout")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Resolver = &sip.Resolver{Static: sip.ParseStaticHosts(cfg.StaticHosts), DNSServer: cfg.DNSServer}
	a.ep.OnRequest = a.handle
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

	// BSS/OSS management plane (platform/mns): no-op when unset.
	routes := make(map[string]string, len(cfg.Routes))
	for k, v := range cfg.Routes {
		routes[k] = v
	}
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   cfg.MNSEndpoint,
		ClassName:  "BGCFFunction",
		InstanceID: fmt.Sprintf("bgcf:%d", cfg.SIPPort),
	}, map[string]any{
		"sipHost": cfg.SIPHost,
		"sipPort": cfg.SIPPort,
		"routes":  routes,
	}, healthReg))
	return a
}

func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	a.ep.PreprocessRoutes(req)

	if req.Method == "CANCEL" {
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branchOf(req))
		return
	}
	if req.Method == "INVITE" {
		tx.Respond(sip.BuildResponse(req, 100))
	}

	number := numberOf(req.RequestURI)
	next := ""
	for _, p := range a.prefixes {
		if strings.HasPrefix(number, p) {
			next = a.cfg.Routes[p]
			break
		}
	}
	if next == "" {
		next = a.cfg.Routes["*"]
	}
	if next == "" {
		log.Warnf("no breakout route for %s", logger.Redact(number))
		resp := sip.BuildResponse(req, 404)
		resp.SetHeader(sip.HdrReasonHdr, `SIP;cause=404;text="no breakout route"`)
		tx.Respond(resp)
		return
	}
	a.mRouted.Inc()
	log.Infof("breakout %s → %s", logger.Redact(number), next)
	a.ep.Forward(tx, []sip.Target{{NextHop: next}}, sip.ForwardOpts{})
}

// numberOf extracts the ROUTING number from a tel: or sip: URI.
// Number portability (RFC 4694, UNLOADED — SPECS.md): when the ENUM/
// NP lookup attached ;rn= (routing number of the recipient network),
// breakout selection MUST use it instead of the dialled number —
// that is the entire point of the parameter.
func numberOf(ruri string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return ""
	}
	if rn, ok := u.Params["rn"]; ok && rn != "" {
		return rn
	}
	// tel URIs carry ;rn as a URI param; a sip: user part may carry
	// it embedded ("+14085551234;rn=+1555..."), split it out.
	if i := strings.Index(u.User, ";"); i >= 0 {
		rest := u.User[i+1:]
		for _, p := range strings.Split(rest, ";") {
			if strings.HasPrefix(p, "rn=") {
				return strings.TrimPrefix(p, "rn=")
			}
		}
		return u.User[:i]
	}
	return u.User
}

func branchOf(req *sip.SipRequest) string {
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
