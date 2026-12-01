// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package presence — Presence Server AS (the OMA/3GPP presence
// enabler's SIP core, reduced to the IETF substrate).
//
// Spec anchors (all UNLOADED — SPECS.md):
//   - RFC 3903 PUBLISH: presentities publish pidf+xml event state;
//     SIP-ETag / SIP-If-Match refresh semantics (§4.4).
//   - RFC 3856 presence event package over the RFC 6665 framework
//     (libs/sip/events.go).
//   - RFC 3863 pidf+xml — stored and served verbatim; the server
//     never rewrites a presence document.
//
// Reached over ISC via iFC (PUBLISH originating / SUBSCRIBE
// terminating). Documents persist in the state tier (realm
// "presence") with the publication's Expires as TTL, so any replica
// serves any watcher. Authorization policy (presence rules,
// pres-rules XCAP) is the recorded deferral: this profile admits
// watchers inside the trust domain.
package presence

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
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

var log = logger.Get("ims.presence")

const realm = "presence"

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	StateEnd    string
	MNSEndpoint string
	StaticHosts string
	DNSServer   string
}

func ConfigFromEnv() Config {
	return Config{
		SIPHost:     config.String("PRESENCE_SIP_HOST", "127.0.0.1"),
		SIPPort:     config.Int("PRESENCE_SIP_PORT", 5071),
		ProbeAddr:   config.String("PRESENCE_PROBE_ADDR", ":8093"),
		MetricsAddr: config.String("PRESENCE_METRICS_ADDR", ":9103"),
		StateEnd:    config.String("STATE_ENDPOINT", ""),
		MNSEndpoint: config.String("MNS_ENDPOINT", ""),
		StaticHosts: config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:   config.String("IMS_DNS_SERVER", ""),
	}
}

// publication is one stored event-state document (RFC 3903 §4).
type publication struct {
	ETag string `json:"etag"`
	Doc  string `json:"doc"` // pidf+xml, verbatim
}

type App struct {
	cfg    Config
	ep     *sip.Endpoint
	st     state.Store
	events *sip.EventServer
	mgr    *lifecycle.Manager

	mPub *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, st: state.Open(cfg.StateEnd), mgr: lifecycle.New()}
	reg := metrics.NewRegistry()
	a.mPub = reg.Counter("presence_publications_total", "PUBLISH operations accepted")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.events = sip.NewEventServer(a.ep, sip.NewMemSubStore())
	a.events.Register(&sip.EventPackage{
		Name: "presence",
		Authorize: func(sub *sip.Subscription, _ sip.ServerTx) int {
			uri, err := sip.ParseURI(sub.Resource)
			if err != nil {
				return 404
			}
			uri.Params = map[string]string{}
			sub.Resource = uri.String()
			return 0 // trust-domain watchers admitted (package doc)
		},
		InitialBody: func(sub *sip.Subscription) (string, string) {
			return "application/pidf+xml", a.docFor(sub.Resource)
		},
	})
	a.ep.OnRequest = a.handle
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) { a.ep.ForwardStateless(req) }

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	// Subscription expiry sweep.
	stop := make(chan struct{})
	a.mgr.Register(lifecycle.Func{
		CompName: "sweeper",
		StartFunc: func(context.Context) error {
			go func() {
				t := time.NewTicker(30 * time.Second)
				defer t.Stop()
				for {
					select {
					case <-stop:
						return
					case <-t.C:
						a.events.SweepExpired()
					}
				}
			}()
			return nil
		},
		StopFunc: func(context.Context) error { close(stop); return nil },
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint: cfg.MNSEndpoint, ClassName: "PresenceFunction",
		InstanceID: fmt.Sprintf("presence:%d", cfg.SIPPort),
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
	switch req.Method {
	case "PUBLISH":
		a.handlePublish(tx)
	case "SUBSCRIBE":
		a.events.HandleSubscribe(tx)
	case "CANCEL":
		tx.Respond(sip.BuildResponse(req, 200))
	default:
		// Anything else on ISC passes through.
		a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{})
	}
}

// handlePublish — RFC 3903 §6: initial (no SIP-If-Match), refresh /
// modify (SIP-If-Match must match), remove (Expires: 0).
func (a *App) handlePublish(tx sip.ServerTx) {
	req := tx.Request()
	uri, err := sip.ParseURI(req.RequestURI)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	uri.Params = map[string]string{}
	resource := uri.String()

	exp := 3600
	if v := req.GetHeader(sip.HdrExpires); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			exp = n
		}
	}
	// A negative Expires is malformed (RFC 3903 §4): reject rather
	// than store an already-expired publication.
	if exp < 0 {
		resp := sip.BuildResponse(req, 400)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	var cur publication
	if rec, err := a.st.Get(realm, "pub", resource); err == nil {
		json.Unmarshal(rec.Body, &cur)
	}
	ifMatch := req.GetHeader(sip.HdrSIPIfMatch)
	if ifMatch != "" && ifMatch != cur.ETag {
		// §6 step: conditional request against a stale entity-tag.
		resp := sip.BuildResponse(req, 412)
		resp.Reason = "Conditional Request Failed"
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	switch {
	case exp == 0:
		a.st.Delete(realm, "pub", resource)
	case req.Body != "":
		cur = publication{ETag: uuid.New().String(), Doc: req.Body}
		body, _ := json.Marshal(cur)
		a.st.Put(realm, "pub", resource, state.Record{
			Body: body, ContentType: "application/json",
			ExpiresAt: time.Now().Add(time.Duration(exp) * time.Second),
		})
	default:
		// Refresh without body: keep the doc, extend the TTL, new tag.
		cur.ETag = uuid.New().String()
		body, _ := json.Marshal(cur)
		a.st.Put(realm, "pub", resource, state.Record{
			Body: body, ContentType: "application/json",
			ExpiresAt: time.Now().Add(time.Duration(exp) * time.Second),
		})
	}
	a.mPub.Inc()

	resp := sip.BuildResponse(req, 200)
	sip.ToTag(resp)
	resp.SetHeader(sip.HdrExpires, strconv.Itoa(exp))
	if exp > 0 {
		resp.SetHeader(sip.HdrSIPETag, cur.ETag)
	}
	tx.Respond(resp)

	go a.events.NotifyResource("presence", resource, "application/pidf+xml", a.docFor(resource))
	log.Infof("publication for %s (expires %ds)", logger.Redact(resource), exp)
}

// docFor returns the stored pidf, or the RFC 3863 "closed" neutral
// document when nothing is published.
func (a *App) docFor(resource string) string {
	if rec, err := a.st.Get(realm, "pub", resource); err == nil {
		var p publication
		if json.Unmarshal(rec.Body, &p) == nil && p.Doc != "" {
			return p.Doc
		}
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<presence xmlns="urn:ietf:params:xml:ns:pidf" entity="%s">
  <tuple id="t1"><status><basic>closed</basic></status></tuple>
</presence>`, resource)
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
