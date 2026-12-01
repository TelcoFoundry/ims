// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package smsc — IP-SM-GW-lite: SMS over IMS store-and-forward AS.
//
// Spec anchors:
//   - TS 24.341 (UNLOADED, SPECS.md): SMS over IP. The transport-
//     level profile there wraps RP-DATA (TS 24.011) in
//     application/vnd.3gpp.sms MESSAGE bodies. THIS profile carries
//     plain-text/CPIM MESSAGE bodies instead — the store-and-
//     forward, delivery-report, and retry semantics are the
//     TS 23.040-shaped part implemented here; RP-DATA encoding is
//     the recorded deferral (SPECS.md) since no CS SMSC exists to
//     interwork with.
//   - RFC 3428 (UNLOADED): pager-mode MESSAGE — 200 when delivered,
//     202 Accepted when stored for later delivery.
//
// Position: terminating iFC target (Method=MESSAGE, sescase term).
// A MESSAGE whose continuation fails with 480/408/404 is stored
// (state tier, TTL = validity period) and the sender sees 202; a
// sweeper retries delivery as an AS-originated MESSAGE until the
// target re-registers or validity expires.
package smsc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sync"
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

var log = logger.Get("ims.smsc")

const realm = "smsc"

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	// RouteURI: where retry deliveries enter the core (I-CSCF).
	RouteURI      string
	RetryInterval time.Duration
	MaxAttempts   int           // drop after this many delivery attempts (0 = 10)
	Validity      time.Duration // stored-message lifetime (TS 23.040 TP-VP flavour)
	StateEnd      string
	MNSEndpoint   string
	StaticHosts   string
	DNSServer     string
}

func ConfigFromEnv() Config {
	return Config{
		SIPHost:       config.String("SMSC_SIP_HOST", "127.0.0.1"),
		SIPPort:       config.Int("SMSC_SIP_PORT", 5068),
		ProbeAddr:     config.String("SMSC_PROBE_ADDR", ":8090"),
		MetricsAddr:   config.String("SMSC_METRICS_ADDR", ":9100"),
		RouteURI:      config.String("SMSC_ROUTE_URI", "sip:127.0.0.1:5061;lr"),
		RetryInterval: config.Duration("SMSC_RETRY_INTERVAL", 30*time.Second),
		MaxAttempts:   config.Int("SMSC_MAX_ATTEMPTS", 10),
		Validity:      config.Duration("SMSC_VALIDITY", 72*time.Hour),
		StateEnd:      config.String("STATE_ENDPOINT", ""),
		MNSEndpoint:   config.String("MNS_ENDPOINT", ""),
		StaticHosts:   config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:     config.String("IMS_DNS_SERVER", ""),
	}
}

// storedMsg is one queued short message.
type storedMsg struct {
	ID          string    `json:"id"`
	From        string    `json:"from"` // original From header value
	Target      string    `json:"target"`
	ContentType string    `json:"contentType"`
	Body        string    `json:"body"`
	StoredAt    time.Time `json:"storedAt"`
	Attempts    int       `json:"attempts"`
}

type App struct {
	cfg Config
	ep  *sip.Endpoint
	st  state.Store
	mgr *lifecycle.Manager

	mu      sync.Mutex
	pending map[string]string // retry MESSAGE call-id → stored msg id

	mStored    *metrics.Counter
	mDelivered *metrics.Counter
	stop       chan struct{}
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, st: state.Open(cfg.StateEnd), mgr: lifecycle.New(),
		pending: map[string]string{}, stop: make(chan struct{})}
	reg := metrics.NewRegistry()
	a.mStored = reg.Counter("smsc_messages_stored_total", "messages stored for retry")
	a.mDelivered = reg.Counter("smsc_messages_delivered_total", "messages delivered")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.ep.OnRequest = a.handle
	a.ep.OnStrayACK = func(req *sip.SipRequest, _ *net.UDPAddr) { a.ep.ForwardStateless(req) }
	a.ep.OnResponse = func(resp *sip.SipResponse, _ *net.UDPAddr) { a.onRetryResponse(resp) }

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	a.mgr.Register(lifecycle.Func{
		CompName: "retry-sweeper",
		StartFunc: func(context.Context) error {
			go a.sweeper()
			return nil
		},
		StopFunc: func(context.Context) error { close(a.stop); return nil },
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	mux.HandleFunc("/queue", a.queue)
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint: cfg.MNSEndpoint, ClassName: "SMSCFunction",
		InstanceID: fmt.Sprintf("smsc:%d", cfg.SIPPort),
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
	if req.Method != "MESSAGE" {
		// Non-MESSAGE ISC traffic passes through untouched.
		a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{})
		return
	}

	served, _ := servedUserOf(req)
	target := served
	fromHdr := req.GetHeader(sip.HdrFrom)
	ct := req.GetHeader(sip.HdrContentType)
	body := req.Body

	// Attempt immediate delivery via the ISC continuation; a
	// delivery-shaped failure stores the message and upgrades the
	// sender's answer to 202 Accepted (RFC 3428 §7).
	a.ep.Forward(tx, []sip.Target{{}}, sip.ForwardOpts{
		OnFinal: func(resp *sip.SipResponse) {
			switch resp.StatusCode {
			case 404, 408, 480, 486, 503:
				id := uuid.New().String()
				msg := &storedMsg{
					ID: id, From: fromHdr, Target: target,
					ContentType: ct, Body: body, StoredAt: time.Now(),
				}
				if err := a.putMsg(msg); err != nil {
					log.Errorf("store message: %v", err)
					return // original failure stands
				}
				a.mStored.Inc()
				log.Infof("message for %s stored (%s)", logger.Redact(target), id)
				resp.StatusCode = 202
				resp.Reason = sip.StatusText(202)
			}
		},
	})
}

func (a *App) putMsg(m *storedMsg) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return a.st.Put(realm, "msg", m.ID, state.Record{
		Body: body, ContentType: "application/json",
		ExpiresAt: m.StoredAt.Add(a.cfg.Validity),
	})
}

// sweeper retries stored messages.
func (a *App) sweeper() {
	t := time.NewTicker(a.cfg.RetryInterval)
	defer t.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-t.C:
			a.retryAll()
		}
	}
}

func (a *App) retryAll() {
	ids, err := a.st.List(realm, "msg", "")
	if err != nil {
		return
	}
	for _, id := range ids {
		rec, err := a.st.Get(realm, "msg", id)
		if err != nil {
			continue
		}
		var m storedMsg
		if json.Unmarshal(rec.Body, &m) != nil {
			continue
		}
		// Bounded retries (TS 23.040 flavour): drop after MaxAttempts
		// so a permanently-undeliverable message doesn't retry until
		// the 72 h validity expires.
		max := a.cfg.MaxAttempts
		if max <= 0 {
			max = 10
		}
		if m.Attempts >= max {
			a.st.Delete(realm, "msg", m.ID)
			log.Warnf("message %s dropped after %d attempts", m.ID, m.Attempts)
			continue
		}
		m.Attempts++
		a.putMsg(&m)
		a.deliver(&m)
	}
}

// deliver sends one AS-originated MESSAGE toward the target.
func (a *App) deliver(m *storedMsg) {
	req := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}, Body: m.Body},
		Method:     "MESSAGE",
		RequestURI: m.Target,
	}
	callID := uuid.New().String()
	req.SetHeader(sip.HdrFrom, m.From)
	req.SetHeader(sip.HdrTo, "<"+m.Target+">")
	req.SetHeader(sip.HdrCallID, callID)
	req.SetHeader(sip.HdrCSeq, "1 MESSAGE")
	req.SetHeader(sip.HdrMaxForwards, "70")
	if m.ContentType != "" {
		req.SetHeader(sip.HdrContentType, m.ContentType)
	}
	req.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(m.Body)))
	req.AddHeader(sip.HdrRoute, "<"+a.cfg.RouteURI+">", false)

	a.mu.Lock()
	a.pending[callID] = m.ID
	a.mu.Unlock()

	routeURI, err := sip.ParseURI(a.cfg.RouteURI)
	if err != nil {
		return
	}
	if err := a.ep.SendRequest(req, routeURI); err != nil {
		log.Warnf("retry deliver %s: %v", m.ID, err)
	}
}

// onRetryResponse settles a retry attempt.
func (a *App) onRetryResponse(resp *sip.SipResponse) {
	if resp.StatusCode < 200 {
		return
	}
	callID := resp.GetHeader(sip.HdrCallID)
	a.mu.Lock()
	msgID, ok := a.pending[callID]
	if ok {
		delete(a.pending, callID)
	}
	a.mu.Unlock()
	if !ok {
		return
	}
	if resp.StatusCode < 300 {
		a.st.Delete(realm, "msg", msgID)
		a.mDelivered.Inc()
		log.Infof("stored message %s delivered", msgID)
	}
}

// queue exposes the retry queue size (tests/operators).
func (a *App) queue(w http.ResponseWriter, _ *http.Request) {
	ids, _ := a.st.List(realm, "msg", "")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"queued": len(ids)})
}

// servedUserOf mirrors the TAS helper (RFC 5502).
func servedUserOf(req *sip.SipRequest) (string, string) {
	psu := req.GetHeader(sip.HdrPServedUser)
	if psu == "" {
		return req.RequestURI, "term"
	}
	addr, err := sip.ParseAddress(psu)
	if err != nil {
		return req.RequestURI, "term"
	}
	sc := addr.Params["sescase"]
	if sc == "" {
		sc = "term"
	}
	return addr.URI.String(), sc
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
