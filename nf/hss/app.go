// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS composition — Config from env, New() wiring, Run().
//
// Env (empty ⇒ shown default; the byte-identical-no-op rule):
//
//	HSS_CX_ADDR         ":3868"        Diameter Cx listener
//	HSS_PROBE_ADDR      ":8081"        /healthz /readyz /provision /debug/log
//	HSS_METRICS_ADDR    ":9090"        Prometheus text
//	HSS_ORIGIN_HOST     "hss.ims.local"
//	HSS_REALM           "ims.local"
//	STATE_ENDPOINT      ""             "" = in-process memory store
//	HSS_PROVISION_FILE  ""             JSON subscriber file loaded at boot
package hss

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
	"github.com/TelcoFoundry/ims/platform/state"
)

// Config is the HSS's environment contract.
type Config struct {
	CxAddr        string
	ProbeAddr     string
	MetricsAddr   string
	OriginHost    string
	Realm         string
	StateEndpoint string
	ProvisionFile string
	MNSEndpoint   string // BSS/OSS mns-northbound; "" = disabled
}

func ConfigFromEnv() Config {
	return Config{
		CxAddr:        config.String("HSS_CX_ADDR", ":3868"),
		ProbeAddr:     config.String("HSS_PROBE_ADDR", ":8081"),
		MetricsAddr:   config.String("HSS_METRICS_ADDR", ":9090"),
		OriginHost:    config.String("HSS_ORIGIN_HOST", "hss.ims.local"),
		Realm:         config.String("HSS_REALM", "ims.local"),
		StateEndpoint: config.String("STATE_ENDPOINT", ""),
		ProvisionFile: config.String("HSS_PROVISION_FILE", ""),
		MNSEndpoint:   config.String("MNS_ENDPOINT", ""),
	}
}

// App is one HSS instance.
type App struct {
	cfg   Config
	node  diameter.Node
	store *Store
	mgr   *lifecycle.Manager

	srv *diameter.Server

	mCx metricsSet
}

type metricsSet struct {
	reg     *metrics.Registry
	cxReqs  *metrics.Counter
	vectors *metrics.Counter
}

// New composes an HSS.
func New(cfg Config) *App {
	a := &App{
		cfg: cfg,
		node: diameter.Node{
			OriginHost:  cfg.OriginHost,
			OriginRealm: cfg.Realm,
			AuthApps:    []uint32{diameter.AppCx, diameter.AppSh},
		},
		store: &Store{S: state.Open(cfg.StateEndpoint)},
		mgr:   lifecycle.New(),
	}

	reg := metrics.NewRegistry()
	a.mCx = metricsSet{
		reg:     reg,
		cxReqs:  reg.Counter("hss_cx_requests_total", "Cx requests handled"),
		vectors: reg.Counter("hss_auth_vectors_total", "IMS-AKA vectors issued"),
	}

	healthReg := health.NewRegistry()
	healthReg.Register("state", a.touchStore)
	healthReg.Register("cx-listener", func() error {
		if a.srv == nil {
			return fmt.Errorf("not listening")
		}
		return nil
	})

	// Component order: provisioning before the Cx listener — a peer
	// must never reach an HSS that would answer USER_UNKNOWN for a
	// provisioned subscriber it just hasn't loaded yet.
	a.mgr.Register(lifecycle.Func{CompName: "provision", StartFunc: func(context.Context) error {
		if cfg.ProvisionFile == "" {
			return nil
		}
		n, err := a.store.LoadProvisionFile(cfg.ProvisionFile)
		if err != nil {
			return err
		}
		log.Infof("provisioned %d subscriber(s) from %s", n, cfg.ProvisionFile)
		return nil
	}})

	a.mgr.Register(lifecycle.Func{
		CompName: "diameter-cx",
		StartFunc: func(context.Context) error {
			srv, err := diameter.Listen(cfg.CxAddr, a.node, func(req *diameter.Message) *diameter.Message {
				a.mCx.cxReqs.Inc()
				// Route by application: Sh command codes (306–309) go to
				// the Sh handler, everything else to Cx.
				if req.AppID == diameter.AppSh {
					return a.shHandler(req)
				}
				return a.cxHandler(req)
			})
			if err != nil {
				return err
			}
			a.srv = srv
			return nil
		},
		StopFunc: func(context.Context) error {
			if a.srv != nil {
				a.srv.Close()
			}
			return nil
		},
	})

	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, a.probeMux(healthReg)))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))

	// BSS/OSS management plane (platform/mns): no-op when unset.
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint:   cfg.MNSEndpoint,
		ClassName:  "HSSFunction",
		InstanceID: cfg.OriginHost,
	}, map[string]any{
		"cxAddr": cfg.CxAddr,
		"realm":  cfg.Realm,
	}, healthReg))
	return a
}

func (a *App) probeMux(healthReg *health.Registry) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	// Admin provisioning: POST one Subscriber JSON document.
	mux.HandleFunc("/provision", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var sub Subscriber
		if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if sub.IMPI == "" || len(sub.IMPUs) == 0 {
			http.Error(w, "impi and impus required", http.StatusBadRequest)
			return
		}
		if err := a.store.PutSubscriber(&sub); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// Admin deregistration → Cx RTR toward the assigned S-CSCF
	// (TS 29.228 §6.1.7). Body: {"impi": "...", "permanent": bool}.
	mux.HandleFunc("/deregister", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			IMPI      string `json:"impi"`
			Permanent bool   `json:"permanent"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.IMPI == "" {
			http.Error(w, "impi required", http.StatusBadRequest)
			return
		}
		n, err := a.PushDeregister(r.Context(), in.IMPI, in.Permanent)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "RTR delivered to %d peer(s)\n", n)
	})
	// Admin profile push → Cx PPR (TS 29.228 §6.1.2.1). Re-reads the
	// stored subscriber, regenerates User-Data, pushes.
	mux.HandleFunc("/pushprofile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			IMPI string `json:"impi"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.IMPI == "" {
			http.Error(w, "impi required", http.StatusBadRequest)
			return
		}
		n, err := a.PushProfile(r.Context(), in.IMPI)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "PPR delivered to %d peer(s)\n", n)
	})
	return mux
}

// Run starts everything and blocks until ctx cancellation.
func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }

// Start/Stop for in-process composition (e2e tests).
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }

// Store exposes the subscriber store (e2e provisioning).
func (a *App) SubscriberStore() *Store { return a.store }
