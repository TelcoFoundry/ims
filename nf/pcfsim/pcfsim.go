// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package pcfsim — lab PCF: the Npcf_PolicyAuthorization server the
// P-CSCF (AF) talks to when no real 5GC PCF is present.
//
// Spec anchor: TS 29.514 (UNLOADED, SPECS.md) — implements exactly
// the surface libs/npcf calls: app-session create (POST, 201 +
// Location) and the delete custom operation. The "policy decision"
// is recorded, counted, and exposed at GET /sessions for tests and
// operators; no bearer is actually installed (that is the real
// PCF/SMF's job in a full 5GC deployment — swap the endpoint and
// this NF retires with zero P-CSCF changes).
package pcfsim

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.pcfsim")

type Config struct {
	Addr        string // Npcf HTTP bind
	ProbeAddr   string
	MetricsAddr string
}

func ConfigFromEnv() Config {
	return Config{
		Addr:        config.String("PCFSIM_ADDR", ":8086"),
		ProbeAddr:   config.String("PCFSIM_PROBE_ADDR", ":8087"),
		MetricsAddr: config.String("PCFSIM_METRICS_ADDR", ":9097"),
	}
}

type App struct {
	cfg Config
	mgr *lifecycle.Manager

	mu       sync.Mutex
	sessions map[string]json.RawMessage
	seq      atomic.Uint64

	mCreated *metrics.Counter
	mActive  *metrics.Gauge
}

func New(cfg Config) *App {
	a := &App{cfg: cfg, mgr: lifecycle.New(), sessions: map[string]json.RawMessage{}}
	reg := metrics.NewRegistry()
	a.mCreated = reg.Counter("pcfsim_app_sessions_total", "app sessions created")
	a.mActive = reg.Gauge("pcfsim_app_sessions_active", "app sessions currently active")

	mux := http.NewServeMux()
	mux.HandleFunc("/npcf-policyauthorization/v1/app-sessions", a.create)
	mux.HandleFunc("/npcf-policyauthorization/v1/app-sessions/", a.session)
	mux.HandleFunc("/sessions", a.list)

	healthReg := health.NewRegistry()
	probe := http.NewServeMux()
	probe.Handle("/healthz", health.LiveHandler())
	probe.Handle("/readyz", healthReg.ReadyHandler())
	probe.Handle("/debug/log/level", logger.LevelHandler())

	a.mgr.Register(httpcomp.New("npcf", cfg.Addr, mux))
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, probe))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	return a
}

func (a *App) create(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id := fmt.Sprintf("as-%d", a.seq.Add(1))
	a.mu.Lock()
	a.sessions[id] = body
	a.mu.Unlock()
	a.mCreated.Inc()
	a.mActive.Inc()
	log.Infof("app session %s created", id)
	w.Header().Set("Location", "/npcf-policyauthorization/v1/app-sessions/"+id)
	w.WriteHeader(http.StatusCreated)
	w.Write(body)
}

func (a *App) session(w http.ResponseWriter, r *http.Request) {
	rest := r.URL.Path[len("/npcf-policyauthorization/v1/app-sessions/"):]
	// delete custom operation: POST …/{id}/delete (TS 29.514 §4.2.4).
	if r.Method == http.MethodPost && len(rest) > 7 && rest[len(rest)-7:] == "/delete" {
		id := rest[:len(rest)-7]
		a.mu.Lock()
		_, ok := a.sessions[id]
		delete(a.sessions, id)
		a.mu.Unlock()
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		a.mActive.Dec()
		log.Infof("app session %s deleted", id)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet {
		a.mu.Lock()
		body, ok := a.sessions[rest]
		a.mu.Unlock()
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
		return
	}
	http.Error(w, "unsupported", http.StatusMethodNotAllowed)
}

func (a *App) list(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"count": len(a.sessions)})
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
