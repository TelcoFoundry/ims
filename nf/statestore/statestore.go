// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package statestore — the standalone session-state-tier process.
//
// Serves the platform/state HTTP surface (the local Nudsf analog,
// TS 29.598-shaped) over the in-memory sharded store. In the lab
// deployment every CSCF/HSS points STATE_ENDPOINT here so a CSCF
// process can be killed and restarted with zero re-registration.
//
// PRODUCTION NOTE (docs/ARCHITECTURE-AT-500M.md §2): this process is
// the API boundary, not the scale story. At 500M subscribers the
// same HTTP surface fronts a key-sharded Valkey/Redis cluster —
// clients shard with platform/membership HRW over N store endpoints
// and nothing above this line changes.
//
// Durability & redundancy (optional, off by default so the lab stays
// zero-config):
//
//	STATESTORE_DATA_DIR      WAL + snapshots (crash-recoverable restart)
//	STATESTORE_SNAPSHOT_SECS snapshot/compaction interval (0 = 5m)
//	STATESTORE_REPLICAS      comma-separated backup statestore URLs;
//	                         writes mirror to them async (removes SPOF)
package statestore

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/state"
)

var log = logger.Get("ims.statestore")

type Config struct {
	Addr      string
	ProbeAddr string
	// DataDir enables crash-recoverable durability (WAL + snapshots)
	// under this directory. "" = in-memory only (lab default).
	DataDir string
	// SnapshotEvery bounds WAL growth. 0 = 5m default.
	SnapshotEvery time.Duration
	// Replicas are backup statestore endpoints this node mirrors writes
	// to (async primary/backup). Comma-separated URLs; "" = no replicas.
	Replicas []string
}

func ConfigFromEnv() Config {
	var replicas []string
	for _, e := range strings.Split(config.String("STATESTORE_REPLICAS", ""), ",") {
		if e = strings.TrimSpace(e); e != "" {
			replicas = append(replicas, e)
		}
	}
	return Config{
		Addr:          config.String("STATESTORE_ADDR", ":7000"),
		ProbeAddr:     config.String("STATESTORE_PROBE_ADDR", ":8088"),
		DataDir:       config.String("STATESTORE_DATA_DIR", ""),
		SnapshotEvery: time.Duration(config.Int("STATESTORE_SNAPSHOT_SECS", 0)) * time.Second,
		Replicas:      replicas,
	}
}

type App struct {
	mgr   *lifecycle.Manager
	store state.Store
}

func New(cfg Config) *App {
	a := &App{mgr: lifecycle.New()}

	// Storage tier: Durable (disk) when a data dir is set, else Memory;
	// wrapped in Replicated when backup endpoints are configured.
	var base state.Store
	if cfg.DataDir != "" {
		d, err := state.NewDurable(cfg.DataDir, cfg.SnapshotEvery)
		if err != nil {
			log.Errorf("durable store init (%v) — falling back to in-memory", err)
			base = state.NewMemory()
		} else {
			log.Infof("durable state tier at %s", cfg.DataDir)
			base = d
		}
	} else {
		base = state.NewMemory()
	}
	if len(cfg.Replicas) > 0 {
		log.Infof("replicating writes to %d backup(s)", len(cfg.Replicas))
		base = state.NewReplicated(base, cfg.Replicas)
	}
	a.store = base

	a.mgr.Register(lifecycle.Func{
		CompName:  "state-store",
		StartFunc: func(context.Context) error { return nil },
		StopFunc:  func(context.Context) error { a.closeStore(); return nil },
	})
	a.mgr.Register(httpcomp.New("nudsf", cfg.Addr, &state.Server{S: a.store}))

	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", health.NewRegistry().ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	return a
}

// closeStore flushes a durable/replicated store on shutdown so the
// final snapshot lands and mirror workers drain.
func (a *App) closeStore() {
	switch s := a.store.(type) {
	case *state.Replicated:
		s.Close()
	case *state.Durable:
		s.Close()
	case *state.Memory:
		s.Close()
	}
}

func (a *App) Run(ctx context.Context) error { return a.mgr.Run(ctx) }
