// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package health — liveness and readiness for every IMS NF.
//
// /healthz (live)  — "the process event loop responds". Never checks
//
//	dependencies: a CSCF that lost its HSS peer must
//	NOT be restarted by the kubelet, it must go
//	unready and shed load while the peer recovers.
//
// /readyz  (ready) — all registered dependency checks pass (state
//
//	tier reachable, Diameter peer OPEN, SIP socket
//	bound). Controls LB membership, not restarts.
package health

import (
	"fmt"
	"net/http"
	"sync"
)

// Check reports one dependency's readiness; nil error = ready.
type Check func() error

// Registry holds named readiness checks.
type Registry struct {
	mu     sync.RWMutex
	checks map[string]Check
}

func NewRegistry() *Registry { return &Registry{checks: make(map[string]Check)} }

func (r *Registry) Register(name string, c Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = c
}

// Checks returns a snapshot of the registered checks — the alarm
// watcher (platform/mns) iterates these to turn readiness transitions
// into FaultMnS alarms.
func (r *Registry) Checks() map[string]Check {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]Check, len(r.checks))
	for k, v := range r.checks {
		out[k] = v
	}
	return out
}

// LiveHandler always returns 200 — liveness is process-up only.
func LiveHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ok")
	})
}

// ReadyHandler returns 200 when every check passes, else 503 with
// the failing checks named — a human doing `curl :8081/readyz` gets
// the diagnosis, not just the verdict.
func (r *Registry) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.mu.RLock()
		defer r.mu.RUnlock()
		failed := false
		body := ""
		for name, c := range r.checks {
			if err := c(); err != nil {
				failed = true
				body += fmt.Sprintf("NOT READY %s: %v\n", name, err)
			} else {
				body += fmt.Sprintf("ready     %s\n", name)
			}
		}
		if failed {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		fmt.Fprint(w, body)
	})
}
