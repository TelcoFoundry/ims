// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package metrics — a minimal Prometheus-text-format registry.
//
// Deliberately stdlib-only: the IMS core's build must work fully
// offline, and the exposition format (OpenMetrics/Prometheus text) is
// simple enough that a scraper-compatible /metrics endpoint does not
// justify a dependency tree. Counters and gauges are atomics; the
// histogram uses fixed buckets chosen for SIP/Diameter procedure
// latencies (1ms..8s, doubling) — the range that matters between
// "in budget" and "Timer B fired".
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
)

// Registry holds all metrics for one NF process.
type Registry struct {
	mu    sync.RWMutex
	names []string
	items map[string]any // *Counter | *Gauge | *Histogram
	helps map[string]string
}

func NewRegistry() *Registry {
	return &Registry{items: make(map[string]any), helps: make(map[string]string)}
}

type Counter struct{ v atomic.Uint64 }

func (c *Counter) Inc()          { c.v.Add(1) }
func (c *Counter) Add(n uint64)  { c.v.Add(n) }
func (c *Counter) Value() uint64 { return c.v.Load() }

type Gauge struct{ v atomic.Int64 }

func (g *Gauge) Set(n int64)  { g.v.Store(n) }
func (g *Gauge) Inc()         { g.v.Add(1) }
func (g *Gauge) Dec()         { g.v.Add(-1) }
func (g *Gauge) Value() int64 { return g.v.Load() }

// histBuckets in seconds: 1ms..8.192s doubling, then +Inf.
var histBuckets = [numBuckets]float64{0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064,
	0.128, 0.256, 0.512, 1.024, 2.048, 4.096, 8.192}

const numBuckets = 14

type Histogram struct {
	mu     sync.Mutex
	counts [numBuckets + 1]uint64
	sum    float64
	total  uint64
}

// Observe records one latency sample in seconds.
func (h *Histogram) Observe(seconds float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sum += seconds
	h.total++
	for i, b := range histBuckets {
		if seconds <= b {
			h.counts[i]++
			return
		}
	}
	h.counts[len(histBuckets)]++
}

func (r *Registry) register(name, help string, m any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.items[name]; dup {
		panic("metrics: duplicate metric " + name)
	}
	r.items[name] = m
	r.helps[name] = help
	r.names = append(r.names, name)
	sort.Strings(r.names)
}

func (r *Registry) Counter(name, help string) *Counter {
	c := &Counter{}
	r.register(name, help, c)
	return c
}
func (r *Registry) Gauge(name, help string) *Gauge {
	g := &Gauge{}
	r.register(name, help, g)
	return g
}
func (r *Registry) Histogram(name, help string) *Histogram {
	h := &Histogram{}
	r.register(name, help, h)
	return h
}

// Handler serves the registry in Prometheus text format.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		r.mu.RLock()
		defer r.mu.RUnlock()
		for _, name := range r.names {
			fmt.Fprintf(w, "# HELP %s %s\n", name, r.helps[name])
			switch m := r.items[name].(type) {
			case *Counter:
				fmt.Fprintf(w, "# TYPE %s counter\n%s %d\n", name, name, m.Value())
			case *Gauge:
				fmt.Fprintf(w, "# TYPE %s gauge\n%s %d\n", name, name, m.Value())
			case *Histogram:
				fmt.Fprintf(w, "# TYPE %s histogram\n", name)
				m.mu.Lock()
				cum := uint64(0)
				for i, b := range histBuckets {
					cum += m.counts[i]
					fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, b, cum)
				}
				cum += m.counts[len(histBuckets)]
				fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n", name, cum)
				fmt.Fprintf(w, "%s_sum %g\n%s_count %d\n", name, m.sum, name, m.total)
				m.mu.Unlock()
			}
		}
	})
}
