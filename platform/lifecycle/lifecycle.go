// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package lifecycle — ordered component start/stop for an NF process.
//
// Every IMS NF binary is a composition of components (state client,
// Diameter peer, SIP transport, SBI/probe/metrics listeners) that must
// start in dependency order and stop in reverse. The Manager owns that
// ordering and rolls back cleanly: if component N fails to start,
// components N-1..0 are stopped before the error is returned, so a
// half-started CSCF never serves traffic.
//
// StartRetryFor exists because orchestrators order nothing: the HSS's
// state store may simply not be accepting connections yet when the
// S-CSCF pod starts. A dependency that is "not yet" must be a retry
// loop with a deadline, not a crash loop.
package lifecycle

import (
	"context"
	"fmt"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.lifecycle")

// Component is anything with a start/stop lifecycle.
type Component interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// Func adapts start/stop closures into a Component.
type Func struct {
	CompName  string
	StartFunc func(ctx context.Context) error
	StopFunc  func(ctx context.Context) error
}

func (f Func) Name() string { return f.CompName }
func (f Func) Start(ctx context.Context) error {
	if f.StartFunc == nil {
		return nil
	}
	return f.StartFunc(ctx)
}
func (f Func) Stop(ctx context.Context) error {
	if f.StopFunc == nil {
		return nil
	}
	return f.StopFunc(ctx)
}

// Manager starts components in registration order, stops in reverse.
type Manager struct {
	comps   []Component
	retries map[string]time.Duration
	started []Component
}

func New() *Manager {
	return &Manager{retries: make(map[string]time.Duration)}
}

// Register appends a component. Order of registration IS start order.
func (m *Manager) Register(c Component) { m.comps = append(m.comps, c) }

// StartRetryFor marks a component's Start as retryable for the given
// window (500ms backoff), absorbing orchestrator start-order races.
func (m *Manager) StartRetryFor(name string, window time.Duration) {
	m.retries[name] = window
}

// Start brings every component up in order. On failure it stops what
// already started (reverse order) and returns the failing component's
// error.
func (m *Manager) Start(ctx context.Context) error {
	for _, c := range m.comps {
		if err := m.startOne(ctx, c); err != nil {
			log.Errorf("start %s: %v — rolling back", c.Name(), err)
			m.stopStarted(ctx)
			return fmt.Errorf("lifecycle: start %s: %w", c.Name(), err)
		}
		m.started = append(m.started, c)
		log.Infof("started %s", c.Name())
	}
	return nil
}

func (m *Manager) startOne(ctx context.Context, c Component) error {
	window := m.retries[c.Name()]
	deadline := time.Now().Add(window)
	for {
		err := c.Start(ctx)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		log.Warnf("start %s: %v — retrying (deadline in %s)", c.Name(), err, time.Until(deadline).Round(time.Second))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Stop stops all started components in reverse order under a 30s
// deadline — matching a typical terminationGracePeriodSeconds, so a
// slow component cannot make the kubelet SIGKILL us mid-drain.
func (m *Manager) Stop(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	m.stopStarted(ctx)
}

func (m *Manager) stopStarted(ctx context.Context) {
	for i := len(m.started) - 1; i >= 0; i-- {
		c := m.started[i]
		if err := c.Stop(ctx); err != nil {
			log.Warnf("stop %s: %v", c.Name(), err)
		} else {
			log.Infof("stopped %s", c.Name())
		}
	}
	m.started = nil
}

// Run starts everything, blocks until ctx is cancelled, then stops.
func (m *Manager) Run(ctx context.Context) error {
	if err := m.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	m.Stop(context.Background())
	return nil
}
