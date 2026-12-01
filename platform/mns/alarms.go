// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// FaultMnS alarm emission — see package doc. Alarm body mirrors the
// mns-northbound ingest schema (X.733 fields): alarmId,
// alarmedObjectClass, alarmedObjectInstance, probableCause,
// perceivedSeverity, specificProblem, alarmRaisedTime.
package mns

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/platform/observability/health"
)

// alarm is the FaultMnS ingest shape.
type alarm struct {
	AlarmID               string `json:"alarmId"`
	AlarmedObjectClass    string `json:"alarmedObjectClass"`
	AlarmedObjectInstance string `json:"alarmedObjectInstance"`
	ProbableCause         string `json:"probableCause"`
	PerceivedSeverity     string `json:"perceivedSeverity"` // X.733 set
	SpecificProblem       string `json:"specificProblem,omitempty"`
	AlarmRaisedTime       string `json:"alarmRaisedTime"`
}

// Watcher polls a health registry and posts alarms on transitions.
type Watcher struct {
	cfg    Config
	reg    *health.Registry
	hc     *http.Client
	stopCh chan struct{}
	once   sync.Once

	// state remembers the last observed verdict per check so only
	// TRANSITIONS emit (nil entry = never observed).
	state map[string]bool
}

// NewWatcher builds an unstarted watcher. Returns nil when the
// endpoint is unset — callers register the nil-safe Component below.
func NewWatcher(cfg Config, reg *health.Registry) *Watcher {
	if cfg.Endpoint == "" {
		return nil
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	return &Watcher{
		cfg: cfg, reg: reg,
		// 3s cap: the management plane must never back-pressure the
		// NF — a slow FaultMnS just means a late alarm.
		hc:     &http.Client{Timeout: 3 * time.Second},
		stopCh: make(chan struct{}),
		state:  map[string]bool{},
	}
}

// Start begins polling. Safe on a nil receiver (endpoint unset).
func (w *Watcher) Start(context.Context) error {
	if w == nil {
		return nil
	}
	go w.loop()
	return nil
}

// Stop halts polling. Safe on a nil receiver.
func (w *Watcher) Stop(context.Context) error {
	if w == nil {
		return nil
	}
	w.once.Do(func() { close(w.stopCh) })
	return nil
}

// Name implements lifecycle.Component.
func (w *Watcher) Name() string { return "mns-alarm-watcher" }

func (w *Watcher) loop() {
	t := time.NewTicker(w.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-t.C:
			w.sweep()
		}
	}
}

func (w *Watcher) sweep() {
	for name, check := range w.reg.Checks() {
		err := check()
		ok := err == nil
		prev, seen := w.state[name]
		w.state[name] = ok
		switch {
		case !seen && !ok:
			// First observation already failed: raise.
			w.post(name, "MAJOR", errString(err))
		case !seen:
			// First observation healthy: nothing to say.
		case prev && !ok:
			w.post(name, "MAJOR", errString(err))
		case !prev && ok:
			w.post(name, "CLEARED", "")
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// post sends one alarm; failures are logged and dropped — alarm
// delivery is best-effort by design (the FaultMnS being down must
// not add load or state to the NF; the next transition retries).
func (w *Watcher) post(checkName, severity, detail string) {
	a := alarm{
		// Deterministic per (instance, check): the FaultMnS
		// correlates raise/clear on objectInstance+probableCause,
		// and a stable alarmId keeps replays idempotent.
		AlarmID:               w.cfg.InstanceID + "/" + checkName,
		AlarmedObjectClass:    w.cfg.ClassName,
		AlarmedObjectInstance: w.cfg.InstanceID,
		ProbableCause:         "dependency_" + checkName,
		PerceivedSeverity:     severity,
		SpecificProblem:       detail,
		AlarmRaisedTime:       time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(a)
	if err != nil {
		return
	}
	url := w.cfg.Endpoint + "/3GPPManagement/FaultMnS/alarms"
	resp, err := w.hc.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Warnf("alarm post %s: %v", checkName, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Warnf("alarm post %s: %s", checkName, resp.Status)
		return
	}
	log.Infof("alarm %s %s (%s)", severity, checkName, w.cfg.InstanceID)
}
