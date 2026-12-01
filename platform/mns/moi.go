// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// ProvMnS MOI self-registration — see package doc.
package mns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/TelcoFoundry/ims/platform/observability/health"
)

// RegisterMOI PUTs this NF instance's Managed Object Instance into
// the BSS/OSS NRM. attrs carries the NON-SECRET configuration the
// operator should see in the config view (addresses, domains, peer
// URIs — never keys). Best-effort with a short retry: the NF must
// come up whether or not the management plane is reachable, and the
// reconciliation story for a missed registration is simply the next
// restart (MOIs are PUT-idempotent).
func RegisterMOI(cfg Config, attrs map[string]any) error {
	if cfg.Endpoint == "" {
		return nil
	}
	body, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/3GPPManagement/ProvMnS/%s/%s",
		cfg.Endpoint, url.PathEscape(cfg.ClassName), url.PathEscape(cfg.InstanceID))
	hc := &http.Client{Timeout: 3 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequest(http.MethodPut, u, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 300 {
				log.Infof("MOI registered: %s/%s", cfg.ClassName, cfg.InstanceID)
				return nil
			}
			lastErr = fmt.Errorf("ProvMnS PUT %s: %s", u, resp.Status)
		} else {
			lastErr = err
		}
		time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
	}
	log.Warnf("MOI registration failed (continuing without): %v", lastErr)
	return nil // deliberate: registration is advisory, not load-bearing
}

// Component bundles MOI registration + the alarm watcher as one
// lifecycle.Component every NF app registers last (after its health
// checks exist). Nil-safe end to end when the endpoint is unset.
type Component struct {
	cfg     Config
	attrs   map[string]any
	watcher *Watcher
}

// NewComponent wires the pair against the NF's health registry.
func NewComponent(cfg Config, attrs map[string]any, reg *health.Registry) *Component {
	return &Component{cfg: cfg, attrs: attrs, watcher: NewWatcher(cfg, reg)}
}

func (c *Component) Name() string { return "mns" }

// Start registers the MOI and starts the alarm watcher.
func (c *Component) Start(ctx context.Context) error {
	if c.cfg.Endpoint == "" {
		return nil
	}
	if err := RegisterMOI(c.cfg, c.attrs); err != nil {
		log.Warnf("MOI: %v", err)
	}
	return c.watcher.Start(ctx)
}

func (c *Component) Stop(ctx context.Context) error { return c.watcher.Stop(ctx) }
