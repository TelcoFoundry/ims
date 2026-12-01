// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package ves — VES 7.x event emission toward the BSS/OSS
// event-management collector (POST /eventListener/v7, ONAP
// CommonEventFormat 30.2.1 — the schema the peer validates against
// already carries sipSignalingFields).
//
// Deliberately tiny and best-effort: signalling diagnostics must
// never load the signalling path. Used by the P-CSCF for emergency
// sessions and authentication failures — the events an operator
// wants on the fault spine, not in a packet capture.
package ves

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.ves")

// Emitter posts VES events. Zero value / empty endpoint = disabled.
type Emitter struct {
	Endpoint   string // collector base URL
	SourceName string
	hc         *http.Client
	seq        atomic.Uint64
}

func New(endpoint, sourceName string) *Emitter {
	return &Emitter{Endpoint: endpoint, SourceName: sourceName,
		hc: &http.Client{Timeout: 2 * time.Second}}
}

func (e *Emitter) Enabled() bool { return e != nil && e.Endpoint != "" }

// SipSignaling emits one sipSignalingFields event (CEF 30.2.1
// domain "sipSignaling").
func (e *Emitter) SipSignaling(eventName, correlator, localIP, remoteIP, summarySip string) {
	if !e.Enabled() {
		return
	}
	go e.post(eventName, correlator, map[string]any{
		"sipSignalingFields": map[string]any{
			"sipSignalingFieldsVersion": "3.0",
			"correlator":                correlator,
			"localIpAddress":            localIP,
			"remoteIpAddress":           remoteIP,
			"summarySip":                summarySip,
			"vendorNfNameFields":        map[string]any{"vendorName": "mmt"},
		},
	})
}

func (e *Emitter) post(eventName, correlator string, extra map[string]any) {
	now := time.Now().UnixMicro()
	header := map[string]any{
		"domain":                  "sipSignaling",
		"eventId":                 fmt.Sprintf("%s-%d", eventName, e.seq.Add(1)),
		"eventName":               eventName,
		"lastEpochMicrosec":       now,
		"startEpochMicrosec":      now,
		"priority":                "Normal",
		"reportingEntityName":     e.SourceName,
		"sourceName":              e.SourceName,
		"sequence":                e.seq.Load(),
		"version":                 "4.1",
		"vesEventListenerVersion": "7.2.1",
	}
	body := map[string]any{"event": map[string]any{"commonEventHeader": header}}
	for k, v := range extra {
		body["event"].(map[string]any)[k] = v
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return
	}
	resp, err := e.hc.Post(e.Endpoint+"/eventListener/v7", "application/json", bytes.NewReader(raw))
	if err != nil {
		log.Warnf("VES post %s: %v", eventName, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Warnf("VES post %s: %s", eventName, resp.Status)
	}
}
