// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package mns — the IMS core's face toward the BSS/OSS management
// plane (mmt-studio-bss-oss `mns-northbound`).
//
// Two integrations, both HTTP/JSON, both no-ops when MNS_ENDPOINT is
// unset (the byte-identical-no-op config rule):
//
//	alarms.go  Fault Supervision (TS 28.532 §11.2 Fault MnS as
//	           exposed by mns-northbound: POST
//	           /3GPPManagement/FaultMnS/alarms, X.733 severity set).
//	           A Watcher polls the NF's health.Registry and turns
//	           readiness TRANSITIONS into alarms: a check going
//	           ready→failed raises MAJOR, failed→ready posts
//	           CLEARED. Transitions, not states — the BSS/OSS
//	           correlates by (objectInstance, probableCause), so
//	           re-posting an unchanged state would only churn the
//	           alarm list.
//
//	moi.go     Configuration Management (TS 28.532 §11.1 ProvMnS):
//	           PUT /3GPPManagement/ProvMnS/{className}/{id} at NF
//	           startup registers this instance's Managed Object with
//	           its (non-secret) configuration attributes. The BSS/OSS
//	           NRM store is schema-free, so IMS classes
//	           (PCSCFFunction, SCSCFFunction, …) need no server-side
//	           change — mirrors how TS 28.541 models a P-CSCF NF
//	           instance in the 5GC NRM.
//
// TS 28.532 / TS 28.541 are UNLOADED here (see SPECS.md); the wire
// shapes are implemented against the mns-northbound server code,
// which is the authoritative peer in this deployment.
package mns

import (
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.mns")

// Config is shared by the alarm watcher and MOI registration.
type Config struct {
	// Endpoint is the mns-northbound base URL
	// ("http://mns-northbound.bss-oss:8080"). "" disables both
	// integrations entirely.
	Endpoint string
	// ClassName is the MOI class ("SCSCFFunction") and the
	// alarmedObjectClass on alarms.
	ClassName string
	// InstanceID identifies this NF instance ("scscf.ims.local").
	InstanceID string
	// PollInterval for the readiness watcher (default 5s).
	PollInterval time.Duration
}
