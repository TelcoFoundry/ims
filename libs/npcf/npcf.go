// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package npcf — Npcf_PolicyAuthorization client (the N5 successor
// of the Rx interface).
//
// Spec anchors (both UNLOADED — SPECS.md):
//   - TS 29.514 §4.2.2 "Initial provisioning of service information":
//     POST /npcf-policyauthorization/v1/app-sessions with an
//     AppSessionContext carrying media component descriptions; the
//     PCF derives the dedicated QoS flow (5QI 1 voice / 5QI 2 video,
//     TS 23.503 §6.1.3.5) and returns the session URI in Location.
//   - TS 29.214 (legacy Rx AAR/STR): same semantics over Diameter —
//     this build is SBI-only, matching the 5GC reference core.
//
// The P-CSCF is the AF (TS 23.228 §5.4a: P-CSCF requests bearer
// resources for the session's media). FAILURE POSTURE: a PCF error
// must not fail the call — media rides the default bearer and the
// miss is logged (TS 24.229 §5.2.7 lets the network proceed without
// preconditions).
package npcf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.npcf")

// MediaComponent is the TS 29.514 MediaComponent subset.
type MediaComponent struct {
	MedCompN int    `json:"medCompN"`
	MedType  string `json:"medType,omitempty"` // AUDIO | VIDEO
	FStatus  string `json:"fStatus,omitempty"` // ENABLED
	MarBwUl  string `json:"marBwUl,omitempty"` // "64 Kbps"
	MarBwDl  string `json:"marBwDl,omitempty"`
}

// AppSessionContextReq is the ascReqData subset.
type AppSessionContextReq struct {
	AfAppID       string                    `json:"afAppId,omitempty"`
	UeIpv4        string                    `json:"ueIpv4,omitempty"`
	MedComponents map[string]MediaComponent `json:"medComponents,omitempty"`
	SuppFeat      string                    `json:"suppFeat,omitempty"`
}

type appSessionContext struct {
	AscReqData AppSessionContextReq `json:"ascReqData"`
}

// Client is the AF-side policy-authorization client.
type Client struct {
	Endpoint string // PCF base URL; "" = disabled
	hc       *http.Client
}

func New(endpoint string) *Client {
	return &Client{
		Endpoint: strings.TrimSuffix(endpoint, "/"),
		// Short cap: policy authorization is on the call-setup path;
		// a slow PCF degrades to default-bearer media, never to a
		// slow or failed call.
		hc: &http.Client{Timeout: 2 * time.Second},
	}
}

func (c *Client) Enabled() bool { return c != nil && c.Endpoint != "" }

// Create opens an app session; returns its id ("" on any failure).
func (c *Client) Create(req AppSessionContextReq) string {
	if !c.Enabled() {
		return ""
	}
	body, err := json.Marshal(appSessionContext{AscReqData: req})
	if err != nil {
		return ""
	}
	resp, err := c.hc.Post(c.Endpoint+"/npcf-policyauthorization/v1/app-sessions",
		"application/json", bytes.NewReader(body))
	if err != nil {
		log.Warnf("app-session create: %v", err)
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		log.Warnf("app-session create: %s", resp.Status)
		return ""
	}
	loc := resp.Header.Get("Location")
	if i := strings.LastIndex(loc, "/"); i >= 0 {
		loc = loc[i+1:]
	}
	return loc
}

// Delete releases an app session (TS 29.514 §4.2.4: the "delete"
// custom operation).
func (c *Client) Delete(id string) {
	if !c.Enabled() || id == "" {
		return
	}
	req, err := http.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/npcf-policyauthorization/v1/app-sessions/%s/delete", c.Endpoint, id), nil)
	if err != nil {
		return
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		log.Warnf("app-session delete %s: %v", id, err)
		return
	}
	resp.Body.Close()
}
