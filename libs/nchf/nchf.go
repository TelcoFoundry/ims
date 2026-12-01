// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package nchf — Nchf_ConvergedCharging client (CTF side).
//
// Spec anchors:
//   - TS 32.260 (UNLOADED — see SPECS.md): IMS charging. The S-CSCF
//     is a Charging Trigger Function; session charging uses ECUR
//     (Event Charging with Unit Reservation) on session setup/release.
//   - TS 32.290 (UNLOADED): the converged charging service — the
//     create/update/release operation triple implemented here.
//   - TS 32.291 (UNLOADED): the HTTP/JSON binding. Field names below
//     are verified against the peer's vendored OpenAPI
//     (mmt-studio-bss-oss specs/3gpp/charging/openapi/
//     TS32291_Nchf_ConvergedCharging.yaml): ChargingDataRequest,
//     MultipleUnitUsage, RequestedUnit, UsedUnitContainer,
//     IMSChargingInformation (§ IMS information elements).
//
// The implemented subset is the IMS session flavour the
// mmt-studio-bss-oss charging-mediation consumes: one rating group,
// time units, IMSChargingInformation. Volume/data charging stays with
// the 5G core's SMF — this client never sends PDU-session containers.
package nchf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.nchf")

// IMS node functionality values (TS 32.291 IMSNodeFunctionality enum).
const (
	NodeSCSCF = "S_CSCF"
	NodePCSCF = "P_CSCF"
	NodeICSCF = "I_CSCF"
	NodeMGCF  = "MGCF"
	NodeBGCF  = "BGCF"
)

// Role of the IMS node for the charged leg (TS 32.291 RoleOfIMSNode).
const (
	RoleOriginating = "ORIGINATING"
	RoleTerminating = "TERMINATING"
)

// IMSChargingInformation is the TS 32.291 IMS container (subset:
// the fields TS 32.260 §5.1.3 marks mandatory/conditional for
// S-CSCF session charging).
type IMSChargingInformation struct {
	IMSNodeFunctionality  string   `json:"iMSNodeFunctionality,omitempty"`
	RoleOfNode            string   `json:"roleOfNode,omitempty"`
	UserSessionID         string   `json:"userSessionID,omitempty"` // SIP Call-ID
	CallingPartyAddresses []string `json:"callingPartyAddresses,omitempty"`
	CalledPartyAddress    string   `json:"calledPartyAddress,omitempty"`
	// ImsChargingIdentifier is the ICID from P-Charging-Vector
	// (TS 24.229 §7.2A.5 — generated at the P-CSCF edge).
	ImsChargingIdentifier string `json:"imsChargingIdentifier,omitempty"`
	TimeStamps            string `json:"timeStamps,omitempty"` // DateTime of the charged event
}

// RequestedUnit / UsedUnitContainer (TS 32.291).
type RequestedUnit struct {
	Time                 uint32 `json:"time,omitempty"`
	TotalVolume          uint64 `json:"totalVolume,omitempty"`
	ServiceSpecificUnits uint64 `json:"serviceSpecificUnits,omitempty"`
}

type UsedUnitContainer struct {
	Time                 uint32 `json:"time,omitempty"`
	TotalVolume          uint64 `json:"totalVolume,omitempty"`
	ServiceSpecificUnits uint64 `json:"serviceSpecificUnits,omitempty"`
	TriggerTimestamp     string `json:"triggerTimestamp,omitempty"`
}

// MultipleUnitUsage — ratingGroup is required by the schema.
type MultipleUnitUsage struct {
	RatingGroup       int32               `json:"ratingGroup"`
	RequestedUnit     *RequestedUnit      `json:"requestedUnit,omitempty"`
	UsedUnitContainer []UsedUnitContainer `json:"usedUnitContainer,omitempty"`
}

// NFIdentification (TS 32.291 NFIdentification subset).
type NFIdentification struct {
	NodeFunctionality string `json:"nodeFunctionality"`
	NFName            string `json:"nFName,omitempty"`
}

// ChargingDataRequest is the create/update/release body.
type ChargingDataRequest struct {
	SubscriberIdentifier     string                  `json:"subscriberIdentifier,omitempty"`
	NFConsumerIdentification NFIdentification        `json:"nfConsumerIdentification"`
	InvocationTimeStamp      string                  `json:"invocationTimeStamp"`
	InvocationSequenceNumber uint32                  `json:"invocationSequenceNumber"`
	MultipleUnitUsage        []MultipleUnitUsage     `json:"multipleUnitUsage,omitempty"`
	IMSChargingInformation   *IMSChargingInformation `json:"iMSChargingInformation,omitempty"`
}

// ChargingDataResponse — the granted side (subset we consume).
type ChargingDataResponse struct {
	InvocationSequenceNumber uint32 `json:"invocationSequenceNumber,omitempty"`
	// Peer-specific: charging-mediation answers grantedUnit at top
	// level (its pre-multiUnit legacy shape); tolerated but unused
	// on the IMS leg.
}

// Client is a CTF-side Nchf client. Zero value with empty Endpoint
// is a disabled client: every call is a silent no-op returning "",
// so NFs wire charging unconditionally and the config decides.
type Client struct {
	// Endpoint is the CHF/mediation base ("http://charging:8080").
	Endpoint string
	// NFName identifies this CTF in nfConsumerIdentification.
	NFName string
	hc     *http.Client
	seq    atomic.Uint32
}

// New builds a client. endpoint "" ⇒ disabled.
func New(endpoint, nfName string) *Client {
	return &Client{
		Endpoint: strings.TrimSuffix(endpoint, "/"),
		NFName:   nfName,
		// 2s cap: charging must never hold up call setup; a slow CHF
		// degrades to missing charging data, never to a dead call
		// (TS 32.260 failure handling: continue serving).
		hc: &http.Client{Timeout: 2 * time.Second},
	}
}

// Enabled reports whether the client points anywhere.
func (c *Client) Enabled() bool { return c != nil && c.Endpoint != "" }

func (c *Client) newRequest(supi string) ChargingDataRequest {
	return ChargingDataRequest{
		SubscriberIdentifier: supi,
		NFConsumerIdentification: NFIdentification{
			NodeFunctionality: NodeSCSCF,
			NFName:            c.NFName,
		},
		InvocationTimeStamp:      time.Now().UTC().Format(time.RFC3339),
		InvocationSequenceNumber: c.seq.Add(1),
	}
}

// Create opens a charging data resource (ECUR start). Returns the
// chargingDataRef from the Location header, "" when disabled or on
// (logged, non-fatal) failure.
func (c *Client) Create(supi string, units []MultipleUnitUsage, ims *IMSChargingInformation) string {
	if !c.Enabled() {
		return ""
	}
	req := c.newRequest(supi)
	req.MultipleUnitUsage = units
	req.IMSChargingInformation = ims
	resp, err := c.post(c.Endpoint+"/nchf-convergedcharging/v3/chargingdata", req)
	if err != nil {
		log.Warnf("charging create: %v", err)
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		log.Warnf("charging create: %s", resp.Status)
		return ""
	}
	loc := resp.Header.Get("Location")
	if i := strings.LastIndex(loc, "/"); i >= 0 {
		loc = loc[i+1:]
	}
	return loc
}

// Update reports interim usage and re-requests quota (TS 32.290
// update operation — the timer-based interim reporting of
// TS 32.260).
func (c *Client) Update(ref, supi string, units []MultipleUnitUsage, ims *IMSChargingInformation) {
	if !c.Enabled() || ref == "" {
		return
	}
	req := c.newRequest(supi)
	req.MultipleUnitUsage = units
	req.IMSChargingInformation = ims
	resp, err := c.post(fmt.Sprintf("%s/nchf-convergedcharging/v3/chargingdata/%s/update", c.Endpoint, ref), req)
	if err != nil {
		log.Warnf("charging update %s: %v", ref, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Warnf("charging update %s: %s", ref, resp.Status)
	}
}

// Release closes the resource, reporting final used units.
func (c *Client) Release(ref, supi string, used []MultipleUnitUsage, ims *IMSChargingInformation) {
	if !c.Enabled() || ref == "" {
		return
	}
	req := c.newRequest(supi)
	req.MultipleUnitUsage = used
	req.IMSChargingInformation = ims
	resp, err := c.post(fmt.Sprintf("%s/nchf-convergedcharging/v3/chargingdata/%s/release", c.Endpoint, ref), req)
	if err != nil {
		log.Warnf("charging release %s: %v", ref, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		log.Warnf("charging release %s: %s", ref, resp.Status)
	}
}

func (c *Client) post(url string, body any) (*http.Response, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return c.hc.Post(url, "application/json", bytes.NewReader(raw))
}
