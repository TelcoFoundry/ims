// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// TAS supplementary-services configuration store.
//
// Ported from the mmt-studio field code (services/supplementary):
// the service taxonomy, MMI aliases, and validation rules carry
// over verbatim; the SQL backing is replaced by the state tier
// (realm "tas", storage "ss", id = served IMPU) per the stateless
// contract — any TAS replica executes any subscriber's services.
//
// Spec scope (all PDFs loaded under specs/3gpp/ims-voice/):
//   - TS 24.604 §4.2/§4.5  CDIV (CFU / CFB / CFNRy / CFNRc)
//   - TS 24.615 §4.5       Communication Waiting (CW)
//   - TS 24.611 §4.5       ACR + Communication Barring (BAOC/BAOIC/BAIC)
//   - TS 24.607 §4.5       OIP / OIR
//   - TS 24.608 §4.5       TIP / TIR
package tas

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/TelcoFoundry/ims/platform/state"
)

const realm = "tas"

// Service type constants (clause references in store doc).
const (
	CFU   = "CFU"
	CFB   = "CFB"
	CFNRy = "CFNRy"
	CFNRc = "CFNRc"
	CW    = "CW"
	OIP   = "OIP"
	OIR   = "OIR"
	TIP   = "TIP"
	TIR   = "TIR"
	BAOC  = "BAOC"
	BAOIC = "BAOIC"
	BAIC  = "BAIC"
	ACR   = "ACR" // Anonymous Communication Rejection — TS 24.611 §4.5.2.7
)

var forwardingTypes = map[string]bool{CFU: true, CFB: true, CFNRy: true, CFNRc: true}
var allServiceTypes = map[string]bool{
	CFU: true, CFB: true, CFNRy: true, CFNRc: true, CW: true,
	OIP: true, OIR: true, TIP: true, TIR: true,
	BAOC: true, BAOIC: true, BAIC: true, ACR: true,
}

// mmiAlias maps TS 22.030 Annex B Table B.1 GSM-SS names to the IMS
// identifiers (CLIP→OIP etc.) so either label configures one row.
func mmiAlias(serviceType string) string {
	switch serviceType {
	case "CLIP":
		return OIP
	case "CLIR":
		return OIR
	case "COLP":
		return TIP
	case "COLR":
		return TIR
	}
	return serviceType
}

var e164Re = regexp.MustCompile(`^\+?[1-9]\d{1,14}$`)

// ServiceConfig is one service's activation row.
type ServiceConfig struct {
	Active           bool   `json:"active"`
	ForwardingTarget string `json:"forwardingTarget,omitempty"` // SIP or tel URI (CDIV)
	NoReplyTimer     int    `json:"noReplyTimer,omitempty"`     // CFNRy, 5–30s
}

// SSProfile is the per-IMPU service set.
type SSProfile struct {
	Services map[string]ServiceConfig `json:"services"`
	// RawXCAP keeps the last simservs document PUT via Ut so GET
	// returns byte-identical content (XCAP contract).
	RawXCAP string `json:"rawXcap,omitempty"`
	ETag    string `json:"etag,omitempty"`
}

// Store wraps the state tier.
type Store struct{ S state.Store }

func (st *Store) Get(impu string) *SSProfile {
	rec, err := st.S.Get(realm, "ss", impu)
	if err != nil {
		return &SSProfile{Services: map[string]ServiceConfig{}}
	}
	var p SSProfile
	if json.Unmarshal(rec.Body, &p) != nil || p.Services == nil {
		return &SSProfile{Services: map[string]ServiceConfig{}}
	}
	return &p
}

func (st *Store) Put(impu string, p *SSProfile) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return st.S.Put(realm, "ss", impu, state.Record{Body: body, ContentType: "application/json"})
}

// Activate validates and activates one service (validation rules
// ported from the field code — TS 22.030 Annex B timer range).
func (st *Store) Activate(impu, serviceType, target string, noReplyTimer int) error {
	serviceType = mmiAlias(serviceType)
	if !allServiceTypes[serviceType] {
		return fmt.Errorf("tas: unknown service type %q", serviceType)
	}
	if forwardingTypes[serviceType] {
		if target == "" {
			return fmt.Errorf("tas: %s requires a forwarding target", serviceType)
		}
		// Accept a URI or a bare E.164 (normalized to tel:).
		if e164Re.MatchString(target) {
			target = "tel:" + target
		}
	}
	if serviceType == CFNRy && (noReplyTimer < 5 || noReplyTimer > 30) {
		noReplyTimer = 20
	}
	p := st.Get(impu)
	p.Services[serviceType] = ServiceConfig{Active: true, ForwardingTarget: target, NoReplyTimer: noReplyTimer}
	p.ETag = fmt.Sprintf("%d", time.Now().UnixNano())
	return st.Put(impu, p)
}

// Deactivate flips the row inactive, preserving stored data.
func (st *Store) Deactivate(impu, serviceType string) error {
	serviceType = mmiAlias(serviceType)
	if !allServiceTypes[serviceType] {
		return fmt.Errorf("tas: unknown service type %q", serviceType)
	}
	p := st.Get(impu)
	cfg := p.Services[serviceType]
	cfg.Active = false
	p.Services[serviceType] = cfg
	p.ETag = fmt.Sprintf("%d", time.Now().UnixNano())
	return st.Put(impu, p)
}

// ActiveService returns the config when the service is active.
func (p *SSProfile) ActiveService(serviceType string) (ServiceConfig, bool) {
	cfg, ok := p.Services[mmiAlias(serviceType)]
	return cfg, ok && cfg.Active
}
