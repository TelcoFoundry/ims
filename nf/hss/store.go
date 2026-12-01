// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS subscriber store — durable-tier records behind the state API.
//
// Two storages in realm "hss":
//
//	"sub"  id = IMPI → Subscriber (credentials + IMPU set + iFC)
//	"impu" id = IMPU → ImpuState (registration state + S-CSCF)
//
// Record IDs are the protocol identifiers themselves — deterministic,
// so re-driving any half-finished Cx procedure is idempotent (the
// stateless-architecture contract, platform/state doc).
//
// Identity model (TS 23.003 §13, local PDF
// specs/3gpp/numbering/ts_123003v190600p__Numbering-IMPI-IMPU.pdf):
// IMPI is a NAI ("<imsi>@ims.mnc…3gppnetwork.org"); each IMPI owns
// one or more IMPUs (SIP URI or tel URI). The first IMPU in the
// provisioned list is the default IMPU returned in P-Associated-URI.
package hss

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/TelcoFoundry/ims/platform/state"
)

const realm = "hss"

// SPT is one Service Point Trigger (TS 29.228 Annex B): exactly one
// trigger type is set. Groups + negation compose into the trigger
// point's CNF/DNF boolean expression.
type SPT struct {
	Negated bool `json:"negated,omitempty"` // ConditionNegated
	Group   int  `json:"group,omitempty"`   // Group membership (0..n)
	// One of:
	Method      string `json:"method,omitempty"`      // SIP method
	SessionCase *int   `json:"sessionCase,omitempty"` // 0=orig,1=term,2=orig-unreg,3=term-unreg
	RequestURI  string `json:"requestUri,omitempty"`  // regex over the Request-URI
	Header      string `json:"header,omitempty"`      // SIP header name (with Content = value regex)
	Content     string `json:"content,omitempty"`     // regex for Header / RequestURI / SDP line
	SDPLine     string `json:"sdpLine,omitempty"`     // SDP line prefix (e.g. "m=video")
}

// IFC is one provisioned Initial Filter Criteria row (TS 29.228
// Annex B). Two provisioning forms are accepted:
//
//	simple  Method + SessionCase — synthesized into a one-SPT
//	        trigger point (back-compatible with existing feeds)
//	rich    an explicit SPTs list with CNF/DNF + groups + negation
//
// DefaultHandling (§B.2.1): 0 = SESSION_CONTINUED (an AS failure is
// tolerated, the S-CSCF proceeds), 1 = SESSION_TERMINATED (an AS
// failure terminates the session).
type IFC struct {
	Priority        int    `json:"priority"`
	Method          string `json:"method,omitempty"` // simple form
	SessionCase     int    `json:"sessionCase"`      // simple form (0=orig,1=term)
	AS              string `json:"as"`               // Application-Server SIP URI
	DefaultHandling int    `json:"defaultHandling,omitempty"`
	SPTs            []SPT  `json:"spts,omitempty"` // rich form; empty ⇒ synthesized from Method/SessionCase
	DNF             bool   `json:"dnf,omitempty"`  // trigger-point ConditionType: false=CNF (default), true=DNF
}

// Subscriber is one provisioned IMS subscription.
type Subscriber struct {
	IMPI string `json:"impi"`
	K    string `json:"k,omitempty"`   // 128-bit key, hex (USIM K); "" = no ISIM
	OPc  string `json:"opc,omitempty"` // 128-bit OPc, hex (TS 35.205)
	AMF  string `json:"amf,omitempty"` // 16-bit AMF, hex (TS 33.102 §6.3.2)
	SQN  uint64 `json:"sqn"`           // 48-bit sequence number
	// Password enables SIP Digest authentication (TS 24.229 Annex
	// profile for non-ISIM clients — fixed line / enterprise). A
	// subscriber with K uses IMS-AKA; Password is the fallback when
	// K is empty.
	Password string `json:"password,omitempty"`
	// IMPUs[0] is the default public identity.
	IMPUs  []string `json:"impus"`
	Barred []string `json:"barred,omitempty"` // barred IMPUs (TS 29.228 §6.1.1 step: barring check)
	// RoamingAllowed pins the visited networks (Visited-Network-ID)
	// this subscriber may register from; empty = roam anywhere.
	RoamingAllowed []string `json:"roamingAllowed,omitempty"`
	IFCs           []IFC    `json:"ifc,omitempty"`
	// MSISDN for ENUM correlation (informational).
	MSISDN string `json:"msisdn,omitempty"`
}

func (s *Subscriber) KeyBytes() ([]byte, []byte, []byte, error) {
	k, err := hex.DecodeString(s.K)
	if err != nil || len(k) != 16 {
		return nil, nil, nil, fmt.Errorf("hss: subscriber %s: bad K", s.IMPI)
	}
	opc, err := hex.DecodeString(s.OPc)
	if err != nil || len(opc) != 16 {
		return nil, nil, nil, fmt.Errorf("hss: subscriber %s: bad OPc", s.IMPI)
	}
	amf, err := hex.DecodeString(s.AMF)
	if err != nil || len(amf) != 2 {
		return nil, nil, nil, fmt.Errorf("hss: subscriber %s: bad AMF", s.IMPI)
	}
	return k, opc, amf, nil
}

// ImpuState is the registrar-state record for one IMPU
// (TS 29.228 §6.1: NOT_REGISTERED / REGISTERED / UNREGISTERED).
type ImpuState struct {
	IMPI       string `json:"impi"`
	State      string `json:"state"` // "", "REGISTERED", "UNREGISTERED"
	ServerName string `json:"serverName,omitempty"`
}

// Store wraps the state tier with typed accessors.
type Store struct{ S state.Store }

func (st *Store) GetSubscriber(impi string) (*Subscriber, error) {
	rec, err := st.S.Get(realm, "sub", impi)
	if err != nil {
		return nil, err
	}
	var sub Subscriber
	if err := json.Unmarshal(rec.Body, &sub); err != nil {
		return nil, err
	}
	return &sub, nil
}

func (st *Store) PutSubscriber(sub *Subscriber) error {
	body, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	if err := st.S.Put(realm, "sub", sub.IMPI, state.Record{Body: body, ContentType: "application/json"}); err != nil {
		return err
	}
	// Maintain the IMPU → IMPI index; keep existing registration
	// state on re-provision.
	for _, impu := range sub.IMPUs {
		cur, err := st.GetImpu(impu)
		if err != nil {
			cur = &ImpuState{}
		}
		cur.IMPI = sub.IMPI
		if err := st.PutImpu(impu, cur); err != nil {
			return err
		}
	}
	return nil
}

func (st *Store) GetImpu(impu string) (*ImpuState, error) {
	rec, err := st.S.Get(realm, "impu", impu)
	if err != nil {
		return nil, err
	}
	var is ImpuState
	if err := json.Unmarshal(rec.Body, &is); err != nil {
		return nil, err
	}
	return &is, nil
}

func (st *Store) PutImpu(impu string, is *ImpuState) error {
	body, err := json.Marshal(is)
	if err != nil {
		return err
	}
	return st.S.Put(realm, "impu", impu, state.Record{Body: body, ContentType: "application/json"})
}

// ── Sh transparent (repository) data + notification subscriptions ──
//
// Two more storages in realm "hss":
//
//	"repo"   id = IMPU|Service-Indication → opaque Sh-Data blob
//	"shsub"  id = IMPU|Service-Indication → ShSubscription (AS hosts)
//
// The HSS never interprets repository data (TS 29.328 §7.6: it is
// transparent to the HSS, owned by the AS); it is stored and served
// verbatim, keyed by the AS's Service-Indication.

func shKey(impu, svc string) string { return impu + "|" + svc }

// GetRepository returns the stored Sh-Data blob, or (nil, err) when
// none exists for (impu, service-indication).
func (st *Store) GetRepository(impu, svc string) ([]byte, error) {
	rec, err := st.S.Get(realm, "repo", shKey(impu, svc))
	if err != nil {
		return nil, err
	}
	return rec.Body, nil
}

// PutRepository stores/overwrites the Sh-Data blob verbatim.
func (st *Store) PutRepository(impu, svc string, data []byte) error {
	return st.S.Put(realm, "repo", shKey(impu, svc),
		state.Record{Body: data, ContentType: "application/octet-stream"})
}

// ShSubscription is the set of AS Origin-Hosts subscribed to change
// notifications for one (impu, service-indication).
type ShSubscription struct {
	Hosts []string `json:"hosts"`
}

func (st *Store) GetShSubscription(impu, svc string) (*ShSubscription, error) {
	rec, err := st.S.Get(realm, "shsub", shKey(impu, svc))
	if err != nil {
		return nil, err
	}
	var s ShSubscription
	if err := json.Unmarshal(rec.Body, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// AddShSubscriber records an AS host as subscribed (idempotent);
// remove=true withdraws it (TS 29.329 §6.1.5 Subscribe/Unsubscribe).
func (st *Store) AddShSubscriber(impu, svc, host string, remove bool) error {
	sub, err := st.GetShSubscription(impu, svc)
	if err != nil {
		sub = &ShSubscription{}
	}
	out := sub.Hosts[:0:0]
	for _, h := range sub.Hosts {
		if h != host {
			out = append(out, h)
		}
	}
	if !remove {
		out = append(out, host)
	}
	body, err := json.Marshal(&ShSubscription{Hosts: out})
	if err != nil {
		return err
	}
	return st.S.Put(realm, "shsub", shKey(impu, svc),
		state.Record{Body: body, ContentType: "application/json"})
}

// BumpSQN persists an SQN advance (TS 33.102 §6.3.7 replay
// protection: every issued vector consumes a sequence number).
func (st *Store) BumpSQN(sub *Subscriber, by uint64) error {
	sub.SQN += by
	body, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	return st.S.Put(realm, "sub", sub.IMPI, state.Record{Body: body, ContentType: "application/json"})
}

// LoadProvisionFile loads subscribers from a JSON file:
// {"subscribers":[{...}]}.
func (st *Store) LoadProvisionFile(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var doc struct {
		Subscribers []Subscriber `json:"subscribers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, fmt.Errorf("hss: provision file %s: %w", path, err)
	}
	for i := range doc.Subscribers {
		if err := st.PutSubscriber(&doc.Subscribers[i]); err != nil {
			return i, err
		}
	}
	return len(doc.Subscribers), nil
}
