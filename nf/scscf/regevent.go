// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF "reg" event package — TS 24.229 §5.4.2.1 (the S-CSCF is
// the notifier for the registration-state event package) over the
// RFC 6665 framework in libs/sip, with RFC 3680 reginfo+xml bodies
// (both RFCs UNLOADED — SPECS.md; the TS 24.229 clause is loaded:
// specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf).
//
// Subscribers: the UE (its own registration state) and the P-CSCF
// (TS 24.229 §5.2.3: the P-CSCF subscribes to learn of network-
// initiated deregistration so it can drop its registration path).
// Authorization in this profile: the subscribed-to resource must be
// a provisioned IMPU (profile record exists) — the trust-domain
// P-CSCF and the user itself are both admitted; finer-grained
// asserted-identity checks are the production hardening item.
//
// Subscriptions persist in the state tier (realm "scscf", storage
// "sub") — any replica NOTIFYs subscriptions any other replica
// accepted, per the stateless contract.
package scscf

import (
	"encoding/xml"
	"fmt"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// stateSubStore adapts platform/state to sip.SubStore.
type stateSubStore struct{ a *App }

func (s stateSubStore) PutSub(sub sip.Subscription) error {
	return putJSON(s.a.st, "sub", sub.ID, &sub, time.Until(sub.Expires)+time.Minute)
}
func (s stateSubStore) GetSub(id string) (sip.Subscription, bool) {
	sub, err := getJSON[sip.Subscription](s.a.st, "sub", id)
	if err != nil {
		return sip.Subscription{}, false
	}
	return *sub, true
}
func (s stateSubStore) DelSub(id string) { s.a.st.Delete(realm, "sub", id) }
func (s stateSubStore) NextCSeq(id string) uint32 {
	v, err := s.a.st.Incr(realm, "subcseq", id)
	if err != nil {
		return uint32(time.Now().UnixNano()) // fallback: still monotonic-ish
	}
	return uint32(v)
}
func (s stateSubStore) ListSubs(event, resource string) []sip.Subscription {
	ids, err := s.a.st.List(realm, "sub", event+"/")
	if err != nil {
		return nil
	}
	var out []sip.Subscription
	for _, id := range ids {
		sub, err := getJSON[sip.Subscription](s.a.st, "sub", id)
		if err != nil {
			continue
		}
		if resource == "" || sub.Resource == resource {
			out = append(out, *sub)
		}
	}
	return out
}

// initEvents wires the EventServer with the reg package.
func (a *App) initEvents() {
	a.events = sip.NewEventServer(a.ep, stateSubStore{a})
	a.events.Register(&sip.EventPackage{
		Name: "reg",
		Authorize: func(sub *sip.Subscription, tx sip.ServerTx) int {
			// Resource must be a provisioned/registered IMPU.
			uri, err := sip.ParseURI(sub.Resource)
			if err != nil {
				return 404
			}
			impu := uri.String()
			if _, err := getJSON[ServiceProfile](a.st, "profile", impu); err != nil {
				if _, err2 := getJSON[Registration](a.st, "reg", impu); err2 != nil {
					return 404
				}
			}
			sub.Resource = impu
			return 0
		},
		InitialBody: func(sub *sip.Subscription) (string, string) {
			return "application/reginfo+xml", a.reginfoXML(sub.Resource, sub.LocalCSeq)
		},
	})
}

// ── reginfo body (RFC 3680 §5) ────────────────────────────────────

type reginfo struct {
	XMLName      xml.Name          `xml:"reginfo"`
	Xmlns        string            `xml:"xmlns,attr"`
	Version      uint32            `xml:"version,attr"`
	State        string            `xml:"state,attr"`
	Registration []reginfoRegBlock `xml:"registration"`
}

type reginfoRegBlock struct {
	AOR      string           `xml:"aor,attr"`
	ID       string           `xml:"id,attr"`
	State    string           `xml:"state,attr"`
	Contacts []reginfoContact `xml:"contact"`
}

type reginfoContact struct {
	ID    string `xml:"id,attr"`
	State string `xml:"state,attr"`
	Event string `xml:"event,attr"`
	URI   string `xml:"uri"`
}

// reginfoXML renders the CURRENT registration state of an IMPU.
func (a *App) reginfoXML(impu string, version uint32) string {
	block := reginfoRegBlock{AOR: impu, ID: "r1", State: "terminated"}
	if regRec, err := getJSON[Registration](a.st, "reg", impu); err == nil {
		live := regRec.Live()
		if len(live) > 0 {
			block.State = "active"
		}
		for i, c := range live {
			block.Contacts = append(block.Contacts, reginfoContact{
				ID: fmt.Sprintf("c%d", i+1), State: "active", Event: "registered", URI: c.URI,
			})
		}
	}
	doc := reginfo{
		Xmlns: "urn:ietf:params:xml:ns:reginfo", Version: version,
		State: "full", Registration: []reginfoRegBlock{block},
	}
	out, err := xml.Marshal(doc)
	if err != nil {
		return ""
	}
	return xml.Header + string(out)
}

// regEventChanged fans the new state out to reg subscribers of every
// identity in the implicit set. terminatedReason != "" additionally
// ENDS the subscriptions (network-initiated dereg: the UE must
// re-register before re-subscribing).
func (a *App) regEventChanged(identities []string, terminatedReason string) {
	if a.events == nil {
		return
	}
	for _, impu := range identities {
		// reginfo version: a per-resource atomic counter (RFC 3680)
		// so two NOTIFYs within the same second don't collide.
		ver, _ := a.st.Incr(realm, "regver", impu)
		body := a.reginfoXML(impu, uint32(ver))
		if terminatedReason != "" {
			a.events.Terminate("reg", impu, terminatedReason, "application/reginfo+xml", body)
		} else {
			a.events.NotifyResource("reg", impu, "application/reginfo+xml", body)
		}
	}
	log.Debugf("reg-event fan-out for %d identities", len(identities))
}

var _ = logger.Redact // keep logger import when Debugf is compiled out
