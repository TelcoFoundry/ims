// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P-CSCF media authorization (Rx/N5) and reg-event subscriber role.
//
// Media authorization — TS 23.228 §5.4a / TS 29.514 (UNLOADED):
// the P-CSCF is the AF. When an INVITE it proxied is answered with
// SDP, it opens an Npcf app session describing the media components
// so the PCF can bind a dedicated QoS flow (5QI 1 audio / 5QI 2
// video, TS 23.503 §6.1.3.5); the answered BYE releases it. App-
// session ids persist in the state tier ("rx" storage, key Call-ID)
// so any replica can release what another created.
//
// reg-event subscriber — TS 24.229 §5.2.3: after a successful UE
// registration the P-CSCF SUBSCRIBEs to the reg package at the
// S-CSCF (via the stored Service-Route). A NOTIFY whose reginfo
// shows state="terminated" removes the registration path, so a
// network-initiated deregistration (HSS RTR → S-CSCF) propagates to
// the access edge without waiting for record expiry.
package pcscf

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/TelcoFoundry/ims/libs/npcf"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/state"
)

// rxCtx is the persisted app-session handle.
type rxCtx struct {
	ID string `json:"id"`
}

// rxOnFinal returns an OnFinal hook opening the app session when the
// INVITE is answered. ueIP is the served UE's address (media
// endpoint the PCF binds the flow for). leg disambiguates the two
// P-CSCF passes over the same call (originating + terminating when
// both parties are ours) — each leg is its own app session.
func (a *App) rxOnFinal(req *sip.SipRequest, ueIP, leg string) func(*sip.SipResponse) {
	if !a.rx.Enabled() || req.Method != "INVITE" {
		return nil
	}
	callID := req.GetHeader(sip.HdrCallID)
	return func(resp *sip.SipResponse) {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return
		}
		sdp := resp.Body
		if sdp == "" {
			sdp = req.Body
		}
		go a.rxCreate(callID+"/"+leg, ueIP, sdp)
	}
}

func (a *App) rxCreate(callID, ueIP, sdp string) {
	comps := map[string]npcf.MediaComponent{}
	n := 0
	// Media component derivation from the SDP m= lines (RFC 4566 §5.14,
	// specs/ietf/rfc4566.txt). Bandwidth defaults are the TS 26.114
	// AMR-WB / H.264 planning numbers used by the reference core's AF.
	if strings.Contains(sdp, "m=audio") {
		n++
		comps[fmt.Sprint(n)] = npcf.MediaComponent{MedCompN: n, MedType: "AUDIO",
			FStatus: "ENABLED", MarBwUl: "64 Kbps", MarBwDl: "64 Kbps"}
	}
	if strings.Contains(sdp, "m=video") {
		n++
		comps[fmt.Sprint(n)] = npcf.MediaComponent{MedCompN: n, MedType: "VIDEO",
			FStatus: "ENABLED", MarBwUl: "2 Mbps", MarBwDl: "2 Mbps"}
	}
	if len(comps) == 0 {
		return
	}
	host := ueIP
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	id := a.rx.Create(npcf.AppSessionContextReq{
		AfAppID: "IMS_Voice", UeIpv4: host, MedComponents: comps, SuppFeat: "0",
	})
	if id == "" {
		log.Warnf("media authorization failed for %s — default bearer", logger.Redact(callID))
		return
	}
	putStateJSON(a.st, "rx", callID, &rxCtx{ID: id}, 24*time.Hour)
	log.Infof("app session %s bound for call %s (%d media comps)", id, logger.Redact(callID), len(comps))
}

// rxRelease frees EVERY app session on the call (both legs).
func (a *App) rxRelease(callID string) {
	ids, err := a.st.List(pcscfRealm, "rx", callID+"/")
	if err != nil {
		return
	}
	for _, id := range ids {
		rec, err := a.st.Get(pcscfRealm, "rx", id)
		if err != nil {
			continue
		}
		a.st.Delete(pcscfRealm, "rx", id)
		var ctx rxCtx
		if json.Unmarshal(rec.Body, &ctx) == nil && ctx.ID != "" {
			a.rx.Delete(ctx.ID)
			log.Infof("app session %s released for call %s", ctx.ID, logger.Redact(callID))
		}
	}
}

// ── reg-event subscriber (TS 24.229 §5.2.3) ───────────────────────

// subscribeRegEvent sends the P-CSCF's SUBSCRIBE for the default
// IMPU after a successful registration.
func (a *App) subscribeRegEvent(rp *RegPath) {
	req := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "SUBSCRIBE",
		RequestURI: rp.DefaultIMPU,
	}
	self := strings.TrimSuffix(a.ep.Self(), ";lr")
	req.SetHeader(sip.HdrFrom, sip.BuildFrom("", self, ""))
	req.SetHeader(sip.HdrTo, "<"+rp.DefaultIMPU+">")
	req.SetHeader(sip.HdrCallID, uuid.New().String())
	req.SetHeader(sip.HdrCSeq, "1 SUBSCRIBE")
	req.SetHeader(sip.HdrMaxForwards, "70")
	req.SetHeader(sip.HdrEvent, "reg")
	req.SetHeader(sip.HdrExpires, fmt.Sprintf("%d", int(time.Until(rp.Expires).Seconds())))
	req.SetHeader(sip.HdrContact, "<"+self+">")
	req.SetHeader(sip.HdrContentLength, "0")
	// Ride the Service-Route to the serving S-CSCF, exactly like an
	// originating request from the UE would.
	for _, r := range rp.ServiceRoute {
		req.AddHeader(sip.HdrRoute, r, false)
	}
	dest := rp.DefaultIMPU
	if len(rp.ServiceRoute) > 0 {
		if addr, err := sip.ParseAddress(rp.ServiceRoute[0]); err == nil {
			dest = addr.URI.String()
		}
	}
	target, err := sip.ParseURI(dest)
	if err != nil {
		return
	}
	if err := a.ep.SendRequest(req, target); err != nil {
		log.Warnf("reg-event SUBSCRIBE for %s: %v", logger.Redact(rp.DefaultIMPU), err)
		return
	}
	log.Infof("subscribed to reg-event for %s", logger.Redact(rp.DefaultIMPU))
}

// handleRegNotify processes a reg-event NOTIFY from the S-CSCF.
func (a *App) handleRegNotify(tx sip.ServerTx) {
	req := tx.Request()
	tx.Respond(sip.BuildResponse(req, 200))

	// Terminated registration (network-initiated dereg): tear the
	// registration path down. Minimal reginfo evaluation — a
	// registration element in state "terminated", or the whole
	// subscription ending with reason rejected/deactivated.
	body := req.Body
	subState := req.GetHeader(sip.HdrSubscriptionState)
	terminated := strings.Contains(body, `state="terminated"`) ||
		strings.HasPrefix(subState, "terminated")
	if !terminated {
		return
	}
	aor := extractAOR(body)
	if aor == "" {
		return
	}
	// Find and drop the matching registration-path records.
	ids, err := a.st.List(pcscfRealm, "reg", "")
	if err != nil {
		return
	}
	for _, id := range ids {
		rp := a.lookupByContact(id)
		if rp == nil {
			continue
		}
		match := rp.DefaultIMPU == aor || rp.IMPU == aor
		for _, u := range rp.AssociatedURIs {
			if u == aor {
				match = true
			}
		}
		if match {
			a.st.Delete(pcscfRealm, "reg", rp.ContactURI)
			a.st.Delete(pcscfRealm, "addr", rp.UEAddr)
			log.Infof("registration path removed for %s (network-initiated dereg)", logger.Redact(aor))
		}
	}
}

// extractAOR pulls aor="…" out of a reginfo document.
func extractAOR(body string) string {
	const key = `aor="`
	i := strings.Index(body, key)
	if i < 0 {
		return ""
	}
	rest := body[i+len(key):]
	if j := strings.Index(rest, `"`); j >= 0 {
		return rest[:j]
	}
	return ""
}

// ── tiny state helpers (kept local; scscf has its own pair) ───────

func putStateJSON(st state.Store, storage, id string, v any, ttl time.Duration) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	rec := state.Record{Body: body, ContentType: "application/json"}
	if ttl > 0 {
		rec.ExpiresAt = time.Now().Add(ttl)
	}
	return st.Put(pcscfRealm, storage, id, rec)
}
