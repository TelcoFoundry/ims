// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF charging trigger function — TS 32.260 (UNLOADED, SPECS.md):
// the S-CSCF is a CTF for IMS session charging. This profile
// implements ECUR over Nchf (TS 32.290/32.291, libs/nchf):
//
//	INVITE answered (final 2xx seen at the proxy fork)
//	    → Nchf create: role ORIG or TERM, ICID from P-Charging-Vector
//	      (stamped by the P-CSCF, TS 24.229 §5.2.2.1), calling party
//	      from P-Asserted-Identity, called party from the Request-URI,
//	      requested unit = time (voice session duration quota)
//	BYE answered
//	    → Nchf release for EVERY role this S-CSCF charged on the call
//	      (orig + term when both parties are ours), used unit = the
//	      answer-to-release duration
//
// Charging contexts are state-tier records ("chg", id
// "<callid>/<role>", 24h TTL) — a replica that answers the BYE finds
// the context a different replica created at answer. An unanswered
// or CANCELled INVITE never creates a context, so nothing leaks on
// the failure paths. A lost BYE leaks the mediation-side session
// until the TTL sweeps the context (documented limitation; TS 32.260
// timer-based interim reporting is the follow-up milestone).
//
// FAILURE POSTURE (TS 32.260 §5.2.2 flavour): charging is never
// allowed to fail a call — every Nchf error degrades to a logged
// warning and a missing record.
package scscf

import (
	"time"

	"github.com/TelcoFoundry/ims/libs/nchf"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// voiceRatingGroup identifies IMS voice toward rating. Operator
// policy in production; a constant in this profile.
const voiceRatingGroup = 100

// initialTimeQuotaSeconds requested at session start (ECUR grant).
const initialTimeQuotaSeconds = 300

// ChargingCtx is one open charging session (state storage "chg").
type ChargingCtx struct {
	Ref      string    `json:"ref"` // chargingDataRef from Nchf create
	Served   string    `json:"served"`
	Role     string    `json:"role"`
	ICID     string    `json:"icid"`
	Calling  string    `json:"calling"`
	Called   string    `json:"called"`
	Answered time.Time `json:"answered"`
	// Reported is how many seconds have already been sent in interim
	// updates, so release/next-interim only report the delta.
	Reported uint32 `json:"reported,omitempty"`
	// NextInterim is when the sweeper owes the CHF an update
	// (TS 32.260 timer-based interim reporting).
	NextInterim time.Time `json:"nextInterim,omitempty"`
}

// sweepCharging runs interim reports for long calls and force-
// releases sessions past the operator maximum (the RFC 4028
// backstop for a lost BYE). Called from the app sweeper ticker.
func (a *App) sweepCharging() {
	if !a.chf.Enabled() {
		return
	}
	ids, err := a.st.List(realm, "chg", "")
	if err != nil {
		return
	}
	now := time.Now()
	maxAge := time.Duration(a.cfg.SessionMaxHours) * time.Hour
	for _, id := range ids {
		ctx, err := getJSON[ChargingCtx](a.st, "chg", id)
		if err != nil || ctx.Ref == "" {
			continue
		}
		callID := id
		if i := len(id) - len("/"+ctx.Role); i > 0 && id[i:] == "/"+ctx.Role {
			callID = id[:i]
		}
		if now.Sub(ctx.Answered) > maxAge {
			log.Warnf("charging ctx %s exceeded max session age — force release", id)
			a.releaseCharging(callID)
			continue
		}
		if !ctx.NextInterim.IsZero() && now.After(ctx.NextInterim) {
			elapsed := uint32(now.Sub(ctx.Answered).Seconds())
			delta := elapsed - ctx.Reported
			a.chf.Update(ctx.Ref, ctx.Served, []nchf.MultipleUnitUsage{{
				RatingGroup:   voiceRatingGroup,
				RequestedUnit: &nchf.RequestedUnit{Time: initialTimeQuotaSeconds},
				UsedUnitContainer: []nchf.UsedUnitContainer{{
					Time: delta, TriggerTimestamp: now.UTC().Format(time.RFC3339),
				}},
			}}, nil)
			ctx.Reported = elapsed
			ctx.NextInterim = now.Add(initialTimeQuotaSeconds * time.Second)
			putJSON(a.st, "chg", id, ctx, maxAge)
			log.Debugf("interim charging update %s (+%ds)", ctx.Ref, delta)
		}
	}
}

// chargingOnFinal returns a ForwardOpts.OnFinal hook that opens a
// charging session when this fork's INVITE is answered. nil when
// charging is disabled or the request is not an INVITE — Forward
// treats a nil hook as absent.
func (a *App) chargingOnFinal(req *sip.SipRequest, role, served string) func(*sip.SipResponse) {
	if !a.chf.Enabled() || req.Method != "INVITE" {
		return nil
	}
	callID := req.GetHeader(sip.HdrCallID)
	icid := icidOf(req.GetHeader(sip.HdrPChargingVector))
	calling := req.GetHeader(sip.HdrPAssertedIdentity)
	called := req.RequestURI
	return func(resp *sip.SipResponse) {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return
		}
		// ORDERING: persist the context SYNCHRONOUSLY (one state-tier
		// put) so a BYE arriving right behind the 200 finds it — the
		// answer/release race is real at UA speeds. Only the CHF
		// round trip runs off the response path (failure posture:
		// charging never delays or fails a call).
		id := callID + "/" + role
		now := time.Now()
		ctx := &ChargingCtx{Served: served, Role: role, ICID: icid,
			Calling: calling, Called: called, Answered: now,
			NextInterim: now.Add(initialTimeQuotaSeconds * time.Second)}
		if err := putJSON(a.st, "chg", id, ctx, 24*time.Hour); err != nil {
			log.Errorf("charging ctx persist: %v", err)
			return
		}
		go a.openChargingSession(id, callID, ctx)
	}
}

// openChargingSession runs the Nchf create and back-fills the
// chargingDataRef into the stored context.
func (a *App) openChargingSession(id, callID string, ctx *ChargingCtx) {
	ims := &nchf.IMSChargingInformation{
		IMSNodeFunctionality:  nchf.NodeSCSCF,
		RoleOfNode:            ctx.Role,
		UserSessionID:         callID,
		CalledPartyAddress:    ctx.Called,
		ImsChargingIdentifier: ctx.ICID,
		TimeStamps:            ctx.Answered.UTC().Format(time.RFC3339),
	}
	if ctx.Calling != "" {
		ims.CallingPartyAddresses = []string{ctx.Calling}
	}
	ref := a.chf.Create(ctx.Served, []nchf.MultipleUnitUsage{{
		RatingGroup:   voiceRatingGroup,
		RequestedUnit: &nchf.RequestedUnit{Time: initialTimeQuotaSeconds},
	}}, ims)
	if ref == "" {
		log.Warnf("charging session not opened for %s (%s)", logger.Redact(callID), ctx.Role)
		return
	}
	// Re-read before write: the release path may have already
	// consumed the context for an ultra-short call — in that case
	// it is waiting on the ref (releaseCharging retry loop), so the
	// backfill must still land.
	cur, err := getJSON[ChargingCtx](a.st, "chg", id)
	if err != nil {
		cur = ctx
	}
	cur.Ref = ref
	if err := putJSON(a.st, "chg", id, cur, 24*time.Hour); err != nil {
		log.Errorf("charging ctx backfill: %v", err)
	}
	log.Infof("charging session %s opened (%s, icid=%s)", ref, ctx.Role, ctx.ICID)
}

// releaseCharging closes every charging session on the call.
func (a *App) releaseCharging(callID string) {
	ids, err := a.st.List(realm, "chg", callID+"/")
	log.Debugf("releaseCharging %s: %d ctx (err=%v)", logger.Redact(callID), len(ids), err)
	if err != nil || len(ids) == 0 {
		return
	}
	for _, id := range ids {
		ctx, err := getJSON[ChargingCtx](a.st, "chg", id)
		if err != nil {
			continue
		}
		// The Nchf create may still be in flight for a very short
		// call (context is persisted synchronously at answer, the
		// ref lands asynchronously) — give the backfill a moment.
		for wait := 0; ctx.Ref == "" && wait < 20; wait++ {
			time.Sleep(100 * time.Millisecond)
			if cur, err := getJSON[ChargingCtx](a.st, "chg", id); err == nil {
				ctx = cur
			}
		}
		if ctx.Ref == "" {
			log.Warnf("charging ctx %s has no session ref (CHF create failed?) — dropping", id)
			a.st.Delete(realm, "chg", id)
			continue
		}
		a.st.Delete(realm, "chg", id)
		dur := uint32(time.Since(ctx.Answered).Seconds())
		// Interim updates already reported ctx.Reported seconds; the
		// release carries only the remainder so the CHF's sum is the
		// true duration.
		delta := uint32(0)
		if dur > ctx.Reported {
			delta = dur - ctx.Reported
		}
		a.chf.Release(ctx.Ref, ctx.Served, []nchf.MultipleUnitUsage{{
			RatingGroup: voiceRatingGroup,
			UsedUnitContainer: []nchf.UsedUnitContainer{{
				Time:             delta,
				TriggerTimestamp: time.Now().UTC().Format(time.RFC3339),
			}},
		}}, &nchf.IMSChargingInformation{
			IMSNodeFunctionality:  nchf.NodeSCSCF,
			RoleOfNode:            ctx.Role,
			UserSessionID:         callID,
			CalledPartyAddress:    ctx.Called,
			ImsChargingIdentifier: ctx.ICID,
			TimeStamps:            time.Now().UTC().Format(time.RFC3339),
		})
		log.Infof("charging session %s released (%s, %ds)", ctx.Ref, ctx.Role, dur)
	}
}

// icidOf extracts icid-value from a P-Charging-Vector header
// (TS 24.229 §7.2A.5: "icid-value=<token>[;...]").
func icidOf(pcv string) string {
	const key = "icid-value="
	for i := 0; i+len(key) <= len(pcv); i++ {
		if pcv[i:i+len(key)] == key {
			rest := pcv[i+len(key):]
			for j := 0; j < len(rest); j++ {
				if rest[j] == ';' || rest[j] == ' ' {
					return rest[:j]
				}
			}
			return rest
		}
	}
	return ""
}
