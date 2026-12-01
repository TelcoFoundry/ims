// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS-initiated Cx push procedures at the S-CSCF — TS 29.228
// (UNLOADED, SPECS.md):
//
//	RTR §6.1.7    Registration-Termination-Request: the HSS evicts a
//	              subscriber (admin dereg, subscription withdrawn).
//	              The S-CSCF drops bindings + profiles, fans out
//	              reg-event NOTIFYs with Subscription-State
//	              terminated;reason=deactivated (TS 24.229
//	              §5.4.1.5: network-initiated deregistration), and
//	              answers RTA.
//	PPR §6.1.2.1  Push-Profile-Request: replace the cached service
//	              profile (iFC changes take effect without waiting
//	              for the next re-registration).
//
// The handler runs on the S-CSCF side of the SAME Cx connection the
// S-CSCF dialed — RFC 6733 connections are bidirectional and the
// HSS routes pushes back over the peer that registered the server
// assignment.
package scscf

import (
	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// cxPushHandler dispatches HSS-initiated requests.
func (a *App) cxPushHandler(req *diameter.Message) *diameter.Message {
	switch req.Code {
	case diameter.CmdRegistrationTermination:
		return a.handleRTR(req)
	case diameter.CmdPushProfile:
		return a.handlePPR(req)
	default:
		ans := diameter.CxAnswer(a.node, req)
		ans.Flags |= diameter.FlagError
		ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
			diameter.U32(diameter.ResultCommandUnsupported)))
		return ans
	}
}

func (a *App) handleRTR(req *diameter.Message) *diameter.Message {
	rtr := diameter.ParseRTR(req)
	log.Infof("RTR for %s (%d IMPU(s), reason %d)",
		logger.Redact(rtr.IMPI), len(rtr.IMPUs), rtr.ReasonCode)

	// Resolve the identity set: explicit IMPUs, else every identity
	// in the profile reachable from any explicit IMPU is gone too —
	// fall back to profile lookups per IMPU.
	identities := rtr.IMPUs
	if len(identities) == 0 {
		// No Public-Identity AVPs: nothing to look up bindings by in
		// this profile (we key by IMPU) — answer success, nothing
		// held. TS 29.228 permits IMPI-scoped RTR; the HSS in this
		// repo always sends the IMPU list.
		log.Warnf("RTR without Public-Identity — no-op")
	}
	seen := map[string]bool{}
	var all []string
	for _, impu := range identities {
		ids := []string{impu}
		if p, err := getJSON[ServiceProfile](a.st, "profile", impu); err == nil {
			ids = p.Identities
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				all = append(all, id)
			}
		}
	}
	for _, id := range all {
		a.st.Delete(realm, "reg", id)
		a.st.Delete(realm, "profile", id)
	}
	// TS 24.229 §5.4.1.5: reason "deactivated" tells the UE to
	// re-register (admin dereg uses deactivated; we map permanent
	// termination to "rejected" — no re-registration invited).
	reason := "deactivated"
	if rtr.ReasonCode == diameter.DeregPermanentTermination {
		reason = "rejected"
	}
	a.regEventChanged(all, reason)

	ans := diameter.CxAnswer(a.node, req)
	ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
		diameter.U32(diameter.ResultSuccess)))
	return ans
}

func (a *App) handlePPR(req *diameter.Message) *diameter.Message {
	ppr := diameter.ParsePPR(req)
	profile, err := ParseUserData(ppr.UserData)
	ans := diameter.CxAnswer(a.node, req)
	if err != nil || len(profile.Identities) == 0 {
		log.Warnf("PPR for %s: unparseable User-Data: %v", logger.Redact(ppr.IMPI), err)
		ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
			diameter.U32(diameter.ResultUnableToComply)))
		return ans
	}
	for _, id := range profile.Identities {
		putJSON(a.st, "profile", id, profile, 0)
	}
	log.Infof("PPR applied for %s (%d identities)",
		logger.Redact(ppr.IMPI), len(profile.Identities))
	ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
		diameter.U32(diameter.ResultSuccess)))
	return ans
}
