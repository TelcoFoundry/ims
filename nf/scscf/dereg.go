// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Timeout deregistration — TS 24.229 §5.4.1.5 / TS 29.228 §6.1.3
// (Server-Assignment-Type TIMEOUT_DEREGISTRATION).
//
// The state tier auto-expires registration records on their TTL, but
// the HSS registrar state (which S-CSCF serves an IMPU) does NOT
// expire on its own — so without this the HSS keeps thinking a
// long-gone UE is registered here, and a terminating LIR still points
// at us. The sweeper detects registrations whose contacts have ALL
// expired and reports TIMEOUT_DEREGISTRATION to the HSS (SAR), then
// drops the local records and fans out a terminated reg-event.
//
// Records are stored with TTL = expires + minExpires, so a fully
// expired binding lingers briefly — exactly the window this sweep
// needs to notice and report it before the tier reclaims it.
package scscf

import (
	"context"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// sweepDeregistrations reports expired registrations to the HSS.
func (a *App) sweepDeregistrations() {
	ids, err := a.st.List(realm, "reg", "")
	if err != nil {
		return
	}
	seen := map[string]bool{} // IMPI already deregistered this sweep
	for _, impu := range ids {
		reg, err := getJSON[Registration](a.st, "reg", impu)
		if err != nil {
			continue
		}
		if len(reg.Live()) > 0 {
			continue // still has a live contact
		}
		// All contacts expired. Report once per IMPI (the implicit
		// set shares one registration).
		if seen[reg.IMPI] {
			a.st.Delete(realm, "reg", impu)
			continue
		}
		seen[reg.IMPI] = true

		profile, perr := getJSON[ServiceProfile](a.st, "profile", impu)
		ids := []string{impu}
		if perr == nil {
			ids = profile.Identities
		}
		a.cx.SAR(context.Background(), diameter.SAR{
			IMPI: reg.IMPI, IMPU: impu, ServerName: a.serverName(),
			AssignmentType: diameter.SATTimeoutDeregistration,
		})
		for _, id := range ids {
			a.st.Delete(realm, "reg", id)
			a.st.Delete(realm, "profile", id)
		}
		log.Infof("timeout-deregistered %s (reported to HSS)", logger.Redact(impu))
		go a.regEventChanged(ids, "deactivated")
	}
}
