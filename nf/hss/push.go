// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS-initiated Cx push procedures — TS 29.228 (UNLOADED, SPECS.md):
//
//	PushDeregister  RTR §6.1.7      administrative deregistration /
//	                                subscription withdrawal
//	PushProfile     PPR §6.1.2.1    iFC / identity-set update push
//
// Delivery model: RFC 6733 connections are bidirectional, so the
// push rides the SAME peer connection the S-CSCF dialed in on. The
// HSS addresses the assigned S-CSCF via Destination-Host = the
// stored Server-Name's host; with a single S-CSCF set (this lab) a
// broadcast to all open peers is equivalent and shard-safe — each
// S-CSCF ignores identities it does not hold.
package hss

import (
	"context"
	"fmt"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// PushDeregister sends RTR for every IMPU of the IMPI and clears the
// HSS-side registration state. Returns how many peers acknowledged.
func (a *App) PushDeregister(ctx context.Context, impi string, permanent bool) (int, error) {
	sub, err := a.store.GetSubscriber(impi)
	if err != nil {
		return 0, fmt.Errorf("hss: unknown IMPI")
	}
	reason := uint32(diameter.DeregNewServerAssigned)
	if permanent {
		reason = diameter.DeregPermanentTermination
	}
	peers := a.srv.OpenPeers()
	if len(peers) == 0 {
		return 0, fmt.Errorf("hss: no open Cx peers")
	}
	acked := 0
	for _, p := range peers {
		rtr := diameter.RTR{IMPI: impi, IMPUs: sub.IMPUs, ReasonCode: reason}
		ans, err := p.Request(ctx, rtr.Build(a.node, a.cfg.Realm, ""))
		if err != nil {
			log.Warnf("RTR to peer: %v", err)
			continue
		}
		if ans.ResultOrExperimental() == diameter.ResultSuccess {
			acked++
		}
	}
	// Registration state follows the eviction (TS 29.228 §6.1.7:
	// the HSS sets the identities to NOT_REGISTERED).
	for _, impu := range sub.IMPUs {
		if is, err := a.store.GetImpu(impu); err == nil {
			is.State = ""
			is.ServerName = ""
			a.store.PutImpu(impu, is)
		}
	}
	log.Infof("RTR for %s: %d/%d peers acked", logger.Redact(impi), acked, len(peers))
	return acked, nil
}

// PushProfile sends PPR with freshly-rendered User-Data.
func (a *App) PushProfile(ctx context.Context, impi string) (int, error) {
	sub, err := a.store.GetSubscriber(impi)
	if err != nil {
		return 0, fmt.Errorf("hss: unknown IMPI")
	}
	peers := a.srv.OpenPeers()
	if len(peers) == 0 {
		return 0, fmt.Errorf("hss: no open Cx peers")
	}
	acked := 0
	for _, p := range peers {
		ppr := diameter.PPR{IMPI: impi, UserData: buildUserData(sub)}
		ans, err := p.Request(ctx, ppr.Build(a.node, a.cfg.Realm, ""))
		if err != nil {
			log.Warnf("PPR to peer: %v", err)
			continue
		}
		if ans.ResultOrExperimental() == diameter.ResultSuccess {
			acked++
		}
	}
	log.Infof("PPR for %s: %d/%d peers acked", logger.Redact(impi), acked, len(peers))
	return acked, nil
}
