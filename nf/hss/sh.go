// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS Sh procedure handlers — TS 29.328 / TS 29.329 §6.1.
//
// The Sh reference point lets an Application Server read and write a
// subscriber's data at the HSS and subscribe to change notifications.
// Like the Cx handlers these are pure functions over (request, store):
// every slice served comes from the state tier, so any HSS replica
// answers any Sh request (the stateless contract).
//
// Served data references (TS 29.328 §6.3.1.1):
//   - RepositoryData        transparent AS data, keyed by Service-
//     Indication, stored and returned verbatim
//   - IMSPublicIdentity     the subscriber's public identities
//   - IMSUserState          registration state (REGISTERED/…)
//   - S-CSCFName            the assigned S-CSCF
//   - InitialFilterCriteria the iFC (rendered as the Cx User-Data XML)
//
// Deferred (SPECS.md): LocationInformation / ChargingInformation
// references, the full Sh-Data XML schema (TS 29.328 Annex C), and
// SendDataIndication piggy-backing.
package hss

import (
	"context"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// shHandler dispatches one Sh request (registered alongside cxHandler).
func (a *App) shHandler(req *diameter.Message) *diameter.Message {
	switch req.Code {
	case diameter.CmdUserData:
		return a.handleUDR(req)
	case diameter.CmdProfileUpdate:
		return a.handlePUR(req)
	case diameter.CmdSubscribeNotif:
		return a.handleSNR(req)
	default:
		ans := diameter.ShAnswer(a.node, req)
		ans.Flags |= diameter.FlagError
		ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
			diameter.U32(diameter.ResultCommandUnsupported)))
		return ans
	}
}

func (a *App) shSuccess(req *diameter.Message) *diameter.Message {
	ans := diameter.ShAnswer(a.node, req)
	ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
		diameter.U32(diameter.ResultSuccess)))
	return ans
}

func (a *App) shExperimental(req *diameter.Message, code uint32) *diameter.Message {
	ans := diameter.ShAnswer(a.node, req)
	ans.AVPs = append(ans.AVPs, diameter.ExperimentalResult(code))
	return ans
}

// subscriberByIMPU resolves a public identity to its provisioned
// Subscriber via the IMPU→IMPI index. Returns nil when unknown.
func (a *App) subscriberByIMPU(impu string) *Subscriber {
	is, err := a.store.GetImpu(impu)
	if err != nil {
		return nil
	}
	sub, err := a.store.GetSubscriber(is.IMPI)
	if err != nil {
		return nil
	}
	return sub
}

// handleUDR — TS 29.329 §6.1.1: return the addressed data slice.
func (a *App) handleUDR(req *diameter.Message) *diameter.Message {
	r := diameter.ParseUDR(req)

	// RepositoryData is opaque and may exist without a full subscriber
	// record; every other reference needs the subscriber.
	if r.DataRef == diameter.DRRepositoryData {
		data, err := a.store.GetRepository(r.PublicID, r.ServiceIndication)
		if err != nil {
			return a.shExperimental(req, diameter.ExpErrorUserDataNotAvailable)
		}
		return a.shDataAnswer(req, data)
	}

	sub := a.subscriberByIMPU(r.PublicID)
	if sub == nil {
		return a.shExperimental(req, diameter.ExpErrorUserUnknown)
	}
	switch r.DataRef {
	case diameter.DRIMSPublicIdentity, diameter.DRInitialFilterCriteria:
		// Both are carried by the Cx User-Data XML the S-CSCF already
		// consumes (identities + iFC); serve it verbatim.
		return a.shDataAnswer(req, buildUserData(sub))
	case diameter.DRIMSUserState, diameter.DRUserState:
		state := "NOT_REGISTERED"
		if is, err := a.store.GetImpu(r.PublicID); err == nil && is.State != "" {
			state = is.State
		}
		return a.shDataAnswer(req, []byte(state))
	case diameter.DRSCSCFName:
		name := ""
		if is, err := a.store.GetImpu(r.PublicID); err == nil {
			name = is.ServerName
		}
		return a.shDataAnswer(req, []byte(name))
	case diameter.DRMSISDN:
		return a.shDataAnswer(req, []byte(sub.MSISDN))
	default:
		// LocationInformation / ChargingInformation etc. — deferred.
		return a.shExperimental(req, diameter.ExpErrorFeatureUnsupported)
	}
}

// shDataAnswer wraps a User-Data payload in a success UDA.
func (a *App) shDataAnswer(req *diameter.Message, data []byte) *diameter.Message {
	ans := a.shSuccess(req)
	ans.AVPs = append(ans.AVPs, diameter.New3GPP(diameter.AvpShUserData, data))
	return ans
}

// handlePUR — TS 29.329 §6.1.3: store transparent RepositoryData and
// notify any subscribed AS (PNR).
func (a *App) handlePUR(req *diameter.Message) *diameter.Message {
	r := diameter.ParsePUR(req)
	if r.ServiceIndication == "" {
		// RepositoryData writes are keyed by Service-Indication; without
		// one there is nowhere to file the blob.
		return a.shExperimental(req, diameter.ExpErrorOperationNotAllowed)
	}
	if err := a.store.PutRepository(r.PublicID, r.ServiceIndication, r.UserData); err != nil {
		return a.shExperimental(req, diameter.ExpErrorUserDataCannotBeRead)
	}
	log.Infof("Sh PUR: repository data stored for %s [%s]",
		logger.Redact(r.PublicID), r.ServiceIndication)
	// Fire-and-forget change notification to subscribers.
	go a.pushShNotification(context.Background(), r.PublicID, r.ServiceIndication, r.UserData)
	return a.shSuccess(req)
}

// handleSNR — TS 29.329 §6.1.5: record or withdraw a subscription.
func (a *App) handleSNR(req *diameter.Message) *diameter.Message {
	r := diameter.ParseSNR(req)
	host := req.Str(diameter.AvpOriginHost)
	if host == "" {
		return a.shExperimental(req, diameter.ExpErrorOperationNotAllowed)
	}
	remove := r.SubsReqType == diameter.SubsReqUnsubscribe
	if err := a.store.AddShSubscriber(r.PublicID, r.ServiceIndication, host, remove); err != nil {
		return a.shExperimental(req, diameter.ExpErrorUserDataCannotBeRead)
	}
	log.Infof("Sh SNR: %s %s notifications for %s [%s]",
		host, map[bool]string{false: "subscribed to", true: "unsubscribed from"}[remove],
		logger.Redact(r.PublicID), r.ServiceIndication)
	return a.shSuccess(req)
}

// pushShNotification sends PNR to every AS subscribed to a repository
// slice (TS 29.329 §6.1.7). Best-effort: a subscriber whose connection
// has dropped is skipped (its next UDR re-reads the current value).
func (a *App) pushShNotification(ctx context.Context, impu, svc string, data []byte) {
	if a.srv == nil {
		return // no Diameter server (e.g. a handler unit test)
	}
	sub, err := a.store.GetShSubscription(impu, svc)
	if err != nil || len(sub.Hosts) == 0 {
		return
	}
	want := map[string]bool{}
	for _, h := range sub.Hosts {
		want[h] = true
	}
	for _, p := range a.srv.OpenPeers() {
		host := p.RemoteHost()
		if !want[host] {
			continue
		}
		pnr := diameter.PNR{PublicID: impu, UserData: data}
		if _, err := p.Request(ctx, pnr.Build(a.node, a.cfg.Realm, host)); err != nil {
			log.Warnf("Sh PNR to %s: %v", host, err)
		}
	}
}
