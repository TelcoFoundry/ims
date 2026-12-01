// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Sh interface — Diameter application 16777217 (TS 29.328 stage 2,
// TS 29.329 stage 3). The reference point between an Application
// Server (SIP-AS/OSA-SCS/IM-SSF) and the HSS for reading and writing
// a subscriber's transparent (repository) and non-transparent data,
// and for subscribing to change notifications.
//
// Spec anchors (UNLOADED — SPECS.md):
//   - TS 29.329 §6.1 message formats: UDR/UDA (306), PUR/PUA (307),
//     SNR/SNA (308), PNR/PNA (309), Auth-Session-State =
//     NO_STATE_MAINTAINED like Cx.
//   - TS 29.328 §6.3.1.1 Data-Reference values selecting the data
//     slice; §7.1 the User-Data (Sh-Data) shape.
//   - TS 29.329 §6.3 AVP codes (User-Identity, Service-Indication,
//     Data-Reference, Subs-Req-Type, User-Data).
//
// This is a working subset: RepositoryData (opaque to the HSS, keyed
// by Service-Indication), plus the read-only non-transparent slices
// the HSS already holds (IMS public identities, user state, assigned
// S-CSCF name, iFC). Location/charging references are not served.
package diameter

import (
	"context"
	"fmt"
)

// shRequest builds the skeleton every Sh request shares (TS 29.329
// §6.1: Session-Id, Vendor-Specific-Application-Id = Sh, Auth-Session-
// State = NO_STATE_MAINTAINED, Origin-Host/Realm, Destination-Realm).
func shRequest(node Node, code uint32, destRealm string) *Message {
	m := &Message{Version: 1, Flags: FlagRequest | FlagProxiable, Code: code, AppID: AppSh}
	m.AVPs = append(m.AVPs,
		NewAVP(AvpSessionID, []byte(node.NewSessionID())),
		NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(AppSh)),
		)),
		NewAVP(AvpAuthSessionState, U32(noStateMaintained)),
	)
	node.Origin(m)
	m.AVPs = append(m.AVPs, NewAVP(AvpDestinationRealm, []byte(destRealm)))
	return m
}

// ShAnswer builds the answer skeleton mirroring req's Session-Id.
func ShAnswer(node Node, req *Message) *Message {
	a := req.Answer()
	a.AVPs = append(a.AVPs,
		NewAVP(AvpSessionID, []byte(req.Str(AvpSessionID))),
		NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(AppSh)),
		)),
		NewAVP(AvpAuthSessionState, U32(noStateMaintained)),
	)
	node.Origin(a)
	return a
}

// userIdentityAVP wraps a public identity in the User-Identity grouped
// AVP (TS 29.329 §6.3.1: Public-Identity | MSISDN).
func userIdentityAVP(publicID string) AVP {
	return New3GPP(AvpUserIdentity, Grouped(
		New3GPP(AvpPublicIdentity, []byte(publicID)),
	))
}

// UserIdentityOf extracts the Public-Identity from a User-Identity
// grouped AVP, falling back to a bare Public-Identity at top level.
func UserIdentityOf(m *Message) string {
	if ui := m.Get(AvpUserIdentity); ui != nil {
		if inner, err := ui.GroupedAVPs(); err == nil {
			for _, a := range inner {
				if a.Code == AvpPublicIdentity {
					return string(a.Data)
				}
			}
		}
	}
	return m.Str(AvpPublicIdentity)
}

// ── UDR / UDA (TS 29.329 §6.1.1–6.1.2) ────────────────────────────

// UDR reads one data slice for a public identity.
type UDR struct {
	PublicID          string
	DataRef           uint32 // Data-Reference (DR*)
	ServiceIndication string // keys RepositoryData; "" for other refs
}

func (r UDR) Build(node Node, destRealm string) *Message {
	m := shRequest(node, CmdUserData, destRealm)
	m.AVPs = append(m.AVPs,
		userIdentityAVP(r.PublicID),
		New3GPP(AvpDataReference, U32(r.DataRef)),
	)
	if r.ServiceIndication != "" {
		m.AVPs = append(m.AVPs, New3GPP(AvpServiceIndication, []byte(r.ServiceIndication)))
	}
	return m
}

func ParseUDR(m *Message) UDR {
	return UDR{
		PublicID:          UserIdentityOf(m),
		DataRef:           m.Uint(AvpDataReference),
		ServiceIndication: m.Str(AvpServiceIndication),
	}
}

// UDA is the parsed answer: the requested User-Data (Sh-Data).
type UDA struct {
	Result   uint32
	UserData []byte
}

func ParseUDA(m *Message) UDA {
	var data []byte
	if a := m.Get(AvpShUserData); a != nil {
		data = a.Data
	}
	return UDA{Result: m.ResultOrExperimental(), UserData: data}
}

// ── PUR / PUA (TS 29.329 §6.1.3–6.1.4) ────────────────────────────

// PUR writes RepositoryData for a public identity + Service-Indication.
type PUR struct {
	PublicID          string
	ServiceIndication string
	UserData          []byte // Sh-Data to store
}

func (r PUR) Build(node Node, destRealm string) *Message {
	m := shRequest(node, CmdProfileUpdate, destRealm)
	m.AVPs = append(m.AVPs,
		userIdentityAVP(r.PublicID),
		New3GPP(AvpDataReference, U32(DRRepositoryData)),
		New3GPP(AvpShUserData, r.UserData),
	)
	if r.ServiceIndication != "" {
		m.AVPs = append(m.AVPs, New3GPP(AvpServiceIndication, []byte(r.ServiceIndication)))
	}
	return m
}

func ParsePUR(m *Message) PUR {
	var data []byte
	if a := m.Get(AvpShUserData); a != nil {
		data = a.Data
	}
	return PUR{
		PublicID:          UserIdentityOf(m),
		ServiceIndication: m.Str(AvpServiceIndication),
		UserData:          data,
	}
}

// ── SNR / SNA (TS 29.329 §6.1.5–6.1.6) ────────────────────────────

// SNR subscribes/unsubscribes an AS to change notifications for a
// data slice.
type SNR struct {
	PublicID          string
	DataRef           uint32
	ServiceIndication string
	SubsReqType       uint32 // SubsReq* (Subscribe/Unsubscribe)
}

func (r SNR) Build(node Node, destRealm string) *Message {
	m := shRequest(node, CmdSubscribeNotif, destRealm)
	m.AVPs = append(m.AVPs,
		userIdentityAVP(r.PublicID),
		New3GPP(AvpDataReference, U32(r.DataRef)),
		New3GPP(AvpSubsReqType, U32(r.SubsReqType)),
	)
	if r.ServiceIndication != "" {
		m.AVPs = append(m.AVPs, New3GPP(AvpServiceIndication, []byte(r.ServiceIndication)))
	}
	return m
}

func ParseSNR(m *Message) SNR {
	return SNR{
		PublicID:          UserIdentityOf(m),
		DataRef:           m.Uint(AvpDataReference),
		ServiceIndication: m.Str(AvpServiceIndication),
		SubsReqType:       m.Uint(AvpSubsReqType),
	}
}

// ── PNR / PNA (TS 29.329 §6.1.7–6.1.8) — HSS → AS push ────────────

// PNR notifies a subscribed AS that a data slice changed, carrying the
// new value. OriginHost of the AS is the Destination-Host.
type PNR struct {
	PublicID string
	UserData []byte
}

func (r PNR) Build(node Node, destRealm, destHost string) *Message {
	m := shRequest(node, CmdPushNotification, destRealm)
	if destHost != "" {
		m.AVPs = append(m.AVPs, NewAVP(AvpDestinationHost, []byte(destHost)))
	}
	m.AVPs = append(m.AVPs,
		userIdentityAVP(r.PublicID),
		New3GPP(AvpShUserData, r.UserData),
	)
	return m
}

func ParsePNR(m *Message) PNR {
	var data []byte
	if a := m.Get(AvpShUserData); a != nil {
		data = a.Data
	}
	return PNR{PublicID: UserIdentityOf(m), UserData: data}
}

// ── Convenience client (the AS side) ──────────────────────────────

// ShClient is the Sh-speaking side (an Application Server) bound to one
// HSS peer. Like CxClient this becomes a sharded peer set at scale.
type ShClient struct {
	Node  Node
	Peer  *Peer
	Realm string
}

func (c *ShClient) UDR(ctx context.Context, r UDR) (UDA, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return UDA{}, fmt.Errorf("UDR: %w", err)
	}
	return ParseUDA(ans), nil
}

func (c *ShClient) PUR(ctx context.Context, r PUR) (uint32, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return 0, fmt.Errorf("PUR: %w", err)
	}
	return ans.ResultOrExperimental(), nil
}

func (c *ShClient) SNR(ctx context.Context, r SNR) (uint32, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return 0, fmt.Errorf("SNR: %w", err)
	}
	return ans.ResultOrExperimental(), nil
}
