// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Cx/Dx typed message builders and parsers — TS 29.228 (procedures) /
// TS 29.229 (protocol). Both specs UNLOADED (see SPECS.md); message
// content tables implemented from TS 29.228 §6.1:
//
//	UAR/UAA  §6.1.1/§6.1.2  I-CSCF ↔ HSS  registration authorization
//	                        + S-CSCF selection
//	SAR/SAA  §6.1.3/§6.1.4  S-CSCF ↔ HSS  server assignment + user
//	                        profile download
//	LIR/LIA  §6.1.5/§6.1.6  I-CSCF ↔ HSS  terminating S-CSCF lookup
//	MAR/MAA  §6.3.x         S-CSCF ↔ HSS  IMS-AKA vector fetch
//
// The corresponding SIP-side procedures live in TS 24.229 §5.3
// (I-CSCF) and §5.4.1 (S-CSCF), which ARE loaded:
// specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf.
package diameter

import (
	"context"
	"encoding/binary"
	"fmt"
)

// AuthSessionState NO_STATE_MAINTAINED (RFC 6733 §8.11 value 1) —
// Cx is a stateless application (TS 29.229 §6.1: every Cx message
// carries Auth-Session-State = NO_STATE_MAINTAINED).
const noStateMaintained = 1

// cxRequest builds the common skeleton every Cx request shares
// (TS 29.229 §6.1 message table: Session-Id, Vendor-Specific-
// Application-Id, Auth-Session-State, Origin-Host/Realm,
// Destination-Realm).
func cxRequest(node Node, code uint32, destRealm string) *Message {
	m := &Message{Version: 1, Flags: FlagRequest | FlagProxiable, Code: code, AppID: AppCx}
	m.AVPs = append(m.AVPs,
		NewAVP(AvpSessionID, []byte(node.NewSessionID())),
		NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(AppCx)),
		)),
		NewAVP(AvpAuthSessionState, U32(noStateMaintained)),
	)
	node.Origin(m)
	m.AVPs = append(m.AVPs, NewAVP(AvpDestinationRealm, []byte(destRealm)))
	return m
}

// CxAnswer builds the answer skeleton mirroring req's Session-Id.
func CxAnswer(node Node, req *Message) *Message {
	a := req.Answer()
	a.AVPs = append(a.AVPs,
		NewAVP(AvpSessionID, []byte(req.Str(AvpSessionID))),
		NewAVP(AvpVendorSpecificAppID, Grouped(
			NewAVP(AvpVendorID, U32(Vendor3GPP)),
			NewAVP(AvpAuthApplicationID, U32(AppCx)),
		)),
		NewAVP(AvpAuthSessionState, U32(noStateMaintained)),
	)
	node.Origin(a)
	return a
}

// ── UAR / UAA (TS 29.228 §6.1.1–6.1.2) ────────────────────────────

// UAR carries the I-CSCF's user-authorization question.
type UAR struct {
	IMPI           string // User-Name
	IMPU           string // Public-Identity
	VisitedNetwork string // Visited-Network-Identifier
	AuthType       uint32 // User-Authorization-Type (UAT*)
}

func (u UAR) Build(node Node, destRealm string) *Message {
	m := cxRequest(node, CmdUserAuthorization, destRealm)
	m.AVPs = append(m.AVPs,
		NewAVP(AvpUserName, []byte(u.IMPI)),
		New3GPP(AvpPublicIdentity, []byte(u.IMPU)),
		New3GPP(AvpVisitedNetworkID, []byte(u.VisitedNetwork)),
		New3GPP(AvpUserAuthorizationType, U32(u.AuthType)),
	)
	return m
}

func ParseUAR(m *Message) UAR {
	return UAR{
		IMPI:           m.Str(AvpUserName),
		IMPU:           m.Str(AvpPublicIdentity),
		VisitedNetwork: m.Str(AvpVisitedNetworkID),
		AuthType:       m.Uint(AvpUserAuthorizationType),
	}
}

// UAA is the parsed answer.
type UAA struct {
	Result     uint32 // Result-Code or Experimental-Result-Code
	ServerName string // assigned S-CSCF (when already assigned)
	// Capabilities present ⇒ the I-CSCF selects an S-CSCF itself
	// (TS 29.228 §6.1.2 Server-Capabilities).
	HasCapabilities bool
}

func ParseUAA(m *Message) UAA {
	return UAA{
		Result:          m.ResultOrExperimental(),
		ServerName:      m.Str(AvpServerName),
		HasCapabilities: m.Get(AvpServerCapabilities) != nil,
	}
}

// ── MAR / MAA (TS 29.228 §6.3) ────────────────────────────────────

// MAR fetches IMS-AKA authentication vectors.
type MAR struct {
	IMPI       string
	IMPU       string
	ServerName string // requesting S-CSCF's SIP URI
	NumItems   uint32 // SIP-Number-Auth-Items
	// Scheme is the SIP-Authentication-Scheme requested —
	// "Digest-AKAv1-MD5" (TS 33.203 §6.1).
	Scheme string
	// Resync: when the UE reports an AKA sequence-number sync failure
	// (RFC 3310 §3.2 auts=), the S-CSCF forwards the RAND the UE
	// rejected and AUTS in the SIP-Authorization AVP so the HSS can
	// re-synchronise SQN (TS 33.102 §6.3.5, TS 29.228 §6.3.1).
	RAND []byte
	AUTS []byte
}

func (r MAR) Build(node Node, destRealm string) *Message {
	m := cxRequest(node, CmdMultimediaAuth, destRealm)
	item := []AVP{New3GPP(AvpSIPAuthenticationScheme, []byte(r.Scheme))}
	if len(r.RAND) == 16 && len(r.AUTS) > 0 {
		// SIP-Authorization = RAND ‖ AUTS on a resync MAR.
		item = append(item, New3GPP(AvpSIPAuthorization,
			append(append([]byte(nil), r.RAND...), r.AUTS...)))
	}
	m.AVPs = append(m.AVPs,
		NewAVP(AvpUserName, []byte(r.IMPI)),
		New3GPP(AvpPublicIdentity, []byte(r.IMPU)),
		New3GPP(AvpServerName, []byte(r.ServerName)),
		New3GPP(AvpSIPNumberAuthItems, U32(r.NumItems)),
		New3GPP(AvpSIPAuthDataItem, Grouped(item...)),
	)
	return m
}

func ParseMAR(m *Message) MAR {
	r := MAR{
		IMPI:       m.Str(AvpUserName),
		IMPU:       m.Str(AvpPublicIdentity),
		ServerName: m.Str(AvpServerName),
		NumItems:   m.Uint(AvpSIPNumberAuthItems),
	}
	if item := m.Get(AvpSIPAuthDataItem); item != nil {
		if inner, err := item.GroupedAVPs(); err == nil {
			for _, a := range inner {
				switch a.Code {
				case AvpSIPAuthenticationScheme:
					r.Scheme = string(a.Data)
				case AvpSIPAuthorization:
					if len(a.Data) >= 16 { // RAND(16) ‖ AUTS(14)
						r.RAND = append([]byte(nil), a.Data[:16]...)
						r.AUTS = append([]byte(nil), a.Data[16:]...)
					}
				}
			}
		}
	}
	return r
}

// AuthVector is one SIP-Auth-Data-Item from an MAA (TS 29.228
// §6.3.13: RAND‖AUTN in SIP-Authenticate, XRES in SIP-Authorization,
// CK/IK in Confidentiality-Key/Integrity-Key).
type AuthVector struct {
	ItemNumber uint32
	Scheme     string
	RandAutn   []byte // 32 bytes: RAND(16) ‖ AUTN(16)
	XRES       []byte
	CK         []byte
	IK         []byte
}

// AuthVectorAVP renders one vector as a SIP-Auth-Data-Item.
func AuthVectorAVP(v AuthVector) AVP {
	return New3GPP(AvpSIPAuthDataItem, Grouped(
		New3GPP(AvpSIPItemNumber, U32(v.ItemNumber)),
		New3GPP(AvpSIPAuthenticationScheme, []byte(v.Scheme)),
		New3GPP(AvpSIPAuthenticate, v.RandAutn),
		New3GPP(AvpSIPAuthorization, v.XRES),
		New3GPP(AvpConfidentialityKey, v.CK),
		New3GPP(AvpIntegrityKey, v.IK),
	))
}

// ParseMAA extracts result + vectors from an MAA.
func ParseMAA(m *Message) (uint32, []AuthVector) {
	result := m.ResultOrExperimental()
	var vectors []AuthVector
	for _, item := range m.GetAll(AvpSIPAuthDataItem) {
		inner, err := item.GroupedAVPs()
		if err != nil {
			continue
		}
		var v AuthVector
		for _, a := range inner {
			switch a.Code {
			case AvpSIPItemNumber:
				if len(a.Data) >= 4 {
					v.ItemNumber = binary.BigEndian.Uint32(a.Data)
				}
			case AvpSIPAuthenticationScheme:
				v.Scheme = string(a.Data)
			case AvpSIPAuthenticate:
				v.RandAutn = a.Data
			case AvpSIPAuthorization:
				v.XRES = a.Data
			case AvpConfidentialityKey:
				v.CK = a.Data
			case AvpIntegrityKey:
				v.IK = a.Data
			}
		}
		vectors = append(vectors, v)
	}
	return result, vectors
}

// ── SAR / SAA (TS 29.228 §6.1.3–6.1.4) ────────────────────────────

type SAR struct {
	IMPI           string
	IMPU           string
	ServerName     string
	AssignmentType uint32 // SAT*
	DataAvailable  bool   // User-Data-Already-Available
}

func (r SAR) Build(node Node, destRealm string) *Message {
	m := cxRequest(node, CmdServerAssignment, destRealm)
	uda := uint32(0) // USER_DATA_NOT_AVAILABLE
	if r.DataAvailable {
		uda = 1
	}
	if r.IMPI != "" {
		m.AVPs = append(m.AVPs, NewAVP(AvpUserName, []byte(r.IMPI)))
	}
	m.AVPs = append(m.AVPs,
		New3GPP(AvpPublicIdentity, []byte(r.IMPU)),
		New3GPP(AvpServerName, []byte(r.ServerName)),
		New3GPP(AvpServerAssignmentType, U32(r.AssignmentType)),
		New3GPP(AvpUserDataAlreadyAvailable, U32(uda)),
	)
	return m
}

func ParseSAR(m *Message) SAR {
	return SAR{
		IMPI:           m.Str(AvpUserName),
		IMPU:           m.Str(AvpPublicIdentity),
		ServerName:     m.Str(AvpServerName),
		AssignmentType: m.Uint(AvpServerAssignmentType),
		DataAvailable:  m.Uint(AvpUserDataAlreadyAvailable) == 1,
	}
}

// SAA carries the downloaded service profile (Cx User-Data XML,
// TS 29.228 Annex B/E schema).
type SAA struct {
	Result   uint32
	UserData []byte // ims-subscription XML
}

func ParseSAA(m *Message) SAA {
	return SAA{Result: m.ResultOrExperimental(), UserData: []byte(m.Str(AvpUserData))}
}

// ── LIR / LIA (TS 29.228 §6.1.5–6.1.6) ────────────────────────────

type LIR struct {
	IMPU string
	// OriginatingRequest: LIR for an originating service to an
	// unregistered user — not used by this I-CSCF profile.
}

func (r LIR) Build(node Node, destRealm string) *Message {
	m := cxRequest(node, CmdLocationInfo, destRealm)
	m.AVPs = append(m.AVPs, New3GPP(AvpPublicIdentity, []byte(r.IMPU)))
	return m
}

func ParseLIR(m *Message) LIR {
	return LIR{IMPU: m.Str(AvpPublicIdentity)}
}

type LIA struct {
	Result     uint32
	ServerName string
}

func ParseLIA(m *Message) LIA {
	return LIA{Result: m.ResultOrExperimental(), ServerName: m.Str(AvpServerName)}
}

// ── Convenience client wrapper ────────────────────────────────────

// CxClient is the Cx-speaking side (I-CSCF / S-CSCF) bound to one
// HSS peer. At 500M scale this becomes a subscriber-range-sharded
// peer set fronted by an SLF/Dx function; the interface stays the
// same (docs/ARCHITECTURE-AT-500M.md §4).
type CxClient struct {
	Node  Node
	Peer  *Peer
	Realm string // HSS realm (Destination-Realm)
}

func (c *CxClient) UAR(ctx context.Context, u UAR) (UAA, error) {
	ans, err := c.Peer.Request(ctx, u.Build(c.Node, c.Realm))
	if err != nil {
		return UAA{}, fmt.Errorf("UAR: %w", err)
	}
	return ParseUAA(ans), nil
}

func (c *CxClient) MAR(ctx context.Context, r MAR) (uint32, []AuthVector, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return 0, nil, fmt.Errorf("MAR: %w", err)
	}
	result, vecs := ParseMAA(ans)
	return result, vecs, nil
}

func (c *CxClient) SAR(ctx context.Context, r SAR) (SAA, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return SAA{}, fmt.Errorf("SAR: %w", err)
	}
	return ParseSAA(ans), nil
}

func (c *CxClient) LIR(ctx context.Context, r LIR) (LIA, error) {
	ans, err := c.Peer.Request(ctx, r.Build(c.Node, c.Realm))
	if err != nil {
		return LIA{}, fmt.Errorf("LIR: %w", err)
	}
	return ParseLIA(ans), nil
}

// ── RTR / RTA and PPR / PPA — HSS-initiated push (TS 29.228) ─────

// Deregistration-Reason Reason-Code values (TS 29.229 §6.3.17).
const (
	DeregPermanentTermination = 0
	DeregNewServerAssigned    = 1
	DeregServerChange         = 2
	DeregRemoveSCSCF          = 3
)

// RTR is the HSS-initiated Registration-Termination-Request
// (TS 29.228 §6.1.7): evict a subscriber from its S-CSCF.
type RTR struct {
	IMPI       string
	IMPUs      []string // Public-Identity, 0..n (empty = all under the IMPI)
	ReasonCode uint32
}

func (r RTR) Build(node Node, destRealm, destHost string) *Message {
	m := cxRequest(node, CmdRegistrationTermination, destRealm)
	if destHost != "" {
		m.AVPs = append(m.AVPs, NewAVP(AvpDestinationHost, []byte(destHost)))
	}
	m.AVPs = append(m.AVPs, NewAVP(AvpUserName, []byte(r.IMPI)))
	for _, impu := range r.IMPUs {
		m.AVPs = append(m.AVPs, New3GPP(AvpPublicIdentity, []byte(impu)))
	}
	m.AVPs = append(m.AVPs, New3GPP(AvpDeregistrationReason, Grouped(
		New3GPP(AvpReasonCode, U32(r.ReasonCode)),
	)))
	return m
}

func ParseRTR(m *Message) RTR {
	out := RTR{IMPI: m.Str(AvpUserName)}
	for _, a := range m.GetAll(AvpPublicIdentity) {
		out.IMPUs = append(out.IMPUs, string(a.Data))
	}
	if dr := m.Get(AvpDeregistrationReason); dr != nil {
		if inner, err := dr.GroupedAVPs(); err == nil {
			for _, a := range inner {
				if a.Code == AvpReasonCode && len(a.Data) >= 4 {
					out.ReasonCode = uint32(a.Data[0])<<24 | uint32(a.Data[1])<<16 |
						uint32(a.Data[2])<<8 | uint32(a.Data[3])
				}
			}
		}
	}
	return out
}

// PPR is the HSS-initiated Push-Profile-Request (TS 29.228
// §6.1.2.1): replace the S-CSCF's copy of the user profile.
type PPR struct {
	IMPI     string
	UserData []byte // ims-subscription XML
}

func (r PPR) Build(node Node, destRealm, destHost string) *Message {
	m := cxRequest(node, CmdPushProfile, destRealm)
	if destHost != "" {
		m.AVPs = append(m.AVPs, NewAVP(AvpDestinationHost, []byte(destHost)))
	}
	m.AVPs = append(m.AVPs,
		NewAVP(AvpUserName, []byte(r.IMPI)),
		New3GPP(AvpUserData, r.UserData),
	)
	return m
}

func ParsePPR(m *Message) PPR {
	return PPR{IMPI: m.Str(AvpUserName), UserData: []byte(m.Str(AvpUserData))}
}

// ── CxPool: SLF-lite HSS sharding (TS 29.228 §8) ─────────────────
//
// At scale the Cx front ends shard by subscriber range behind an
// SLF/Dx function. This pool is the client-side equivalent for a
// static shard set: the PRIMARY peer for an identity is chosen by
// rendezvous hashing, and a DIAMETER_ERROR_USER_UNKNOWN answer
// falls back to scanning the remaining peers (the Dx-redirect
// discovery step, collapsed client-side — recorded deviation in
// SPECS.md). One peer ⇒ byte-identical single-HSS behaviour.

// CxPool fans Cx requests over one or more HSS peers.
type CxPool struct {
	Node    Node
	Realm   string
	clients []*CxClient
	addrs   []string
}

// NewCxPool dials every address. handler serves HSS-initiated
// pushes (RTR/PPR) arriving over any of the connections.
func NewCxPool(addrs []string, node Node, realm string, handler Handler) *CxPool {
	p := &CxPool{Node: node, Realm: realm, addrs: addrs}
	for _, a := range addrs {
		peer := Dial(a, node, handler)
		p.clients = append(p.clients, &CxClient{Node: node, Peer: peer, Realm: realm})
	}
	return p
}

// Open reports whether ANY peer is open (readiness).
func (p *CxPool) Open() bool {
	for _, c := range p.clients {
		if c.Peer.Open() {
			return true
		}
	}
	return false
}

// Close shuts every peer down.
func (p *CxPool) Close() {
	for _, c := range p.clients {
		c.Peer.Close()
	}
}

// order returns clients primary-first for the shard key.
func (p *CxPool) order(key string) []*CxClient {
	if len(p.clients) == 1 {
		return p.clients
	}
	best := hrwOwner(p.addrs, key)
	out := make([]*CxClient, 0, len(p.clients))
	for i, a := range p.addrs {
		if a == best {
			out = append(out, p.clients[i])
		}
	}
	for i, a := range p.addrs {
		if a != best {
			out = append(out, p.clients[i])
		}
	}
	return out
}

// hrwOwner mirrors platform/membership.Owner (kept local so libs/
// diameter has no platform dependency).
func hrwOwner(members []string, key string) string {
	var best string
	var bestScore uint64
	for _, m := range members {
		h := fnv64a(m + "\x00" + key)
		if best == "" || h > bestScore || (h == bestScore && m > best) {
			best, bestScore = m, h
		}
	}
	return best
}

func fnv64a(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// perform runs fn against peers primary-first, falling back past
// unavailable peers and USER_UNKNOWN shard misses.
func (p *CxPool) perform(key string, fn func(*CxClient) (uint32, error)) error {
	var lastErr error
	for _, c := range p.order(key) {
		if !c.Peer.Open() {
			lastErr = fmt.Errorf("peer not open")
			continue
		}
		result, err := fn(c)
		if err != nil {
			lastErr = err
			continue
		}
		if result == ExpErrorUserUnknown && len(p.clients) > 1 {
			continue // shard miss — try the next peer
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("user unknown on all shards")
	}
	return lastErr
}

func (p *CxPool) UAR(ctx context.Context, u UAR) (UAA, error) {
	var out UAA
	err := p.perform(u.IMPI, func(c *CxClient) (uint32, error) {
		a, err := c.UAR(ctx, u)
		if err != nil {
			return 0, err
		}
		out = a
		return a.Result, nil
	})
	return out, err
}

func (p *CxPool) MAR(ctx context.Context, r MAR) (uint32, []AuthVector, error) {
	var res uint32
	var vecs []AuthVector
	err := p.perform(r.IMPI, func(c *CxClient) (uint32, error) {
		rc, v, err := c.MAR(ctx, r)
		if err != nil {
			return 0, err
		}
		res, vecs = rc, v
		return rc, nil
	})
	return res, vecs, err
}

func (p *CxPool) SAR(ctx context.Context, r SAR) (SAA, error) {
	key := r.IMPI
	if key == "" {
		key = r.IMPU
	}
	var out SAA
	err := p.perform(key, func(c *CxClient) (uint32, error) {
		a, err := c.SAR(ctx, r)
		if err != nil {
			return 0, err
		}
		out = a
		return a.Result, nil
	})
	return out, err
}

func (p *CxPool) LIR(ctx context.Context, r LIR) (LIA, error) {
	var out LIA
	err := p.perform(r.IMPU, func(c *CxClient) (uint32, error) {
		a, err := c.LIR(ctx, r)
		if err != nil {
			return 0, err
		}
		out = a
		return a.Result, nil
	})
	return out, err
}
