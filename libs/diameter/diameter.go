// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package diameter — Diameter base protocol codec (RFC 6733) plus the
// 3GPP Cx/Dx and Sh application dictionaries (TS 29.228 / TS 29.229 /
// TS 29.328 / TS 29.329).
//
// Spec anchors:
//   - RFC 6733 "Diameter Base Protocol" (UNLOADED — see SPECS.md):
//     §3 message header, §4 AVP format, §5.3/5.4/5.5 CER/DWR/DPR.
//   - TS 29.228 "Cx and Dx interfaces; signalling flows and message
//     contents" (UNLOADED): procedure semantics used by nf/hss,
//     nf/icscf, nf/scscf.
//   - TS 29.229 "Cx and Dx interfaces based on the Diameter protocol;
//     protocol details" (UNLOADED): command codes §6.1, AVP codes
//     §6.3, Experimental-Result-Code values §6.2.
//
// Wire format (RFC 6733 §3):
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|    Version    |                 Message Length                |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	| Command Flags |                  Command Code                 |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                         Application-ID                        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                      Hop-by-Hop Identifier                    |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                      End-to-End Identifier                    |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|  AVPs ...
//
// AVP (§4.1): Code(4) Flags(1) Length(3) [Vendor-ID(4) when V set]
// Data, padded to a 4-octet boundary (padding excluded from Length).
package diameter

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Command flags (RFC 6733 §3).
const (
	FlagRequest    = 0x80 // R
	FlagProxiable  = 0x40 // P
	FlagError      = 0x20 // E
	FlagRetransmit = 0x10 // T
)

// AVP flags (RFC 6733 §4.1).
const (
	AvpFlagVendor    = 0x80 // V
	AvpFlagMandatory = 0x40 // M
)

// Vendor3GPP is IANA enterprise number 10415 (3GPP).
const Vendor3GPP = 10415

// Application IDs.
const (
	AppBase = 0        // base protocol (CER/DWR/DPR)
	AppCx   = 16777216 // 3GPP Cx (TS 29.229 §5)
	AppSh   = 16777217 // 3GPP Sh (TS 29.329 §5)
)

// Base-protocol command codes (RFC 6733 §3.1).
const (
	CmdCapabilitiesExchange = 257 // CER/CEA §5.3
	CmdDeviceWatchdog       = 280 // DWR/DWA §5.5
	CmdDisconnectPeer       = 282 // DPR/DPA §5.4
)

// Cx command codes (TS 29.229 §6.1: all four share the code space
// 300–303 allocated to the Cx application).
const (
	CmdUserAuthorization       = 300 // UAR/UAA — TS 29.228 §6.1.1
	CmdServerAssignment        = 301 // SAR/SAA — TS 29.228 §6.1.2
	CmdLocationInfo            = 302 // LIR/LIA — TS 29.228 §6.1.4
	CmdMultimediaAuth          = 303 // MAR/MAA — TS 29.228 §6.3
	CmdRegistrationTermination = 304 // RTR/RTA — TS 29.228 §6.1.7 (HSS → S-CSCF)
	CmdPushProfile             = 305 // PPR/PPA — TS 29.228 §6.1.2.1 (HSS → S-CSCF)
)

// Sh command codes (TS 29.329 §6.1).
const (
	CmdUserData         = 306 // UDR/UDA
	CmdProfileUpdate    = 307 // PUR/PUA
	CmdSubscribeNotif   = 308 // SNR/SNA
	CmdPushNotification = 309 // PNR/PNA
)

// Base AVP codes (RFC 6733 §4.5).
const (
	AvpUserName               = 1
	AvpResultCode             = 268
	AvpSessionID              = 263
	AvpOriginHost             = 264
	AvpOriginRealm            = 296
	AvpDestinationRealm       = 283
	AvpDestinationHost        = 293
	AvpAuthApplicationID      = 258
	AvpAcctApplicationID      = 259
	AvpVendorSpecificAppID    = 260
	AvpVendorID               = 266
	AvpProductName            = 269
	AvpHostIPAddress          = 257
	AvpSupportedVendorID      = 265
	AvpAuthSessionState       = 277
	AvpExperimentalResult     = 297
	AvpExperimentalResultCode = 298
	AvpErrorMessage           = 281
	AvpDisconnectCause        = 273
	AvpFailedAVP              = 279
)

// 3GPP Cx AVP codes (TS 29.229 §6.3, vendor 10415).
const (
	AvpVisitedNetworkID         = 600 // §6.3.1 Visited-Network-Identifier
	AvpPublicIdentity           = 601 // §6.3.2
	AvpServerName               = 602 // §6.3.3
	AvpServerCapabilities       = 603 // §6.3.4
	AvpMandatoryCapability      = 604 // §6.3.5
	AvpOptionalCapability       = 605 // §6.3.6
	AvpUserData                 = 606 // §6.3.7 (Cx user profile XML)
	AvpSIPNumberAuthItems       = 607 // §6.3.8
	AvpSIPAuthenticationScheme  = 608 // §6.3.9
	AvpSIPAuthenticate          = 609 // §6.3.10 (RAND ‖ AUTN)
	AvpSIPAuthorization         = 610 // §6.3.11 (XRES)
	AvpSIPAuthDataItem          = 612 // §6.3.13
	AvpSIPItemNumber            = 613 // §6.3.14
	AvpServerAssignmentType     = 614 // §6.3.15
	AvpDeregistrationReason     = 615 // §6.3.16
	AvpReasonCode               = 616 // §6.3.17
	AvpChargingInformation      = 618 // §6.3.19
	AvpUserAuthorizationType    = 623 // §6.3.24
	AvpUserDataAlreadyAvailable = 624 // §6.3.26
	AvpConfidentialityKey       = 625 // §6.3.27 (CK)
	AvpIntegrityKey             = 626 // §6.3.28 (IK)
	AvpAssociatedIdentities     = 632 // §6.3.33
	AvpPublicIdentityState      = 658 // (informational)

	// Sh AVPs (TS 29.329 §6.3, vendor 10415).
	AvpUserIdentity       = 700 // §6.3.1 grouped: Public-Identity | MSISDN
	AvpMSISDN             = 701 // §6.3.2
	AvpShUserData         = 702 // §6.3.3 Sh-Data (User-Data XML / repository blob)
	AvpDataReference      = 703 // §6.3.4 enumerated (see DR* below)
	AvpServiceIndication  = 704 // §6.3.5 keys a repository-data record
	AvpSubsReqType        = 705 // §6.3.6 Subscribe(0)/Unsubscribe(1)
	AvpRequestedDomain    = 706 // §6.3.7
	AvpCurrentLocation    = 707 // §6.3.8
	AvpExpiryTime         = 709 // §6.3.16 subscription expiry
	AvpSendDataIndication = 710 // §6.3.17
)

// Data-Reference values (TS 29.328 §6.3.1.1) — which slice of a
// subscriber's Sh data a UDR/SNR addresses.
const (
	DRRepositoryData        = 0
	DRIMSPublicIdentity     = 10
	DRIMSUserState          = 11
	DRSCSCFName             = 12
	DRInitialFilterCriteria = 13
	DRLocationInformation   = 14
	DRUserState             = 15
	DRChargingInformation   = 16
	DRMSISDN                = 17
)

// Subs-Req-Type values (TS 29.329 §6.3.6).
const (
	SubsReqSubscribe   = 0
	SubsReqUnsubscribe = 1
)

// Result codes.
const (
	ResultSuccess               = 2001 // RFC 6733 §7.1.2 DIAMETER_SUCCESS
	ResultCommandUnsupported    = 3001
	ResultUnableToDeliver       = 3002
	ResultAuthorizationRejected = 5003 // RFC 6733 §7.1.5 (base Result-Code space)
	ResultNoCommonApplication   = 5010 // RFC 6733 §5.3 CER/CEA capability mismatch
	ResultUnableToComply        = 5012

	// Experimental-Result-Code, vendor 10415 (TS 29.229 §6.2):
	ExpFirstRegistration              = 2001 // DIAMETER_FIRST_REGISTRATION
	ExpSubsequentRegistration         = 2002 // DIAMETER_SUBSEQUENT_REGISTRATION
	ExpUnregisteredService            = 2003 // DIAMETER_UNREGISTERED_SERVICE
	ExpServerSelection                = 2004 // DIAMETER_SUCCESS_SERVER_NAME_NOT_STORED
	ExpErrorUserUnknown               = 5001 // DIAMETER_ERROR_USER_UNKNOWN
	ExpErrorIdentitiesDontMatch       = 5002 // DIAMETER_ERROR_IDENTITIES_DONT_MATCH
	ExpErrorIdentityNotRegistered     = 5003 // DIAMETER_ERROR_IDENTITY_NOT_REGISTERED
	ExpErrorRoamingNotAllowed         = 5004 // DIAMETER_ERROR_ROAMING_NOT_ALLOWED
	ExpErrorIdentityAlreadyRegistered = 5005

	// Sh Experimental-Result-Codes (TS 29.329 §6.2).
	ExpErrorUserDataNotAvailable  = 4100 // DIAMETER_ERROR_USER_DATA_NOT_AVAILABLE
	ExpErrorPriorUpdateInProgress = 4101
	ExpErrorFeatureUnsupported    = 5011
	ExpErrorOperationNotAllowed   = 5101 // DIAMETER_ERROR_OPERATION_NOT_ALLOWED
	ExpErrorUserDataCannotBeRead  = 5102
	ExpErrorTooMuchData           = 5008
)

// Server-Assignment-Type enum (TS 29.229 §6.3.15).
const (
	SATNoAssignment          = 0
	SATRegistration          = 1
	SATReRegistration        = 2
	SATUnregisteredUser      = 3
	SATTimeoutDeregistration = 4
	SATUserDeregistration    = 5
	SATAdminDeregistration   = 8
	SATAuthFailure           = 9
	SATAuthTimeout           = 10
)

// User-Authorization-Type enum (TS 29.229 §6.3.24).
const (
	UATRegistration                = 0
	UATDeRegistration              = 1
	UATRegistrationAndCapabilities = 2
)

// AVP is one attribute-value pair.
type AVP struct {
	Code     uint32
	Flags    uint8
	VendorID uint32 // meaningful when Flags&AvpFlagVendor
	Data     []byte
}

// Message is one Diameter message.
type Message struct {
	Version  uint8 // always 1
	Flags    uint8
	Code     uint32 // 24-bit command code
	AppID    uint32
	HopByHop uint32
	EndToEnd uint32
	AVPs     []AVP
}

// ── AVP constructors ─────────────────────────────────────────────

// NewAVP builds a base (IETF) AVP with the M bit.
func NewAVP(code uint32, data []byte) AVP {
	return AVP{Code: code, Flags: AvpFlagMandatory, Data: data}
}

// New3GPP builds a vendor-specific AVP (V+M, vendor 10415) — the
// setting TS 29.229 §6.3 requires for all Cx AVPs.
func New3GPP(code uint32, data []byte) AVP {
	return AVP{Code: code, Flags: AvpFlagVendor | AvpFlagMandatory, VendorID: Vendor3GPP, Data: data}
}

func U32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// Grouped serializes inner AVPs as Grouped AVP data (RFC 6733 §4.4).
func Grouped(avps ...AVP) []byte {
	var b []byte
	for _, a := range avps {
		b = appendAVP(b, a)
	}
	return b
}

// ── Message helpers ──────────────────────────────────────────────

// IsRequest reports the R bit.
func (m *Message) IsRequest() bool { return m.Flags&FlagRequest != 0 }

// Get returns the first AVP with code (vendor-insensitive), or nil.
func (m *Message) Get(code uint32) *AVP {
	for i := range m.AVPs {
		if m.AVPs[i].Code == code {
			return &m.AVPs[i]
		}
	}
	return nil
}

// GetAll returns every AVP with code.
func (m *Message) GetAll(code uint32) []AVP {
	var out []AVP
	for _, a := range m.AVPs {
		if a.Code == code {
			out = append(out, a)
		}
	}
	return out
}

// Str returns the AVP data as string ("" when absent).
func (m *Message) Str(code uint32) string {
	if a := m.Get(code); a != nil {
		return string(a.Data)
	}
	return ""
}

// Uint returns the AVP data as uint32 (0 when absent/short).
func (m *Message) Uint(code uint32) uint32 {
	if a := m.Get(code); a != nil && len(a.Data) >= 4 {
		return binary.BigEndian.Uint32(a.Data)
	}
	return 0
}

// GroupedAVPs parses this AVP's data as a Grouped AVP.
func (a *AVP) GroupedAVPs() ([]AVP, error) {
	return decodeAVPs(a.Data)
}

// ResultOrExperimental extracts the outcome of an answer: prefers
// Result-Code, falls back to Experimental-Result/…-Code (the shape
// TS 29.229 answers use for Cx-specific outcomes).
func (m *Message) ResultOrExperimental() uint32 {
	if rc := m.Uint(AvpResultCode); rc != 0 {
		return rc
	}
	if er := m.Get(AvpExperimentalResult); er != nil {
		if inner, err := er.GroupedAVPs(); err == nil {
			for _, a := range inner {
				if a.Code == AvpExperimentalResultCode && len(a.Data) >= 4 {
					return binary.BigEndian.Uint32(a.Data)
				}
			}
		}
	}
	return 0
}

// ExperimentalResult builds the Experimental-Result grouped AVP
// (RFC 6733 §7.6 + TS 29.229 §6.2: vendor id + code).
func ExperimentalResult(code uint32) AVP {
	return NewAVP(AvpExperimentalResult, Grouped(
		NewAVP(AvpVendorID, U32(Vendor3GPP)),
		NewAVP(AvpExperimentalResultCode, U32(code)),
	))
}

// Answer creates the answer skeleton for a request: same code/app/
// hop-by-hop/end-to-end, R bit cleared (RFC 6733 §6.2).
func (m *Message) Answer() *Message {
	return &Message{
		Version:  1,
		Flags:    m.Flags &^ (FlagRequest | FlagError | FlagRetransmit),
		Code:     m.Code,
		AppID:    m.AppID,
		HopByHop: m.HopByHop,
		EndToEnd: m.EndToEnd,
	}
}

// ── Encode / Decode ──────────────────────────────────────────────

func appendAVP(b []byte, a AVP) []byte {
	hdrLen := 8
	if a.Flags&AvpFlagVendor != 0 {
		hdrLen = 12
	}
	length := hdrLen + len(a.Data)
	b = binary.BigEndian.AppendUint32(b, a.Code)
	b = append(b, a.Flags)
	b = append(b, byte(length>>16), byte(length>>8), byte(length))
	if a.Flags&AvpFlagVendor != 0 {
		b = binary.BigEndian.AppendUint32(b, a.VendorID)
	}
	b = append(b, a.Data...)
	for len(b)%4 != 0 { // §4: pad to 32-bit boundary
		b = append(b, 0)
	}
	return b
}

// Encode serializes the message.
func (m *Message) Encode() []byte {
	body := []byte{}
	for _, a := range m.AVPs {
		body = appendAVP(body, a)
	}
	total := 20 + len(body)
	b := make([]byte, 0, total)
	b = append(b, 1) // version
	b = append(b, byte(total>>16), byte(total>>8), byte(total))
	b = append(b, m.Flags)
	b = append(b, byte(m.Code>>16), byte(m.Code>>8), byte(m.Code))
	b = binary.BigEndian.AppendUint32(b, m.AppID)
	b = binary.BigEndian.AppendUint32(b, m.HopByHop)
	b = binary.BigEndian.AppendUint32(b, m.EndToEnd)
	return append(b, body...)
}

// Decode parses one complete message (caller frames via the length
// field — see peer.go readLoop).
func Decode(b []byte) (*Message, error) {
	if len(b) < 20 {
		return nil, errors.New("diameter: short header")
	}
	if b[0] != 1 {
		return nil, fmt.Errorf("diameter: bad version %d", b[0])
	}
	total := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if total != len(b) {
		return nil, fmt.Errorf("diameter: length %d ≠ buffer %d", total, len(b))
	}
	m := &Message{
		Version:  b[0],
		Flags:    b[4],
		Code:     uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7]),
		AppID:    binary.BigEndian.Uint32(b[8:]),
		HopByHop: binary.BigEndian.Uint32(b[12:]),
		EndToEnd: binary.BigEndian.Uint32(b[16:]),
	}
	avps, err := decodeAVPs(b[20:])
	if err != nil {
		return nil, err
	}
	m.AVPs = avps
	return m, nil
}

func decodeAVPs(b []byte) ([]AVP, error) {
	var out []AVP
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, errors.New("diameter: short AVP header")
		}
		a := AVP{
			Code:  binary.BigEndian.Uint32(b),
			Flags: b[4],
		}
		length := int(b[5])<<16 | int(b[6])<<8 | int(b[7])
		hdrLen := 8
		if a.Flags&AvpFlagVendor != 0 {
			if len(b) < 12 {
				return nil, errors.New("diameter: short vendor AVP")
			}
			a.VendorID = binary.BigEndian.Uint32(b[8:])
			hdrLen = 12
		}
		if length < hdrLen || length > len(b) {
			return nil, fmt.Errorf("diameter: AVP %d bad length %d", a.Code, length)
		}
		a.Data = append([]byte(nil), b[hdrLen:length]...)
		out = append(out, a)
		// Advance over padding.
		padded := (length + 3) &^ 3
		if padded > len(b) {
			padded = len(b)
		}
		b = b[padded:]
	}
	return out, nil
}
