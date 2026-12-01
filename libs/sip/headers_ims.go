// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// IMS-specific SIP headers and helpers.
//
// Spec anchors:
//   - TS 24.229 §7.2 "SIP headers" and §7.2A (P-header profile) —
//     specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf.
//   - RFC 3327 "Path" (UNLOADED): P-CSCF records the route to itself
//     for terminating requests during registration.
//   - RFC 3608 "Service-Route" (UNLOADED): S-CSCF tells the UE the
//     route for originating requests.
//   - RFC 3325 "P-Asserted-Identity / P-Preferred-Identity"
//     (UNLOADED): network-asserted identity inside the trust domain.
//   - RFC 3329 "Security Mechanism Agreement" (UNLOADED):
//     Security-Client / Security-Server / Security-Verify, used by
//     the P-CSCF for the sec-agree with the UE (TS 33.203 §7 — Annex
//     H profile; local PDF
//     specs/3gpp/security/ts_133203v190100p__IMS-Access-Security.pdf).
//   - RFC 7315 "P-* headers for 3GPP" (UNLOADED): P-Access-Network-
//     Info, P-Visited-Network-ID, P-Charging-Vector, P-Charging-
//     Function-Addresses, P-Associated-URI, P-Called-Party-ID.
//
// The UNLOADED RFCs are not in specs/ietf yet (see SPECS.md); the
// clause-level behaviour implemented against them is cross-checked
// with the corresponding TS 24.229 procedures, which ARE loaded.
package sip

// IMS header name constants (extends the base set in headers.go).
const (
	HdrPath                  = "Path"                          // RFC 3327
	HdrServiceRoute          = "Service-Route"                 // RFC 3608
	HdrRequire               = "Require"                       // RFC 3261 §20.32
	HdrSupported             = "Supported"                     // RFC 3261 §20.37
	HdrUnsupported           = "Unsupported"                   // RFC 3261 §20.40
	HdrAllow                 = "Allow"                         // RFC 3261 §20.5
	HdrEvent                 = "Event"                         // RFC 6665
	HdrMinExpires            = "Min-Expires"                   // RFC 3261 §20.23
	HdrPPreferredIdentity    = "P-Preferred-Identity"          // RFC 3325
	HdrPAccessNetworkInfo    = "P-Access-Network-Info"         // RFC 7315 §5.4
	HdrPVisitedNetworkID     = "P-Visited-Network-ID"          // RFC 7315 §5.3
	HdrPAssociatedURI        = "P-Associated-URI"              // RFC 7315 §5.1
	HdrPCalledPartyID        = "P-Called-Party-ID"             // RFC 7315 §5.2
	HdrPChargingFunctionAddr = "P-Charging-Function-Addresses" // RFC 7315 §5.6
	HdrPServedUser           = "P-Served-User"                 // RFC 5502
	HdrSecurityClient        = "Security-Client"               // RFC 3329 §2.3.1
	HdrSecurityServer        = "Security-Server"               // RFC 3329 §2.3.1
	HdrSecurityVerify        = "Security-Verify"               // RFC 3329 §2.3.1
	HdrPrivacy               = "Privacy"                       // RFC 3323
	HdrReasonHdr             = "Reason"                        // RFC 3326
	HdrUserAgent             = "User-Agent"
	HdrServer                = "Server"
	HdrSubscriptionState     = "Subscription-State" // RFC 6665 §8.2.3
	HdrAllowEvents           = "Allow-Events"       // RFC 6665 §8.2.2
	HdrRSeq                  = "RSeq"               // RFC 3262 §7.1
	HdrRAck                  = "RAck"               // RFC 3262 §7.2
	HdrSessionExpires        = "Session-Expires"    // RFC 4028 §4
	HdrMinSE                 = "Min-SE"             // RFC 4028 §3
	HdrReferTo               = "Refer-To"           // RFC 3515 §2.1
	HdrReferredBy            = "Referred-By"        // RFC 3892
	HdrSIPETag               = "SIP-ETag"           // RFC 3903 §11.3.1
	HdrSIPIfMatch            = "SIP-If-Match"       // RFC 3903 §11.3.2
)

// StatusText maps the response codes this core emits to their
// canonical reason phrases (RFC 3261 §21 + TS 24.229 usage).
func StatusText(code int) string {
	switch code {
	case 100:
		return "Trying"
	case 180:
		return "Ringing"
	case 183:
		return "Session Progress"
	case 200:
		return "OK"
	case 202:
		return "Accepted"
	case 300:
		return "Multiple Choices"
	case 302:
		return "Moved Temporarily"
	case 380:
		return "Alternative Service"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 407:
		return "Proxy Authentication Required"
	case 408:
		return "Request Timeout"
	case 416:
		return "Unsupported URI Scheme"
	case 420:
		return "Bad Extension"
	case 423:
		return "Interval Too Brief"
	case 433:
		return "Anonymity Disallowed" // RFC 5079
	case 480:
		return "Temporarily Unavailable"
	case 481:
		return "Call/Transaction Does Not Exist"
	case 482:
		return "Loop Detected"
	case 483:
		return "Too Many Hops"
	case 486:
		return "Busy Here"
	case 487:
		return "Request Terminated"
	case 488:
		return "Not Acceptable Here"
	case 489:
		return "Bad Event" // RFC 6665 §8.3.2
	case 491:
		return "Request Pending"
	case 494:
		return "Security Agreement Required" // RFC 3329 §6.4
	case 500:
		return "Server Internal Error"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Server Time-out"
	case 600:
		return "Busy Everywhere"
	case 603:
		return "Decline"
	case 604:
		return "Does Not Exist Anywhere"
	case 606:
		return "Not Acceptable"
	default:
		return "Unknown"
	}
}

// BuildResponse constructs a response to req with the mandatory
// copied headers per RFC 3261 §8.2.6.2: Via (all), From, To (tag
// added by caller if needed), Call-ID, CSeq.
func BuildResponse(req *SipRequest, code int) *SipResponse {
	resp := &SipResponse{
		SipMessage: SipMessage{Headers: map[string][]string{}},
		StatusCode: code,
		Reason:     StatusText(code),
	}
	for _, via := range req.GetHeaderValues(HdrVia) {
		resp.AddHeader(HdrVia, via, false)
	}
	if v := req.GetHeader(HdrFrom); v != "" {
		resp.SetHeader(HdrFrom, v)
	}
	if v := req.GetHeader(HdrTo); v != "" {
		resp.SetHeader(HdrTo, v)
	}
	if v := req.GetHeader(HdrCallID); v != "" {
		resp.SetHeader(HdrCallID, v)
	}
	if v := req.GetHeader(HdrCSeq); v != "" {
		resp.SetHeader(HdrCSeq, v)
	}
	resp.SetHeader(HdrContentLength, "0")
	return resp
}

// ToTag ensures the To header of resp carries a tag (RFC 3261
// §8.2.6.2: a UAS/registrar final response MUST have a To tag), and
// returns it. Idempotent: an existing tag is preserved.
func ToTag(resp *SipResponse) string {
	to := resp.GetHeader(HdrTo)
	if to == "" {
		return ""
	}
	if a, err := ParseAddress(to); err == nil {
		if t, ok := a.Params["tag"]; ok {
			return t
		}
	}
	tag := GenerateTag()
	resp.SetHeader(HdrTo, to+";tag="+tag)
	return tag
}

// TopVia returns the topmost Via value, or "".
func TopVia(m *SipMessage) string {
	vs := m.GetHeaderValues(HdrVia)
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// PopVia removes the topmost Via (a proxy forwarding a response
// upstream, RFC 3261 §16.7 step 3). Returns the removed value.
func PopVia(m *SipMessage) string {
	vs := m.GetHeaderValues(HdrVia)
	if len(vs) == 0 {
		return ""
	}
	top := vs[0]
	rest := vs[1:]
	for k := range m.Headers {
		if lower(k) == "via" || lower(k) == "v" {
			delete(m.Headers, k)
		}
	}
	for _, v := range rest {
		m.AddHeader(HdrVia, v, false)
	}
	return top
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// CSeqParts splits "314159 INVITE" into (number-string, method).
func CSeqParts(m *SipMessage) (string, string) {
	cs := m.GetHeader(HdrCSeq)
	for i := 0; i < len(cs); i++ {
		if cs[i] == ' ' {
			return cs[:i], trimSpace(cs[i+1:])
		}
	}
	return cs, ""
}
