// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SIP / SIPS / tel URI parsing.
//
// Spec anchors:
//   - RFC 3261 §19.1 "SIP and SIPS Uniform Resource Indicators" —
//     specs/ietf/rfc3261.txt (component syntax, parameters).
//   - RFC 3966 "The tel URI for Telephone Numbers" (UNLOADED —
//     cited for the tel: scheme and phone-context parameter; the
//     subset implemented here is what TS 24.229 §5.1.2A requires a
//     CSCF to route on).
//   - TS 23.003 §13 "Identification within the IM CN subsystem" —
//     specs/3gpp/numbering/ts_123003v190600p__Numbering-IMPI-IMPU.pdf
//     (IMPI is a NAI; IMPU is a SIP URI or tel URI; home network
//     domain derivation ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org).
//
// The parser is tolerant on input (angle brackets, display names,
// header params after the URI) and strict on output: String() always
// renders a canonical form.
package sip

import (
	"fmt"
	"strconv"
	"strings"
)

// URI is a parsed SIP/SIPS/tel URI.
type URI struct {
	Scheme string // "sip", "sips", "tel"
	User   string // user part ("alice", "+14085551234"); tel: number lives here
	Host   string // empty for tel: URIs
	Port   int    // 0 = unspecified
	// Params are the URI parameters (";transport=tcp;lr"). Keys
	// lowercased; valueless params map to "".
	Params map[string]string
}

// ParseURI parses a SIP/SIPS/tel URI. It accepts a bare URI only —
// use ParseAddress for name-addr forms ("Alice" <sip:...>;tag=x).
func ParseURI(s string) (URI, error) {
	s = strings.TrimSpace(s)
	u := URI{Params: map[string]string{}}
	switch {
	case strings.HasPrefix(s, "sip:"):
		u.Scheme, s = "sip", s[4:]
	case strings.HasPrefix(s, "sips:"):
		u.Scheme, s = "sips", s[5:]
	case strings.HasPrefix(s, "tel:"):
		u.Scheme, s = "tel", s[4:]
	case strings.HasPrefix(s, "urn:"):
		// RFC 5031 service URNs (urn:service:sos…) — a legal
		// Request-URI for emergency sessions (TS 24.229 §5.2.10).
		// The whole NSS rides in User; no host/port semantics.
		u.Scheme = "urn"
		u.User = s[4:]
		return u, nil
	default:
		return u, fmt.Errorf("sip: unsupported URI scheme in %q", s)
	}

	// Split off URI parameters (";" outside userinfo, but "@" comes
	// first so split on "@" before ";").
	if u.Scheme == "tel" {
		// tel:+14085551234;phone-context=example.com
		numAndParams := strings.SplitN(s, ";", 2)
		u.User = numAndParams[0]
		if len(numAndParams) == 2 {
			parseParams(numAndParams[1], u.Params)
		}
		return u, nil
	}

	hostPart := s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		userinfo := s[:at]
		// Strip a password if present (deprecated by §19.1.1; we
		// never propagate it).
		if colon := strings.Index(userinfo, ":"); colon >= 0 {
			userinfo = userinfo[:colon]
		}
		u.User = userinfo
		hostPart = s[at+1:]
	}
	if semi := strings.Index(hostPart, ";"); semi >= 0 {
		parseParams(hostPart[semi+1:], u.Params)
		hostPart = hostPart[:semi]
	}
	// Headers component ("?h=v") — parsed off and ignored: a proxy
	// must not act on URI headers (§19.1.5).
	if q := strings.Index(hostPart, "?"); q >= 0 {
		hostPart = hostPart[:q]
	}
	// IPv6 reference "[::1]:5060"
	if strings.HasPrefix(hostPart, "[") {
		end := strings.Index(hostPart, "]")
		if end < 0 {
			return u, fmt.Errorf("sip: unterminated IPv6 literal in %q", s)
		}
		u.Host = hostPart[:end+1]
		rest := hostPart[end+1:]
		if strings.HasPrefix(rest, ":") {
			p, err := strconv.Atoi(rest[1:])
			if err != nil {
				return u, fmt.Errorf("sip: bad port in %q", s)
			}
			u.Port = p
		}
	} else if colon := strings.Index(hostPart, ":"); colon >= 0 {
		u.Host = hostPart[:colon]
		p, err := strconv.Atoi(hostPart[colon+1:])
		if err != nil {
			return u, fmt.Errorf("sip: bad port in %q", s)
		}
		u.Port = p
	} else {
		u.Host = hostPart
	}
	if u.Host == "" {
		return u, fmt.Errorf("sip: empty host in %q", s)
	}
	return u, nil
}

func parseParams(s string, into map[string]string) {
	for _, p := range strings.Split(s, ";") {
		if p == "" {
			continue
		}
		if eq := strings.Index(p, "="); eq >= 0 {
			into[strings.ToLower(p[:eq])] = p[eq+1:]
		} else {
			into[strings.ToLower(p)] = ""
		}
	}
}

// String renders the canonical URI form.
func (u URI) String() string {
	var sb strings.Builder
	sb.WriteString(u.Scheme)
	sb.WriteString(":")
	if u.Scheme == "tel" || u.Scheme == "urn" {
		sb.WriteString(u.User)
	} else {
		if u.User != "" {
			sb.WriteString(u.User)
			sb.WriteString("@")
		}
		sb.WriteString(u.Host)
		if u.Port != 0 {
			sb.WriteString(":")
			sb.WriteString(strconv.Itoa(u.Port))
		}
	}
	// Deterministic param order for test stability.
	keys := make([]string, 0, len(u.Params))
	for k := range u.Params {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		sb.WriteString(";")
		sb.WriteString(k)
		if v := u.Params[k]; v != "" {
			sb.WriteString("=")
			sb.WriteString(v)
		}
	}
	return sb.String()
}

// IsTel reports whether this is a tel URI (routed via ENUM,
// TS 24.229 §5.4.3.2 step 10 / RFC 6116).
func (u URI) IsTel() bool { return u.Scheme == "tel" }

// HasLR reports the loose-routing indicator (RFC 3261 §19.1.1 "lr").
func (u URI) HasLR() bool { _, ok := u.Params["lr"]; return ok }

// Address is a name-addr / addr-spec with header parameters — the
// shape of From/To/Contact/Route/Record-Route/Path/Service-Route
// header values (RFC 3261 §20.10 et al.).
type Address struct {
	Display string
	URI     URI
	// Params are HEADER parameters (";tag=...", ";expires=...") —
	// distinct from URI parameters, which live inside the <>.
	Params map[string]string
}

// ParseAddress parses `"Bob" <sips:bob@biloxi.com>;tag=a48s` or a
// bare addr-spec `sip:bob@biloxi.com;tag=a48s`. Per RFC 3261 §20:
// with <>, params after ">" are header params; without <>, params
// belong to the URI EXCEPT that From/To in practice put tag after a
// bare URI — callers that care pass through <> forms, which is what
// this stack always emits.
func ParseAddress(s string) (Address, error) {
	a := Address{Params: map[string]string{}}
	s = strings.TrimSpace(s)
	if lt := strings.Index(s, "<"); lt >= 0 {
		gt := strings.Index(s, ">")
		if gt < lt {
			return a, fmt.Errorf("sip: malformed name-addr %q", s)
		}
		a.Display = strings.Trim(strings.TrimSpace(s[:lt]), `"`)
		uri, err := ParseURI(s[lt+1 : gt])
		if err != nil {
			return a, err
		}
		a.URI = uri
		parseParams(strings.TrimPrefix(strings.TrimSpace(s[gt+1:]), ";"), a.Params)
		return a, nil
	}
	// Bare addr-spec. Split trailing header params conservatively:
	// only tag/expires/q are commonly bare — treat everything after
	// the first ";" following the host as URI params EXCEPT tag.
	uri, err := ParseURI(s)
	if err != nil {
		return a, err
	}
	if tag, ok := uri.Params["tag"]; ok {
		a.Params["tag"] = tag
		delete(uri.Params, "tag")
	}
	a.URI = uri
	return a, nil
}

// String renders name-addr form (always with <> — unambiguous).
func (a Address) String() string {
	var sb strings.Builder
	if a.Display != "" {
		fmt.Fprintf(&sb, "%q ", a.Display)
	}
	sb.WriteString("<")
	sb.WriteString(a.URI.String())
	sb.WriteString(">")
	keys := make([]string, 0, len(a.Params))
	for k := range a.Params {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		sb.WriteString(";")
		sb.WriteString(k)
		if v := a.Params[k]; v != "" {
			sb.WriteString("=")
			sb.WriteString(v)
		}
	}
	return sb.String()
}

// sortStrings is a tiny insertion sort to avoid importing sort in
// this hot path (n is 0–3 in practice).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
