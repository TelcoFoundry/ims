// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Service profile — Cx User-Data XML parsing and iFC evaluation.
//
// Spec anchors:
//   - TS 29.228 Annex B (UNLOADED) — IMSSubscription schema: the
//     ServiceProfile / InitialFilterCriteria / TriggerPoint / SPT
//     model. Implemented SPT types: Method, RequestURI (regex),
//     SIPHeader (header + content regex), SessionCase, and
//     SessionDescription (SDP line + content regex). Trigger points
//     evaluate as CNF or DNF over grouped, optionally-negated SPTs
//     (ConditionTypeCNF: 0 = CNF, 1 = DNF), with DefaultHandling.
//   - TS 23.218 §6.3 (UNLOADED) — iFC evaluation order: ascending
//     Priority, each matching criteria routes to its AS in turn;
//     DefaultHandling decides whether an AS failure is tolerated.
//   - TS 24.229 §5.4.3.2/§5.4.3.3 — where in originating/terminating
//     processing the iFC engine runs:
//     specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf.
package scscf

import (
	"encoding/xml"
	"regexp"
	"sort"

	"github.com/TelcoFoundry/ims/libs/sip"
)

// Session cases (TS 29.228 Annex B SessionCase enumeration).
const (
	CaseOriginating = 0
	CaseTerminating = 1
)

// DefaultHandling values (TS 29.228 Annex B.2.1).
const (
	SessionContinued  = 0
	SessionTerminated = 1
)

// ServiceProfile is the parsed, evaluation-ready profile.
type ServiceProfile struct {
	PrivateID  string      `json:"privateId"`
	Identities []string    `json:"identities"`
	IFCs       []ParsedIFC `json:"ifcs"` // sorted by ascending priority
}

// ParsedSPT is one Service Point Trigger.
type ParsedSPT struct {
	Negated     bool   `json:"neg,omitempty"`
	Group       int    `json:"grp,omitempty"`
	Method      string `json:"method,omitempty"`
	SessionCase *int   `json:"sc,omitempty"`
	RequestURI  string `json:"ruri,omitempty"` // regex
	Header      string `json:"hdr,omitempty"`
	Content     string `json:"content,omitempty"` // regex
	SDPLine     string `json:"sdp,omitempty"`
}

// ParsedIFC is one InitialFilterCriteria.
type ParsedIFC struct {
	Priority        int         `json:"priority"`
	DNF             bool        `json:"dnf,omitempty"`
	DefaultHandling int         `json:"dh,omitempty"`
	SPTs            []ParsedSPT `json:"spts"`
	AS              string      `json:"as"`
}

// ── XML shapes (TS 29.228 Annex B document) ───────────────────────

type xmlSPT struct {
	ConditionNegated int     `xml:"ConditionNegated"`
	Group            []int   `xml:"Group"`
	Method           string  `xml:"Method"`
	SessionCase      *int    `xml:"SessionCase"`
	RequestURI       string  `xml:"RequestURI"`
	SIPHeader        *xmlHdr `xml:"SIPHeader"`
	SessionDesc      *xmlSD  `xml:"SessionDescription"`
}

type xmlHdr struct {
	Header  string `xml:"Header"`
	Content string `xml:"Content"`
}

type xmlSD struct {
	Line    string `xml:"Line"`
	Content string `xml:"Content"`
}

type xmlIMSSubscription struct {
	PrivateID      string `xml:"PrivateID"`
	ServiceProfile []struct {
		PublicIdentity []struct {
			Identity string `xml:"Identity"`
		} `xml:"PublicIdentity"`
		InitialFilterCriteria []struct {
			Priority     int `xml:"Priority"`
			TriggerPoint struct {
				ConditionTypeCNF int      `xml:"ConditionTypeCNF"`
				SPT              []xmlSPT `xml:"SPT"`
			} `xml:"TriggerPoint"`
			ApplicationServer struct {
				ServerName      string `xml:"ServerName"`
				DefaultHandling int    `xml:"DefaultHandling"`
			} `xml:"ApplicationServer"`
		} `xml:"InitialFilterCriteria"`
	} `xml:"ServiceProfile"`
}

// ParseUserData parses the Cx User-Data document from an SAA.
func ParseUserData(raw []byte) (*ServiceProfile, error) {
	var doc xmlIMSSubscription
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	sp := &ServiceProfile{PrivateID: doc.PrivateID}
	for _, prof := range doc.ServiceProfile {
		for _, pi := range prof.PublicIdentity {
			sp.Identities = append(sp.Identities, pi.Identity)
		}
		for _, ifc := range prof.InitialFilterCriteria {
			p := ParsedIFC{
				Priority:        ifc.Priority,
				DNF:             ifc.TriggerPoint.ConditionTypeCNF == 1,
				DefaultHandling: ifc.ApplicationServer.DefaultHandling,
				AS:              ifc.ApplicationServer.ServerName,
			}
			for _, spt := range ifc.TriggerPoint.SPT {
				ps := ParsedSPT{
					Negated:     spt.ConditionNegated == 1,
					Method:      spt.Method,
					SessionCase: spt.SessionCase,
					RequestURI:  spt.RequestURI,
				}
				if len(spt.Group) > 0 {
					ps.Group = spt.Group[0]
				}
				if spt.SIPHeader != nil {
					ps.Header = spt.SIPHeader.Header
					ps.Content = spt.SIPHeader.Content
				}
				if spt.SessionDesc != nil {
					ps.SDPLine = spt.SessionDesc.Line
					ps.Content = spt.SessionDesc.Content
				}
				p.SPTs = append(p.SPTs, ps)
			}
			// An empty trigger point matches everything (an
			// unconditional AS).
			sp.IFCs = append(sp.IFCs, p)
		}
	}
	sort.Slice(sp.IFCs, func(i, j int) bool { return sp.IFCs[i].Priority < sp.IFCs[j].Priority })
	return sp, nil
}

// evalSPT evaluates one SPT against the request (pre-negation).
func evalSPT(s ParsedSPT, req *sip.SipRequest, sessionCase int) bool {
	switch {
	case s.Method != "":
		return req.Method == s.Method
	case s.SessionCase != nil:
		return *s.SessionCase == sessionCase
	case s.RequestURI != "":
		return regexMatch(s.Content, req.RequestURI) || regexMatch(s.RequestURI, req.RequestURI)
	case s.Header != "":
		// Match any value of the header against Content ("" = header
		// merely present).
		vals := req.GetHeaderValues(s.Header)
		if s.Content == "" {
			return len(vals) > 0
		}
		for _, v := range vals {
			if regexMatch(s.Content, v) {
				return true
			}
		}
		return false
	case s.SDPLine != "":
		// The presence of an SDP line matching the prefix; Content, if
		// set, must also match somewhere in the body.
		if !bodyHasLinePrefix(req.Body, s.SDPLine) {
			return false
		}
		return s.Content == "" || regexMatch(s.Content, req.Body)
	}
	return true // empty SPT
}

// Matches evaluates the full trigger point (CNF or DNF over groups).
func (f *ParsedIFC) Matches(req *sip.SipRequest, sessionCase int) bool {
	if len(f.SPTs) == 0 {
		return true // unconditional
	}
	// Bucket SPTs by group, evaluating each with its negation.
	groups := map[int][]bool{}
	order := []int{}
	for _, s := range f.SPTs {
		v := evalSPT(s, req, sessionCase)
		if s.Negated {
			v = !v
		}
		if _, seen := groups[s.Group]; !seen {
			order = append(order, s.Group)
		}
		groups[s.Group] = append(groups[s.Group], v)
	}
	if f.DNF {
		// DNF: OR of groups, each group is AND of its SPTs.
		for _, g := range order {
			if andAll(groups[g]) {
				return true
			}
		}
		return false
	}
	// CNF: AND of groups, each group is OR of its SPTs.
	for _, g := range order {
		if !orAny(groups[g]) {
			return false
		}
	}
	return true
}

func andAll(v []bool) bool {
	for _, b := range v {
		if !b {
			return false
		}
	}
	return true
}

func orAny(v []bool) bool {
	for _, b := range v {
		if b {
			return true
		}
	}
	return false
}

func regexMatch(pattern, s string) bool {
	if pattern == "" {
		return false
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(s)
}

func bodyHasLinePrefix(body, prefix string) bool {
	i := 0
	for i < len(body) {
		// find line
		j := i
		for j < len(body) && body[j] != '\n' && body[j] != '\r' {
			j++
		}
		line := body[i:j]
		if len(line) >= len(prefix) && line[:len(prefix)] == prefix {
			return true
		}
		for j < len(body) && (body[j] == '\n' || body[j] == '\r') {
			j++
		}
		i = j
	}
	return false
}

// NextIFC returns the first iFC at or after index whose trigger point
// matches the request in this session case, and its position+1 for
// the ODI continuation. Returns (nil, _) when no further iFC matches —
// session processing then proceeds to routing (TS 23.218 §6.3).
func (sp *ServiceProfile) NextIFC(index int, req *sip.SipRequest, sessionCase int) (*ParsedIFC, int) {
	for i := index; i < len(sp.IFCs); i++ {
		f := sp.IFCs[i]
		if f.AS == "" {
			continue
		}
		if f.Matches(req, sessionCase) {
			return &f, i + 1
		}
	}
	return nil, len(sp.IFCs)
}
