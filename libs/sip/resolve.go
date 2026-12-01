// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// RFC 3263 — Locating SIP Servers.
//
// Spec anchor: RFC 3263 (UNLOADED — cited from TS 24.229 §4.2A which
// requires CSCFs to use RFC 3263 procedures; RFC 3261 §8.1.2 defers
// to it). Implemented selection order for a next-hop URI:
//
//  1. Static override table (lab/operator pinning — the moral
//     equivalent of the operator's own authoritative DNS zone).
//  2. Numeric IP in the URI host → use it directly; port defaults to
//     5060 (RFC 3263 §4.2: "If the TARGET was a numeric IP address,
//     the client uses that address").
//  3. Explicit port present → skip NAPTR/SRV, do address lookup only
//     (RFC 3263 §4.2: "If the TARGET was not a numeric IP address,
//     but a port is present in the URI, the client performs an A or
//     AAAA record lookup").
//  4. NAPTR "SIP+D2U"/"SIP+D2T" (§4.1) via the configured DNS server,
//     then SRV on the replacement.
//  5. SRV _sip._udp.<domain> (§4.1's prescribed fallback when no
//     NAPTR records are found).
//  6. A/AAAA on the bare domain, port 5060 (§4.2 step 3).
//
// The transport decision is pinned to UDP in this build profile; the
// NAPTR service-field filter keeps only D2U. TCP for oversize
// messages (RFC 3261 §18.1.1 MTU rule) is tracked in SPECS.md as a
// deliberate deferral.
package sip

import (
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/TelcoFoundry/ims/libs/dnslite"
)

// Resolver locates the next-hop address for a SIP URI.
type Resolver struct {
	// Static maps "host" or "host:port" → "ip:port". Highest
	// precedence. Populated from IMS_STATIC_HOSTS.
	Static map[string]string
	// DNSServer is "ip:port" of the (lab) DNS. Empty disables
	// NAPTR/SRV and falls straight to net.LookupHost.
	DNSServer string
}

// ParseStaticHosts parses "a=1.2.3.4:5060,b=..." into a Static map.
func ParseStaticHosts(env string) map[string]string {
	m := map[string]string{}
	for _, pair := range strings.Split(env, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		if eq := strings.Index(pair, "="); eq > 0 {
			m[strings.ToLower(pair[:eq])] = pair[eq+1:]
		}
	}
	return m
}

// Resolve returns the best next-hop address for the URI (the first
// of ResolveAll's ordered candidates).
func (r *Resolver) Resolve(u URI) (*net.UDPAddr, error) {
	cands, err := r.ResolveAll(u)
	if err != nil {
		return nil, err
	}
	return cands[0], nil
}

// ResolveAll returns the ordered next-hop candidates for the URI
// (RFC 3263): SRV priority ascending, weighted-random within a
// priority (RFC 2782), then A records. The transaction layer can
// try the next candidate when one fails (§4.3 failover).
func (r *Resolver) ResolveAll(u URI) ([]*net.UDPAddr, error) {
	host, port := u.Host, u.Port

	// 1. Static override.
	if r.Static != nil {
		if v, ok := r.Static[strings.ToLower(host)+":"+strconv.Itoa(port)]; ok && port != 0 {
			a, err := net.ResolveUDPAddr("udp", v)
			return oneAddr(a, err)
		}
		if v, ok := r.Static[strings.ToLower(host)]; ok {
			a, err := net.ResolveUDPAddr("udp", v)
			return oneAddr(a, err)
		}
	}
	// 2. Numeric IP.
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if port == 0 {
			port = 5060
		}
		return []*net.UDPAddr{{IP: ip, Port: port}}, nil
	}
	// 3. Explicit port → address lookup only.
	if port != 0 {
		a, err := r.lookupA(host, port)
		return oneAddr(a, err)
	}
	// 4/5. NAPTR → SRV, then direct SRV — weighted candidate list.
	if r.DNSServer != "" {
		if cands := r.srvCandidates(r.naptrToSRV(host)); len(cands) > 0 {
			return cands, nil
		}
		if cands := r.srvCandidates("_sip._udp." + host); len(cands) > 0 {
			return cands, nil
		}
	}
	// 6. A/AAAA, default port.
	a, err := r.lookupA(host, 5060)
	return oneAddr(a, err)
}

func oneAddr(a *net.UDPAddr, err error) ([]*net.UDPAddr, error) {
	if err != nil {
		return nil, err
	}
	return []*net.UDPAddr{a}, nil
}

// naptrToSRV resolves a NAPTR set (RFC 3403 §4.1: order asc, then
// preference asc) to the SRV owner name of the first usable UDP entry,
// or "" when there is none.
func (r *Resolver) naptrToSRV(domain string) string {
	answers, err := dnslite.Query(r.DNSServer, domain, dnslite.TypeNAPTR)
	if err != nil || len(answers) == 0 {
		return ""
	}
	sort.Slice(answers, func(i, j int) bool {
		if answers[i].Order != answers[j].Order {
			return answers[i].Order < answers[j].Order
		}
		return answers[i].Pref < answers[j].Pref
	})
	for _, rr := range answers {
		if rr.Type != dnslite.TypeNAPTR {
			continue
		}
		// "s" flag: replacement is an SRV name (RFC 3263 §4.1).
		if strings.EqualFold(rr.Services, "SIP+D2U") && strings.EqualFold(rr.Flags, "s") {
			return rr.Replacement
		}
	}
	return ""
}

// srvCandidates returns the SRV targets under name as an ordered
// next-hop list: priority ascending, and within one priority the RFC
// 2782 weighted-random order (each address lookup resolved to a
// UDPAddr). Unresolvable targets are skipped, not dropped from the
// failover order of their peers.
func (r *Resolver) srvCandidates(name string) []*net.UDPAddr {
	if name == "" {
		return nil
	}
	answers, err := dnslite.Query(r.DNSServer, name, dnslite.TypeSRV)
	if err != nil || len(answers) == 0 {
		return nil
	}
	var srv []dnslite.RR
	for _, rr := range answers {
		if rr.Type == dnslite.TypeSRV && rr.Target != "" {
			srv = append(srv, rr)
		}
	}
	ordered := orderSRV(srv)
	var out []*net.UDPAddr
	for _, rr := range ordered {
		if addr, err := r.lookupAVia(rr.Target, int(rr.Port)); err == nil {
			out = append(out, addr)
		}
	}
	return out
}

// orderSRV sorts SRV records into the try order of RFC 2782: priority
// ascending, and within each priority a weighted shuffle where a
// record is chosen with probability proportional to its weight among
// the not-yet-chosen records of that priority (weight-0 records are
// eligible, just least likely to lead).
func orderSRV(recs []dnslite.RR) []dnslite.RR {
	byPrio := map[uint16][]dnslite.RR{}
	var prios []int
	for _, rr := range recs {
		if _, seen := byPrio[rr.Priority]; !seen {
			prios = append(prios, int(rr.Priority))
		}
		byPrio[rr.Priority] = append(byPrio[rr.Priority], rr)
	}
	sort.Ints(prios)
	var out []dnslite.RR
	for _, p := range prios {
		out = append(out, weightedShuffle(byPrio[uint16(p)])...)
	}
	return out
}

// weightedShuffle draws the records of one priority in RFC 2782 order:
// repeatedly pick from the remaining set with probability
// weight/sum(weights), removing each pick. O(n²), but a priority group
// is tiny.
func weightedShuffle(group []dnslite.RR) []dnslite.RR {
	rem := append([]dnslite.RR(nil), group...)
	out := make([]dnslite.RR, 0, len(rem))
	for len(rem) > 0 {
		sum := 0
		for _, rr := range rem {
			sum += int(rr.Weight)
		}
		pick := 0
		if sum > 0 {
			// Running-sum select: RFC 2782's "select the record whose
			// running total is the first >= a uniform draw in [0,sum]".
			draw := rand.Intn(sum + 1)
			run := 0
			for i, rr := range rem {
				run += int(rr.Weight)
				if run >= draw {
					pick = i
					break
				}
			}
		} else {
			// All weights zero: order is unspecified — pick uniformly.
			pick = rand.Intn(len(rem))
		}
		out = append(out, rem[pick])
		rem = append(rem[:pick], rem[pick+1:]...)
	}
	return out
}

// lookupAVia resolves an SRV target: first against the lab DNS
// (A records it is authoritative for), then the system resolver.
func (r *Resolver) lookupAVia(host string, port int) (*net.UDPAddr, error) {
	if r.DNSServer != "" {
		if answers, err := dnslite.Query(r.DNSServer, host, dnslite.TypeA); err == nil {
			for _, rr := range answers {
				if rr.Type == dnslite.TypeA && rr.IP != nil {
					return &net.UDPAddr{IP: rr.IP, Port: port}, nil
				}
			}
		}
	}
	return r.lookupA(host, port)
}

func (r *Resolver) lookupA(host string, port int) (*net.UDPAddr, error) {
	// Static map can also satisfy bare-host lookups reached via
	// explicit-port path.
	if r.Static != nil {
		if v, ok := r.Static[strings.ToLower(host)]; ok {
			a, err := net.ResolveUDPAddr("udp", v)
			if err == nil {
				return &net.UDPAddr{IP: a.IP, Port: port}, nil
			}
		}
	}
	if r.DNSServer != "" {
		if answers, err := dnslite.Query(r.DNSServer, host, dnslite.TypeA); err == nil {
			for _, rr := range answers {
				if rr.Type == dnslite.TypeA && rr.IP != nil {
					return &net.UDPAddr{IP: rr.IP, Port: port}, nil
				}
			}
		}
	}
	ips, err := net.LookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("sip: cannot resolve %q: %w", host, err)
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
	}
	return nil, fmt.Errorf("sip: no usable address for %q", host)
}
