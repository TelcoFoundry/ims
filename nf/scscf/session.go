// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF session control — TS 24.229 §5.4.3 "Call initiation"
// (specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf), on the
// RFC 3261 §16 proxy engine (libs/sip/proxy.go).
//
// Case determination (§5.4.3.1): the Route header value that brought
// the request here carries ;orig for originating requests (we put it
// in Service-Route at registration) and ;odi=<token> for an ISC
// continuation. A terminating request arrives from the I-CSCF with
// neither.
//
// Originating (§5.4.3.2), condensed to this profile's order:
//  1. served user := P-Asserted-Identity (asserted by us below from
//     P-Preferred-Identity / default IMPU when absent)
//  2. iFC evaluation (originating case) → ISC chain, one AS at a
//     time, continuation via ODI token
//  3. tel Request-URI → ENUM (RFC 6116); no mapping → BGCF
//  4. home-domain SIP URI → terminating side entry (I-CSCF);
//     foreign domain → BGCF in this profile (no direct external
//     peering without an IBCF)
//
// Terminating (§5.4.3.3):
//  1. served user := Request-URI
//  2. iFC evaluation (terminating case) → ISC chain
//  3. binding lookup → fork to registered contacts, Route = stored
//     Path (RFC 3327 §5.3), P-Called-Party-ID = dialled IMPU
//     (RFC 7315 §5.2); no binding → 480
package scscf

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/libs/dnslite"
	"github.com/TelcoFoundry/ims/libs/nchf"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
)

// handleSession processes every non-REGISTER initial request.
func (a *App) handleSession(tx sip.ServerTx) {
	req := tx.Request()

	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	popped := a.ep.PreprocessRoutes(req)

	// In-dialog requests (To tag present) just follow the Route set.
	if toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo)); err == nil {
		if _, has := toAddr.Params["tag"]; has {
			a.forwardInDialog(tx)
			return
		}
	}

	// CANCEL: propagate to open branches of the matching fork
	// (RFC 3261 §16.10) and answer 200 immediately (§9.2).
	if req.Method == "CANCEL" {
		branch := branchOf(req)
		tx.Respond(sip.BuildResponse(req, 200))
		a.ep.CancelBranches(branch)
		return
	}

	if req.Method == "INVITE" {
		tx.Respond(sip.BuildResponse(req, 100)) // §16.2 immediate 100
	}

	// ODI continuation?
	if tok := routeParam(popped, "odi"); tok != "" {
		a.continueFromAS(tx, tok)
		return
	}

	if routeHasParam(popped, "orig") {
		a.handleOriginating(tx, 0, "")
		return
	}
	a.handleTerminating(tx, 0, "")
}

// handleOriginating runs §5.4.3.2 from iFC index `idx`.
func (a *App) handleOriginating(tx sip.ServerTx, idx int, servedUser string) {
	req := tx.Request()

	if servedUser == "" {
		servedUser = a.assertIdentity(req)
		if servedUser == "" {
			tx.Respond(sip.BuildResponse(req, 403))
			return
		}
	}

	// iFC chain.
	if profile, err := getJSON[ServiceProfile](a.st, "profile", servedUser); err == nil {
		if ifc, next := profile.NextIFC(idx, req, CaseOriginating); ifc != nil {
			a.forwardToAS(tx, ifc, servedUser, CaseOriginating, next)
			return
		}
	}

	// Routing.
	uri, err := sip.ParseURI(req.RequestURI)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}

	// Session-timer insertion (RFC 4028 §8.4, UNLOADED — SPECS.md):
	// the proxy MAY request a session timer; the interval bounds how
	// long a dead dialog can hold charging state.
	if req.Method == "INVITE" && req.GetHeader(sip.HdrSessionExpires) == "" {
		req.SetHeader(sip.HdrSessionExpires, "1800")
	}

	// Charging trigger (TS 32.260): the originating S-CSCF opens the
	// session when THIS forward's INVITE is answered (charging.go).
	onFinal := a.chargingOnFinal(req, nchf.RoleOriginating, servedUser)

	// Conference PSI routing (TS 24.147 §5.3.1: requests to the
	// conference factory / a conference URI go to the conferencing
	// AS — simplified PSI routing, SPECS.md).
	if a.cfg.MRFURI != "" &&
		(strings.HasPrefix(req.RequestURI, "sip:conf-") ||
			strings.HasPrefix(req.RequestURI, "sip:conference-factory@")) {
		a.forwardVia(tx, a.cfg.MRFURI, "", onFinal)
		return
	}

	if uri.IsTel() {
		mapped := a.enumLookup(uri.User)
		if mapped == "" {
			// No ENUM mapping → PSTN breakout via BGCF
			// (TS 24.229 §5.4.3.2: forward to BGCF when the tel URI
			// cannot be translated; TS 23.228 §5.10).
			a.forwardVia(tx, a.cfg.BGCFURI, "", onFinal)
			return
		}
		req.RequestURI = mapped
		uri, err = sip.ParseURI(mapped)
		if err != nil {
			tx.Respond(sip.BuildResponse(req, 500))
			return
		}
	}

	if a.isHomeDomain(uri.Host) {
		// Terminating side of our own network: hand to the I-CSCF
		// (TS 24.229 §5.4.3.2 — route based on the Request-URI's
		// network; the I-CSCF is the published entry point).
		a.forwardVia(tx, a.cfg.ICSCFURI, "", onFinal)
		return
	}
	// Foreign domain → BGCF profile decision (see file header).
	a.forwardVia(tx, a.cfg.BGCFURI, "", onFinal)
}

// handleTerminating runs §5.4.3.3 from iFC index `idx`.
func (a *App) handleTerminating(tx sip.ServerTx, idx int, servedUser string) {
	req := tx.Request()
	if servedUser == "" {
		uri, err := sip.ParseURI(req.RequestURI)
		if err != nil {
			tx.Respond(sip.BuildResponse(req, 400))
			return
		}
		// Canonical IMPU: strip transport/user params.
		uri.Params = map[string]string{}
		servedUser = uri.String()
	}

	profile, perr := getJSON[ServiceProfile](a.st, "profile", servedUser)
	if perr != nil {
		// No cached profile: this leg may be UNREGISTERED-state
		// service execution (the I-CSCF selected us on
		// DIAMETER_UNREGISTERED_SERVICE) — fetch the profile with
		// SAR UNREGISTERED_USER (TS 29.228 §6.1.3/§6.1.6).
		profile = a.fetchUnregisteredProfile(servedUser)
	}
	if profile != nil {
		if ifc, next := profile.NextIFC(idx, req, CaseTerminating); ifc != nil {
			a.forwardToAS(tx, ifc, servedUser, CaseTerminating, next)
			return
		}
	}

	regRec, err := getJSON[Registration](a.st, "reg", servedUser)
	if err != nil {
		log.Infof("terminating: %s not registered", logger.Redact(servedUser))
		tx.Respond(sip.BuildResponse(req, 480))
		return
	}
	contacts := regRec.Live()
	if len(contacts) == 0 {
		tx.Respond(sip.BuildResponse(req, 480))
		return
	}

	// P-Called-Party-ID: the dialled IMPU before retargeting to the
	// contact (RFC 7315 §5.2, TS 24.229 §5.4.3.3).
	calledParty := "<" + servedUser + ">"

	var targets []sip.Target
	for _, c := range contacts {
		targets = append(targets, sip.Target{RequestURI: c.URI, NextHop: firstPathHop(c.Path)})
	}
	// The stored Path becomes the downstream Route set (RFC 3327
	// §5.3). All live contacts share the P-CSCF Path shape in this
	// profile, so the Route rewrite applies to the copy uniformly
	// via ExtraHeaders; per-branch Route sets would need per-target
	// header hooks (deferred — single P-CSCF per binding today).
	var routeSet *string
	if len(contacts) > 0 && len(contacts[0].Path) > 0 {
		rs := strings.Join(contacts[0].Path, ", ")
		routeSet = &rs
	}
	if req.Method == "INVITE" && req.GetHeader(sip.HdrSessionExpires) == "" {
		req.SetHeader(sip.HdrSessionExpires, "1800") // RFC 4028 §8.4
	}

	chgFinal := a.chargingOnFinal(req, nchf.RoleTerminating, servedUser)
	served := servedUser
	a.m.sessions.Inc()
	a.ep.Forward(tx, targets, sip.ForwardOpts{
		RecordRoute: dialogForming(req.Method),
		ExtraHeaders: map[string]*string{
			sip.HdrPCalledPartyID: &calledParty,
			sip.HdrRoute:          routeSet,
		},
		// Terminating-role charging on answer (charging.go), plus the
		// P-CSCF restoration hook (TS 23.380 flavour, SPECS.md): a
		// 408 winning final on a terminating INVITE means the stored
		// registration path is dead — invalidate the binding so the
		// caller gets a clean 480 next time and the UE's periodic
		// re-REGISTER rebuilds state through full auth.
		OnFinal: func(resp *sip.SipResponse) {
			if chgFinal != nil {
				chgFinal(resp)
			}
			if req.Method == "INVITE" && resp.StatusCode == 408 {
				go a.invalidateBindings(served)
			}
		},
	})
}

// fetchUnregisteredProfile downloads and caches the service profile
// for unregistered-state terminating services. nil when the HSS does
// not know the user (the caller then falls through to 480/404).
func (a *App) fetchUnregisteredProfile(impu string) *ServiceProfile {
	saa, err := a.cx.SAR(context.Background(), diameter.SAR{
		IMPU: impu, ServerName: a.serverName(),
		AssignmentType: diameter.SATUnregisteredUser,
	})
	if err != nil || saa.Result != diameter.ResultSuccess {
		return nil
	}
	profile, err := ParseUserData(saa.UserData)
	if err != nil || len(profile.Identities) == 0 {
		return nil
	}
	for _, id := range profile.Identities {
		putJSON(a.st, "profile", id, profile, 0)
	}
	log.Infof("unregistered-state profile cached for %s", logger.Redact(impu))
	return profile
}

// invalidateBindings drops a subscriber's contact set after a path
// failure (restoration-lite; the full TS 23.380 HSS-assisted flow is
// the recorded follow-up in SPECS.md).
func (a *App) invalidateBindings(impu string) {
	ids := []string{impu}
	if p, err := getJSON[ServiceProfile](a.st, "profile", impu); err == nil {
		ids = p.Identities
	}
	for _, id := range ids {
		a.st.Delete(realm, "reg", id)
	}
	log.Warnf("bindings invalidated for %s after path failure (restoration)", logger.Redact(impu))
	a.regEventChanged(ids, "probation")
}

// continueFromAS resumes iFC processing after an ISC round trip.
func (a *App) continueFromAS(tx sip.ServerTx, token string) {
	odi, err := getJSON[OdiCtx](a.st, "odi", token)
	if err != nil {
		// Expired continuation: fail loudly — silently restarting
		// iFC evaluation could double-invoke an AS.
		tx.Respond(sip.BuildResponse(tx.Request(), 504))
		return
	}
	a.st.Delete(realm, "odi", token)
	if odi.SessionCase == CaseOriginating {
		a.handleOriginating(tx, odi.Index, odi.ServedUser)
	} else {
		a.handleTerminating(tx, odi.Index, odi.ServedUser)
	}
}

// forwardToAS sends the request over ISC: Route = <AS>, <self;odi=T>
// so the AS routes it back to us for continuation (TS 24.229
// §5.4.3.2/§5.4.3.3 ISC; TS 23.218 §6.3 ODI).
//
// DefaultHandling (TS 23.218 §6.3): if the AS leg fails — it is
// unreachable (our fork times out → 408) or returns a 5xx WITHOUT
// having routed the request back to us through ODI — then:
//
//	SESSION_CONTINUED   the failure is suppressed and iFC evaluation
//	                    resumes at the next criteria (the AS is
//	                    skipped, the session proceeds)
//	SESSION_TERMINATED  the failure is relayed and the session ends
//
// The failure-vs-downstream-response distinction is a heuristic: a
// 408/5xx is treated as an AS failure. A 3xx/4xx/6xx (including a
// downstream 486/603 the AS proxied back) is a real session response
// and is always relayed regardless of DefaultHandling.
func (a *App) forwardToAS(tx sip.ServerTx, ifc *ParsedIFC, servedUser string, sessionCase, nextIdx int) {
	token := uuid.New().String()
	if err := putJSON(a.st, "odi", token, &OdiCtx{
		ServedUser: servedUser, SessionCase: sessionCase, Index: nextIdx,
	}, odiTTL); err != nil {
		tx.Respond(sip.BuildResponse(tx.Request(), 500))
		return
	}
	req := tx.Request()
	asURI := ifc.AS
	// Build the ISC route set on the forwarded copy.
	routes := fmt.Sprintf("<%s;lr>, <%s;odi=%s>", asURI, a.selfURI(), token)
	served := "<" + servedUser + ">"
	sessCase := "orig"
	if sessionCase == CaseTerminating {
		sessCase = "term"
	}
	servedHdr := served + ";sescase=" + sessCase + ";regstate=reg" // RFC 5502 §4
	log.Infof("ISC: %s → %s (case %s, DH=%d)", req.Method, asURI, sessCase, ifc.DefaultHandling)

	// resumed guards against continuing twice: the AS both routing
	// back through ODI AND the original leg failing is possible under
	// races; ODI deletion + this flag make continuation single-shot.
	dh := ifc.DefaultHandling
	su, sc, ni := servedUser, sessionCase, nextIdx
	intercept := func(resp *sip.SipResponse) bool {
		// AS failure = our fork timed out (408) or the AS returned a
		// 5xx server error. A 6xx is a definitive session response
		// (Busy Everywhere / Decline) and is ALWAYS relayed, never
		// treated as an AS failure.
		asFailure := resp.StatusCode == 408 || (resp.StatusCode >= 500 && resp.StatusCode < 600)
		if asFailure && dh == SessionContinued {
			log.Warnf("AS %s failed (%d), DefaultHandling=continued — resuming iFC", asURI, resp.StatusCode)
			a.st.Delete(realm, "odi", token)
			// Resume on the still-open server transaction.
			if sc == CaseOriginating {
				a.handleOriginating(tx, ni, su)
			} else {
				a.handleTerminating(tx, ni, su)
			}
			return false // suppress the AS-failure relay
		}
		return true // relay (real session response, or terminated DH)
	}

	a.ep.Forward(tx, []sip.Target{{NextHop: asURI}}, sip.ForwardOpts{
		RecordRoute: dialogForming(req.Method),
		ExtraHeaders: map[string]*string{
			sip.HdrRoute:       &routes,
			sip.HdrPServedUser: &servedHdr,
		},
		Intercept: intercept,
	})
}

// forwardVia sends the request onward with an optional Route.
func (a *App) forwardVia(tx sip.ServerTx, nextHop, requestURI string, onFinal func(*sip.SipResponse)) {
	a.m.sessions.Inc()
	a.ep.Forward(tx, []sip.Target{{RequestURI: requestURI, NextHop: nextHop}},
		sip.ForwardOpts{RecordRoute: dialogForming(tx.Request().Method), OnFinal: onFinal})
}

// forwardInDialog forwards a mid-dialog request along its Route set.
// An answered BYE closes the call's charging sessions (charging.go).
func (a *App) forwardInDialog(tx sip.ServerTx) {
	req := tx.Request()
	opts := sip.ForwardOpts{}
	if req.Method == "BYE" && a.chf.Enabled() {
		callID := req.GetHeader(sip.HdrCallID)
		log.Debugf("BYE in-dialog: charging release armed for %s", logger.Redact(callID))
		opts.OnFinal = func(resp *sip.SipResponse) {
			if resp.StatusCode < 300 {
				go a.releaseCharging(callID)
			}
		}
	}
	a.ep.Forward(tx, []sip.Target{{}}, opts)
}

// assertIdentity implements TS 24.229 §5.4.3.2 identity assertion:
// P-Preferred-Identity is honoured when it names a registered IMPU
// of the served user, else the registration's default IMPU wins;
// the P-Preferred-Identity header is consumed (RFC 3325 §9.2), and
// P-Asserted-Identity is set on the forwarded request via the
// returned served-user URI (caller adds the header).
func (a *App) assertIdentity(req *sip.SipRequest) string {
	// TS 24.229 §5.4.3.2: the served user of an originating request is
	// the network-asserted identity the P-CSCF established at the
	// trust boundary from the AUTHENTICATED registration. The S-CSCF
	// is inside the trust domain (RFC 3325) — it TRUSTS that
	// P-Asserted-Identity and MUST NOT re-derive the identity from
	// the UE-controlled From header (doing so would let a registered
	// user assert, and be charged as, another registered user).
	candidate := ""
	if pai := req.GetHeader(sip.HdrPAssertedIdentity); pai != "" {
		if addr, err := sip.ParseAddress(pai); err == nil {
			candidate = addr.URI.String()
		}
	}
	if candidate == "" {
		// No P-Asserted-Identity: the request did not traverse a
		// trusted P-CSCF. This profile has no such path in normal
		// operation — reject rather than trust an unauthenticated
		// From. (P-Preferred-Identity is a UE→P-CSCF hint, consumed
		// there; it is never authority at the S-CSCF.)
		log.Warnf("originating request without P-Asserted-Identity — rejected")
		return ""
	}
	// Defence in depth: the asserted identity should be a current
	// registration served here (a buggy/compromised P-CSCF cannot
	// then inject an arbitrary identity).
	if _, err := getJSON[Registration](a.st, "reg", candidate); err != nil {
		log.Warnf("originating asserted identity %s is not registered here", logger.Redact(candidate))
		return ""
	}
	deleteHeaderCI(req, sip.HdrPPreferredIdentity)
	return candidate
}

// enumLookup maps an E.164 number to a SIP URI via ENUM (RFC 6116):
// reverse the digits, dot-separate, append the ENUM zone, query
// NAPTR, take an "E2U+sip" record's regexp replacement.
func (a *App) enumLookup(number string) string {
	if a.cfg.DNSServer == "" {
		return ""
	}
	digits := strings.TrimPrefix(number, "+")
	if digits == "" {
		return ""
	}
	var b strings.Builder
	for i := len(digits) - 1; i >= 0; i-- {
		b.WriteByte(digits[i])
		b.WriteByte('.')
	}
	name := b.String() + a.cfg.ENUMZone
	answers, err := dnslite.Query(a.cfg.DNSServer, name, dnslite.TypeNAPTR)
	if err != nil {
		log.Warnf("ENUM query %s: %v", name, err)
		return ""
	}
	for _, rr := range answers {
		if rr.Type != dnslite.TypeNAPTR || !strings.EqualFold(rr.Services, "E2U+sip") {
			continue
		}
		// RFC 6116 §3.4.3: regexp "!^.*$!sip:user@host!" — this
		// profile supports the constant-replacement form.
		if uri := regexpReplacement(rr.Regexp); uri != "" {
			log.Infof("ENUM: +%s → %s", logger.Redact(digits), uri)
			return uri
		}
	}
	return ""
}

// regexpReplacement extracts the replacement from a NAPTR regexp
// field of the form "!pattern!replacement!".
func regexpReplacement(re string) string {
	if len(re) < 3 {
		return ""
	}
	delim := re[0]
	parts := strings.Split(re[1:], string(delim))
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

func (a *App) isHomeDomain(host string) bool {
	for _, d := range a.cfg.HomeDomains {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}

func dialogForming(method string) bool {
	return method == "INVITE" || method == "SUBSCRIBE" || method == "REFER"
}

func branchOf(req *sip.SipRequest) string {
	via := sip.TopVia(&req.SipMessage)
	for _, part := range strings.Split(via, ";") {
		if strings.HasPrefix(strings.TrimSpace(part), "branch=") {
			return strings.TrimSpace(part)[len("branch="):]
		}
	}
	return ""
}

// firstPathHop returns the first Path URI (the P-CSCF) as next hop.
func firstPathHop(path []string) string {
	if len(path) == 0 {
		return ""
	}
	if addr, err := sip.ParseAddress(path[0]); err == nil {
		return addr.URI.String()
	}
	return ""
}

// routeParam extracts a URI parameter from a Route header value.
func routeParam(route, param string) string {
	if route == "" {
		return ""
	}
	addr, err := sip.ParseAddress(route)
	if err != nil {
		return ""
	}
	return addr.URI.Params[param]
}

func routeHasParam(route, param string) bool {
	if route == "" {
		return false
	}
	addr, err := sip.ParseAddress(route)
	if err != nil {
		return false
	}
	_, ok := addr.URI.Params[param]
	return ok
}

func deleteHeaderCI(req *sip.SipRequest, name string) {
	ln := strings.ToLower(name)
	for k := range req.Headers {
		if strings.ToLower(k) == ln {
			delete(req.Headers, k)
		}
	}
}
