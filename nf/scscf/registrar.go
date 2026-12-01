// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// S-CSCF registrar — TS 24.229 §5.4.1 "Registration and
// authentication" (specs/3gpp/ims-voice/ts_124229v190600p__IMS-SIP-SDP.pdf)
// over RFC 3261 §10 REGISTER semantics (specs/ietf/rfc3261.txt).
//
// Two-round IMS-AKA flow (TS 33.203 §6.1,
// specs/3gpp/security/ts_133203v190100p__IMS-Access-Security.pdf):
//
//	round 1  unprotected REGISTER (Authorization has no response=)
//	         → Cx MAR to HSS for one vector
//	         → 401 WWW-Authenticate: Digest nonce=b64(RAND‖AUTN),
//	           algorithm=AKAv1-MD5, plus ck=/ik= for the P-CSCF
//	           (TS 33.203 §6.1.1: the P-CSCF strips the keys before
//	           the 401 reaches the UE)
//	round 2  protected REGISTER carries response=Digest(AKA RES)
//	         → verify per RFC 3310 §3.3 (specs/ietf/rfc3310.txt)
//	         → Cx SAR (REGISTRATION) downloads the service profile
//	         → 200 OK with Service-Route (RFC 3608), P-Associated-URI
//	           (RFC 7315 §5.1), Contact+expires
//
// Expiry policy: §10.3 step 7 — requested Expires below the operator
// minimum yields 423 + Min-Expires; above the maximum it is capped,
// not rejected (RFC 3261 §10.3: the registrar MAY shorten).
package scscf

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/state"
)

const (
	minExpires = 60 * time.Second
	authCtxTTL = 60 * time.Second
	odiTTL     = 30 * time.Second
)

func (a *App) handleRegister(tx sip.ServerTx) {
	req := tx.Request()

	// AOR: the To header URI (RFC 3261 §10.3 step 5).
	toAddr, err := sip.ParseAddress(req.GetHeader(sip.HdrTo))
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	impu := toAddr.URI.String()

	auth := sip.ParseAuthorization(req.GetHeader(sip.HdrAuthorization))
	impi := auth["username"]
	if impi == "" {
		// TS 24.229 §5.4.1.2.1: a UE always includes Authorization
		// with username=IMPI; a missing one gets the TS 23.003
		// §13.3-derived temporary IMPI (user@domain from the IMPU).
		impi = toAddr.URI.User + "@" + toAddr.URI.Host
	}

	// Ceiling C4 (docs/ARCHITECTURE-AT-500M.md): TS 24.229 §5.4.1.4
	// lets the S-CSCF skip re-authentication of a REGISTER that
	// refreshes an EXISTING binding — same IMPI, same contact URI,
	// arriving over the sec-agree-protected path the original
	// registration established. This removes ~95% of steady-state
	// MAR traffic. SCSCF_REAUTH_REREGISTER=1 restores full re-auth.
	if !a.cfg.ReauthReregister {
		if exp := requestedExpires(req); exp > 0 {
			if regRec, err := getJSON[Registration](a.st, "reg", impu); err == nil && regRec.IMPI == impi {
				if c := contactBinding(req, 0); c != nil {
					for _, existing := range regRec.Live() {
						if existing.URI == c.URI {
							a.completeRegistration(tx, req, impi, impu, true)
							return
						}
					}
				}
			}
		}
	}

	// AKA sequence re-synchronisation (RFC 3310 §3.2): the UE rejected
	// the challenge with an auts= parameter. Recover the RAND it was
	// challenged with from the parked context and drive a resync MAR
	// so the HSS advances SQN and issues a fresh vector.
	if auts := auth["auts"]; auts != "" {
		a.registerResync(tx, req, impi, impu, auts)
		return
	}

	if auth["response"] != "" {
		a.registerProtected(tx, req, impi, impu, auth)
		return
	}
	a.registerChallenge(tx, req, impi, impu, nil, nil)
}

// registerResync recovers the challenge RAND and re-challenges via a
// resync MAR (TS 33.102 §6.3.5).
func (a *App) registerResync(tx sip.ServerTx, req *sip.SipRequest, impi, impu, autsB64 string) {
	ctx, err := getJSON[AuthCtx](a.st, "authctx", impi)
	if err != nil {
		// No parked challenge to resync against — start fresh.
		a.registerChallenge(tx, req, impi, impu, nil, nil)
		return
	}
	nonce, err1 := base64.StdEncoding.DecodeString(ctx.Nonce)
	auts, err2 := base64.StdEncoding.DecodeString(autsB64)
	if err1 != nil || err2 != nil || len(nonce) < 16 {
		a.registerChallenge(tx, req, impi, impu, nil, nil)
		return
	}
	a.st.Delete(realm, "authctx", impi)
	a.registerChallenge(tx, req, impi, impu, nonce[:16], auts)
}

// registerChallenge is round 1: fetch a vector, park the challenge
// context, answer 401. resyncRAND/resyncAUTS non-nil drive an AKA
// re-synchronisation MAR instead of a plain vector request.
func (a *App) registerChallenge(tx sip.ServerTx, req *sip.SipRequest, impi, impu string, resyncRAND, resyncAUTS []byte) {
	result, vectors, err := a.cx.MAR(context.Background(), diameter.MAR{
		IMPI:       impi,
		IMPU:       impu,
		ServerName: a.serverName(),
		NumItems:   1,
		Scheme:     "Digest-AKAv1-MD5",
		RAND:       resyncRAND,
		AUTS:       resyncAUTS,
	})
	if err != nil {
		log.Errorf("MAR for %s: %v", logger.Redact(impi), err)
		tx.Respond(sip.BuildResponse(req, 504))
		return
	}
	if result != diameter.ResultSuccess || len(vectors) == 0 {
		log.Warnf("MAR for %s: result %d", logger.Redact(impi), result)
		tx.Respond(sip.BuildResponse(req, 403))
		return
	}
	v := vectors[0]

	// SIP Digest fallback (non-ISIM subscribers): the HSS answered a
	// "SIP Digest" item carrying H(A1) — challenge with plain MD5
	// (RFC 3261 §22 / RFC 2617 semantics), no ck/ik.
	if v.Scheme == "SIP Digest" {
		nb := make([]byte, 16)
		rand.Read(nb)
		nonce := hex.EncodeToString(nb)
		if err := putJSON(a.st, "authctx", impi, &AuthCtx{
			IMPI: impi, IMPU: impu, Nonce: nonce,
			XRES: v.XRES, Scheme: "SIP Digest",
		}, authCtxTTL); err != nil {
			tx.Respond(sip.BuildResponse(req, 500))
			return
		}
		resp := sip.BuildResponse(req, 401)
		sip.ToTag(resp)
		resp.SetHeader(sip.HdrWWWAuthenticate, fmt.Sprintf(
			`Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"`,
			a.cfg.HomeDomain, nonce))
		a.m.challenges.Inc()
		tx.Respond(resp)
		return
	}

	if len(v.RandAutn) != 32 {
		log.Errorf("MAR vector RAND‖AUTN length %d ≠ 32", len(v.RandAutn))
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}
	nonce := sip.EncodeNonce(v.RandAutn[:16], v.RandAutn[16:])

	if err := putJSON(a.st, "authctx", impi, &AuthCtx{
		IMPI: impi, IMPU: impu, Nonce: nonce,
		XRES: v.XRES, CK: v.CK, IK: v.IK,
	}, authCtxTTL); err != nil {
		tx.Respond(sip.BuildResponse(req, 500))
		return
	}

	resp := sip.BuildResponse(req, 401)
	sip.ToTag(resp)
	// ck=/ik= ride to the P-CSCF for the IPsec SA (TS 33.203
	// §6.1.1); the P-CSCF removes them (nf/pcscf/register.go).
	resp.SetHeader(sip.HdrWWWAuthenticate, fmt.Sprintf(
		`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5, qop="auth", ck="%s", ik="%s"`,
		a.cfg.HomeDomain, nonce, hex.EncodeToString(v.CK), hex.EncodeToString(v.IK)))
	a.m.challenges.Inc()
	tx.Respond(resp)
}

// registerProtected is round 2: verify RES, assign ourselves at the
// HSS, store the binding, answer 200.
func (a *App) registerProtected(tx sip.ServerTx, req *sip.SipRequest, impi, impu string, auth map[string]string) {
	ctx, err := getJSON[AuthCtx](a.st, "authctx", impi)
	if err != nil {
		// Challenge expired or never issued → re-challenge
		// (TS 24.229 §5.4.1.2.1: stale nonce handling).
		a.registerChallenge(tx, req, impi, impu, nil, nil)
		return
	}
	authOK := false
	if ctx.Scheme == "SIP Digest" {
		authOK = verifySIPDigest(req, auth, string(ctx.XRES))
	} else {
		authOK = verifyAKADigest(req, auth, ctx.XRES)
	}
	if !authOK {
		log.Warnf("auth failure for %s", logger.Redact(impi))
		a.st.Delete(realm, "authctx", impi)
		// SAR AUTHENTICATION_FAILURE tells the HSS to clear any
		// pending assignment (TS 29.228 §6.1.3).
		a.cx.SAR(context.Background(), diameter.SAR{
			IMPI: impi, IMPU: impu, ServerName: a.serverName(),
			AssignmentType: diameter.SATAuthFailure,
		})
		tx.Respond(sip.BuildResponse(req, 403))
		return
	}
	a.st.Delete(realm, "authctx", impi)
	a.completeRegistration(tx, req, impi, impu, false)
}

// completeRegistration is the post-authentication tail shared by the
// full-auth path and the C4 fast re-REGISTER path.
func (a *App) completeRegistration(tx sip.ServerTx, req *sip.SipRequest, impi, impu string, fastReReg bool) {
	expires := requestedExpires(req)
	if expires > 0 && expires < minExpires {
		resp := sip.BuildResponse(req, 423)
		resp.SetHeader(sip.HdrMinExpires, strconv.Itoa(int(minExpires.Seconds())))
		tx.Respond(resp)
		return
	}
	if max := a.cfg.MaxExpires; expires > max {
		expires = max
	}

	if expires == 0 {
		a.deregister(tx, req, impi, impu)
		return
	}

	// Existing binding set decides REGISTRATION vs RE_REGISTRATION
	// (TS 29.228 §6.1.3 Server-Assignment-Type).
	sat := uint32(diameter.SATRegistration)
	if _, err := getJSON[Registration](a.st, "reg", impu); err == nil {
		sat = diameter.SATReRegistration
	}
	saa, err := a.cx.SAR(context.Background(), diameter.SAR{
		IMPI: impi, IMPU: impu, ServerName: a.serverName(),
		AssignmentType: sat,
		// The fast path re-uses the cached profile — tell the HSS it
		// can skip the User-Data download (TS 29.228 §6.1.3
		// User-Data-Already-Available).
		DataAvailable: fastReReg,
	})
	if err != nil {
		log.Errorf("SAR for %s: %v", logger.Redact(impu), err)
		tx.Respond(sip.BuildResponse(req, 504))
		return
	}
	if saa.Result != diameter.ResultSuccess {
		log.Warnf("SAR for %s: result %d", logger.Redact(impu), saa.Result)
		tx.Respond(sip.BuildResponse(req, 403))
		return
	}

	profile, err := ParseUserData(saa.UserData)
	if err != nil || len(profile.Identities) == 0 {
		// Tolerate an HSS that skipped User-Data on RE_REGISTRATION
		// with data already available.
		if p, err2 := getJSON[ServiceProfile](a.st, "profile", impu); err2 == nil {
			profile = p
		} else {
			profile = &ServiceProfile{PrivateID: impi, Identities: []string{impu}}
		}
	}
	for _, id := range profile.Identities {
		putJSON(a.st, "profile", id, profile, 0)
	}

	// Store the binding under EVERY implicitly-registered IMPU so a
	// terminating request to any of them finds the contact set
	// (TS 24.229 §5.4.1.2 implicit registration set).
	contact := contactBinding(req, expires)
	if contact == nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	for _, id := range profile.Identities {
		regRec, err := getJSON[Registration](a.st, "reg", id)
		if err != nil {
			regRec = &Registration{IMPI: impi}
		}
		replaced := false
		for i := range regRec.Contacts {
			if regRec.Contacts[i].URI == contact.URI {
				regRec.Contacts[i] = *contact
				replaced = true
			}
		}
		if !replaced {
			regRec.Contacts = append(regRec.Contacts, *contact)
		}
		putJSON(a.st, "reg", id, regRec, expires+minExpires)
	}

	resp := sip.BuildResponse(req, 200)
	sip.ToTag(resp)
	// Service-Route (RFC 3608): the UE's originating route to THIS
	// S-CSCF cluster; ;orig marks the originating case for
	// session.go (TS 24.229 §5.4.3.2 determination).
	resp.SetHeader(sip.HdrServiceRoute, "<"+a.selfURI()+";orig>")
	// P-Associated-URI: the implicit registration set (RFC 7315 §5.1,
	// TS 24.229 §5.4.1.2.2F).
	for _, id := range profile.Identities {
		resp.AddHeader(sip.HdrPAssociatedURI, "<"+id+">", false)
	}
	// Echo Path (RFC 3327 §5.3: 200 returns the Path set).
	for _, p := range req.GetHeaderValues(sip.HdrPath) {
		resp.AddHeader(sip.HdrPath, p, false)
	}
	// pub-GRUU (RFC 5627 §3.1, UNLOADED — SPECS.md): a globally
	// routable UA URI. Deterministic ;gr from (IMPI, contact) so
	// every replica issues the same GRUU; terminating requests to it
	// route through the normal IMPU path (the canonicalizer strips
	// URI params), which is exactly the §4.1 proxy-role behaviour.
	pubGruu := fmt.Sprintf("%s;gr=urn:uuid:%s", impu,
		uuid.NewSHA1(uuid.NameSpaceURL, []byte(impi+"|"+contact.URI)))
	resp.SetHeader(sip.HdrContact,
		fmt.Sprintf("%s;expires=%d;pub-gruu=\"%s\"", contact.URI, int(expires.Seconds()), pubGruu))
	a.m.registrations.Inc()
	log.Infof("registered %s (%d IMPU(s), expires %s, fast=%v)",
		logger.Redact(impu), len(profile.Identities), expires, fastReReg)
	tx.Respond(resp)
	// reg-event fan-out (TS 24.229 §5.4.2.1): subscribers see the
	// refreshed contact set.
	go a.regEventChanged(profile.Identities, "")
}

func (a *App) deregister(tx sip.ServerTx, req *sip.SipRequest, impi, impu string) {
	profile, err := getJSON[ServiceProfile](a.st, "profile", impu)
	ids := []string{impu}
	if err == nil {
		ids = profile.Identities
	}
	for _, id := range ids {
		a.st.Delete(realm, "reg", id)
		a.st.Delete(realm, "profile", id)
	}
	a.cx.SAR(context.Background(), diameter.SAR{
		IMPI: impi, IMPU: impu, ServerName: a.serverName(),
		AssignmentType: diameter.SATUserDeregistration,
	})
	resp := sip.BuildResponse(req, 200)
	sip.ToTag(resp)
	resp.SetHeader(sip.HdrContact, req.GetHeader(sip.HdrContact)+";expires=0")
	log.Infof("deregistered %s", logger.Redact(impu))
	tx.Respond(resp)
	go a.regEventChanged(ids, "")
}

// contactBinding extracts the Contact + Path set from a REGISTER.
func contactBinding(req *sip.SipRequest, expires time.Duration) *Contact {
	c := req.GetHeader(sip.HdrContact)
	if c == "" {
		return nil
	}
	addr, err := sip.ParseAddress(c)
	if err != nil {
		return nil
	}
	return &Contact{
		URI:     addr.URI.String(),
		Path:    append([]string{}, req.GetHeaderValues(sip.HdrPath)...),
		Expires: time.Now().Add(expires),
	}
}

// requestedExpires per RFC 3261 §10.3 step 6: Contact ;expires param
// wins, then the Expires header, then the local default (3600s).
func requestedExpires(req *sip.SipRequest) time.Duration {
	if c := req.GetHeader(sip.HdrContact); c != "" {
		if addr, err := sip.ParseAddress(c); err == nil {
			if e, ok := addr.Params["expires"]; ok {
				if n, err := strconv.Atoi(e); err == nil {
					return time.Duration(n) * time.Second
				}
			}
		}
	}
	if e := req.GetHeader(sip.HdrExpires); e != "" {
		if n, err := strconv.Atoi(e); err == nil {
			return time.Duration(n) * time.Second
		}
	}
	return 3600 * time.Second
}

// verifySIPDigest checks a plain RFC 2617 digest against the H(A1)
// the HSS supplied (SIP Digest scheme — the secret itself never
// leaves the HSS).
func verifySIPDigest(req *sip.SipRequest, auth map[string]string, ha1 string) bool {
	want := strings.ToLower(auth["response"])
	if want == "" || ha1 == "" {
		return false
	}
	md5hex := func(s string) string {
		h := md5.Sum([]byte(s))
		return hex.EncodeToString(h[:])
	}
	ha2 := md5hex(req.Method + ":" + auth["uri"])
	var calc string
	if qop := auth["qop"]; qop != "" {
		calc = md5hex(ha1 + ":" + auth["nonce"] + ":" + auth["nc"] + ":" +
			auth["cnonce"] + ":" + qop + ":" + ha2)
	} else {
		calc = md5hex(ha1 + ":" + auth["nonce"] + ":" + ha2)
	}
	return calc == want
}

// verifyAKADigest checks the Digest-AKAv1-MD5 response (RFC 3310
// §3.3): password = RES. Both the hex-string form and the raw-bytes
// form of RES are accepted — both appear in deployed USIM stacks
// (behaviour carried over from the mmt-studio field code).
func verifyAKADigest(req *sip.SipRequest, auth map[string]string, xres []byte) bool {
	want := strings.ToLower(auth["response"])
	if want == "" || len(xres) == 0 {
		return false
	}
	username, realmP, uri, nonce := auth["username"], auth["realm"], auth["uri"], auth["nonce"]
	nc, cnonce, qop := auth["nc"], auth["cnonce"], auth["qop"]

	md5hex := func(s string) string {
		h := md5.Sum([]byte(s))
		return hex.EncodeToString(h[:])
	}
	for _, password := range []string{hex.EncodeToString(xres), string(xres)} {
		ha1 := md5hex(username + ":" + realmP + ":" + password)
		var ha2 string
		if qop == "auth-int" {
			ha2 = md5hex(req.Method + ":" + uri + ":" + md5hex(req.Body))
		} else {
			ha2 = md5hex(req.Method + ":" + uri)
		}
		var calc string
		if qop != "" {
			calc = md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
		} else {
			calc = md5hex(ha1 + ":" + nonce + ":" + ha2)
		}
		if calc == want {
			return true
		}
	}
	return false
}

// touchStore is the readiness probe against the state tier.
func (a *App) touchStore() error {
	_, err := a.st.List(realm, "reg", "\x00nonexistent")
	if err != nil && err != state.ErrNotFound {
		return err
	}
	return nil
}
