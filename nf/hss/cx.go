// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// HSS Cx procedure handlers — TS 29.228 §6.1 behaviours.
//
// Each handler is a pure function over (request, store): all
// registrar state lives in the state tier, so any HSS replica can
// answer any Cx request — the same stateless contract as the CSCFs.
package hss

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/libs/sacrypto"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/state"
)

var log = logger.Get("ims.hss")

// cxHandler dispatches one Cx request. Registered as the Diameter
// server handler; runs on a per-request goroutine (peer.go).
func (a *App) cxHandler(req *diameter.Message) *diameter.Message {
	switch req.Code {
	case diameter.CmdUserAuthorization:
		return a.handleUAR(req)
	case diameter.CmdMultimediaAuth:
		return a.handleMAR(req)
	case diameter.CmdServerAssignment:
		return a.handleSAR(req)
	case diameter.CmdLocationInfo:
		return a.handleLIR(req)
	default:
		ans := diameter.CxAnswer(a.node, req)
		ans.Flags |= diameter.FlagError
		ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
			diameter.U32(diameter.ResultCommandUnsupported)))
		return ans
	}
}

// answer helpers ----------------------------------------------------

func (a *App) success(req *diameter.Message) *diameter.Message {
	ans := diameter.CxAnswer(a.node, req)
	ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
		diameter.U32(diameter.ResultSuccess)))
	return ans
}

func (a *App) experimental(req *diameter.Message, code uint32) *diameter.Message {
	ans := diameter.CxAnswer(a.node, req)
	ans.AVPs = append(ans.AVPs, diameter.ExperimentalResult(code))
	return ans
}

// handleUAR — TS 29.228 §6.1.1 "Registration status query".
//
// Check order per §6.1.1 (condensed to this profile):
//  1. IMPI/IMPU known?              → DIAMETER_ERROR_USER_UNKNOWN
//  2. IMPU associated with IMPI?    → DIAMETER_ERROR_IDENTITIES_DONT_MATCH
//  3. IMPU barred?                  → treated as not authorized (5004-adjacent;
//     the profile bars at authorization time)
//  4. Roaming allowed?              → DIAMETER_ERROR_ROAMING_NOT_ALLOWED
//     (this profile allows every visited network — private/lab core)
//  5. Registration state → result + Server-Name:
//     REGISTERED     → SUBSEQUENT_REGISTRATION + stored Server-Name
//     UNREGISTERED   → FIRST_REGISTRATION + stored Server-Name
//     NOT_REGISTERED → FIRST_REGISTRATION (+ Server-Name if the
//     operator pinned one; else the I-CSCF selects — §6.1.2 answers
//     with Server-Capabilities, here left empty so the I-CSCF's
//     configured S-CSCF set + HRW hash decides).
func (a *App) handleUAR(req *diameter.Message) *diameter.Message {
	uar := diameter.ParseUAR(req)
	sub, err := a.store.GetSubscriber(uar.IMPI)
	if err != nil {
		log.Warnf("UAR: unknown IMPI %s", logger.Redact(uar.IMPI))
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}
	if !hasIMPU(sub, uar.IMPU) {
		return a.experimental(req, diameter.ExpErrorIdentitiesDontMatch)
	}
	// Barring check (§6.1.1): a barred public identity cannot be used
	// to register — DIAMETER_AUTHORIZATION_REJECTED (base 5003), NOT
	// the roaming code.
	for _, b := range sub.Barred {
		if b == uar.IMPU {
			log.Warnf("UAR: barred IMPU %s", logger.Redact(uar.IMPU))
			ans := diameter.CxAnswer(a.node, req)
			ans.Flags |= diameter.FlagError
			ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
				diameter.U32(diameter.ResultAuthorizationRejected)))
			return ans
		}
	}
	// Roaming authorization (§6.1.1): when the subscriber pins an
	// allowed visited-network set, a UAR from any other visited
	// network is refused. Empty set = roam anywhere (lab default).
	if len(sub.RoamingAllowed) > 0 && uar.VisitedNetwork != "" {
		ok := false
		for _, vn := range sub.RoamingAllowed {
			if vn == uar.VisitedNetwork {
				ok = true
				break
			}
		}
		if !ok {
			log.Warnf("UAR: %s not allowed to roam in %s", logger.Redact(uar.IMPI), uar.VisitedNetwork)
			return a.experimental(req, diameter.ExpErrorRoamingNotAllowed)
		}
	}

	is, err := a.store.GetImpu(uar.IMPU)
	if err != nil {
		is = &ImpuState{IMPI: uar.IMPI}
	}

	// De-registration authorization (§6.1.1 User-Authorization-Type
	// DE_REGISTRATION): must return the serving S-CSCF.
	if uar.AuthType == diameter.UATDeRegistration {
		if is.ServerName == "" {
			return a.experimental(req, diameter.ExpErrorIdentityNotRegistered)
		}
		ans := a.success(req)
		ans.AVPs = append(ans.AVPs, diameter.New3GPP(diameter.AvpServerName, []byte(is.ServerName)))
		return ans
	}

	var ans *diameter.Message
	switch is.State {
	case "REGISTERED":
		ans = a.experimental(req, diameter.ExpSubsequentRegistration)
	default:
		ans = a.experimental(req, diameter.ExpFirstRegistration)
	}
	if is.ServerName != "" {
		ans.AVPs = append(ans.AVPs, diameter.New3GPP(diameter.AvpServerName, []byte(is.ServerName)))
	}
	return ans
}

// handleMAR — TS 29.228 §6.3 "Authentication procedures".
// Generates SIP-Number-Auth-Items IMS-AKA vectors with Milenage
// (TS 35.205/35.206 f1–f5; AUTN construction TS 33.102 §6.3.2) and
// persists the SQN advance BEFORE answering — losing an unanswered
// vector is safe, reusing a sequence number is not.
func (a *App) handleMAR(req *diameter.Message) *diameter.Message {
	mar := diameter.ParseMAR(req)
	sub, err := a.store.GetSubscriber(mar.IMPI)
	if err != nil {
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}
	if mar.IMPU != "" && !hasIMPU(sub, mar.IMPU) {
		return a.experimental(req, diameter.ExpErrorIdentitiesDontMatch)
	}

	n := int(mar.NumItems)
	if n < 1 {
		n = 1
	}
	if n > 5 {
		n = 5 // cap batch size; the S-CSCF asks for 1 in this profile
	}

	// SIP Digest fallback (TS 29.228 SIP-Digest flavour, simplified
	// to this profile's shape): a subscriber WITHOUT AKA credentials
	// but WITH a password answers one "SIP Digest" auth-data item
	// whose SIP-Authorization carries H(A1) — the S-CSCF verifies
	// the RFC 2617 digest against it and the secret never crosses Cx
	// in the clear.
	if sub.K == "" && sub.Password != "" {
		ha1 := md5Hex(mar.IMPI + ":" + a.cfg.Realm + ":" + sub.Password)
		ans := a.success(req)
		ans.AVPs = append(ans.AVPs,
			diameter.NewAVP(diameter.AvpUserName, []byte(mar.IMPI)),
			diameter.New3GPP(diameter.AvpPublicIdentity, []byte(mar.IMPU)),
			diameter.New3GPP(diameter.AvpSIPNumberAuthItems, diameter.U32(1)),
			diameter.AuthVectorAVP(diameter.AuthVector{
				ItemNumber: 1, Scheme: "SIP Digest", XRES: []byte(ha1),
			}),
		)
		log.Infof("MAR: SIP Digest H(A1) issued for %s", logger.Redact(mar.IMPI))
		return ans
	}

	// AKA re-synchronisation (TS 33.102 §6.3.5): the S-CSCF forwarded
	// RAND + AUTS because the UE's SQN was out of range. Recover
	// SQN_MS from AUTS, verify MAC-S, and advance the HSS sequence
	// past it so the fresh vector below is accepted.
	if len(mar.RAND) == 16 && len(mar.AUTS) == 14 {
		if kk, oc, af, kerr := sub.KeyBytes(); kerr == nil {
			if newSQN, ok := resyncSQN(oc, kk, af, mar.RAND, mar.AUTS); ok {
				log.Infof("MAR: AKA resync for %s, SQN %d → %d", logger.Redact(mar.IMPI), sub.SQN, newSQN+1)
				sub.SQN = newSQN + 1
				if err := a.store.BumpSQN(sub, 0); err != nil {
					log.Errorf("MAR resync persist: %v", err)
				}
			} else {
				log.Warnf("MAR: AKA resync MAC-S mismatch for %s", logger.Redact(mar.IMPI))
			}
		}
	}

	k, opc, amf, err := sub.KeyBytes()
	if err != nil {
		log.Errorf("MAR: %v", err)
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}

	// Persist SQN advance first (see function comment).
	baseSQN := sub.SQN
	if err := a.store.BumpSQN(sub, uint64(n)); err != nil {
		log.Errorf("MAR: SQN persist: %v", err)
		ans := diameter.CxAnswer(a.node, req)
		ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpResultCode,
			diameter.U32(diameter.ResultUnableToComply)))
		return ans
	}

	mil := sacrypto.NewMilenage(opc)
	mil.SetOPc(opc)

	ans := a.success(req)
	ans.AVPs = append(ans.AVPs,
		diameter.NewAVP(diameter.AvpUserName, []byte(mar.IMPI)),
		diameter.New3GPP(diameter.AvpPublicIdentity, []byte(mar.IMPU)),
		diameter.New3GPP(diameter.AvpSIPNumberAuthItems, diameter.U32(uint32(n))),
	)
	for i := 0; i < n; i++ {
		v, err := generateVector(mil, k, amf, baseSQN+uint64(i), uint32(i+1))
		if err != nil {
			log.Errorf("MAR: vector: %v", err)
			continue
		}
		ans.AVPs = append(ans.AVPs, diameter.AuthVectorAVP(v))
	}
	log.Infof("MAR: issued %d vector(s) for %s", n, logger.Redact(mar.IMPI))
	return ans
}

// generateVector runs one Milenage round:
//
//	RAND ← 16 random bytes
//	MAC  = f1(K, RAND, SQN, AMF)
//	(RES, CK, IK, AK) = f2345(K, RAND)
//	AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC        (TS 33.102 §6.3.2)
//	SIP-Authenticate = RAND ‖ AUTN        (TS 29.228 §6.3.13)
func generateVector(mil *sacrypto.Milenage, k, amf []byte, sqn uint64, item uint32) (diameter.AuthVector, error) {
	randBuf := make([]byte, 16)
	if _, err := rand.Read(randBuf); err != nil {
		return diameter.AuthVector{}, err
	}
	sqnB := make([]byte, 6)
	v := sqn
	for i := 5; i >= 0; i-- {
		sqnB[i] = byte(v)
		v >>= 8
	}
	mac, err := mil.F1(k, randBuf, sqnB, amf)
	if err != nil {
		return diameter.AuthVector{}, err
	}
	res, ck, ik, ak, err := mil.F2345(k, randBuf)
	if err != nil {
		return diameter.AuthVector{}, err
	}
	autn := make([]byte, 0, 16)
	for i := 0; i < 6; i++ {
		autn = append(autn, sqnB[i]^ak[i])
	}
	autn = append(autn, amf...)
	autn = append(autn, mac...)
	return diameter.AuthVector{
		ItemNumber: item,
		Scheme:     "Digest-AKAv1-MD5", // RFC 3310 §2 algorithm name
		RandAutn:   append(append([]byte{}, randBuf...), autn...),
		XRES:       res,
		CK:         ck,
		IK:         ik,
	}, nil
}

// handleSAR — TS 29.228 §6.1.3 "S-CSCF registration/deregistration
// notification". Updates registrar state and returns the user
// profile XML for assignment types that need it (§6.1.4: REGISTRATION,
// RE_REGISTRATION, UNREGISTERED_USER).
func (a *App) handleSAR(req *diameter.Message) *diameter.Message {
	sar := diameter.ParseSAR(req)
	is, err := a.store.GetImpu(sar.IMPU)
	if err != nil {
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}
	sub, err := a.store.GetSubscriber(is.IMPI)
	if err != nil {
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}

	switch sar.AssignmentType {
	case diameter.SATRegistration, diameter.SATReRegistration:
		// Register EVERY IMPU implicitly registered with this one —
		// this profile treats the provisioned IMPU set as one
		// implicit registration set (TS 29.228 §6.1.3, implicit
		// registration; TS 24.229 §5.4.1.2 P-Associated-URI).
		for _, impu := range sub.IMPUs {
			st, err := a.store.GetImpu(impu)
			if err != nil {
				st = &ImpuState{IMPI: sub.IMPI}
			}
			st.State = "REGISTERED"
			st.ServerName = sar.ServerName
			if err := a.store.PutImpu(impu, st); err != nil {
				log.Errorf("SAR: persist %s: %v", impu, err)
			}
		}
	case diameter.SATUserDeregistration, diameter.SATTimeoutDeregistration,
		diameter.SATAdminDeregistration, diameter.SATAuthFailure, diameter.SATAuthTimeout:
		for _, impu := range sub.IMPUs {
			st, err := a.store.GetImpu(impu)
			if err != nil {
				continue
			}
			st.State = ""
			st.ServerName = ""
			if err := a.store.PutImpu(impu, st); err != nil {
				// A failed clear leaves stale registrar state that a
				// later LIR would route on — surface it rather than
				// silently dropping.
				log.Errorf("SAR deregister: persist %s: %v", logger.Redact(impu), err)
			}
		}
	case diameter.SATUnregisteredUser:
		is.State = "UNREGISTERED"
		is.ServerName = sar.ServerName
		if err := a.store.PutImpu(sar.IMPU, is); err != nil {
			log.Errorf("SAR unreg: persist %s: %v", logger.Redact(sar.IMPU), err)
		}
	}

	ans := a.success(req)
	ans.AVPs = append(ans.AVPs, diameter.NewAVP(diameter.AvpUserName, []byte(sub.IMPI)))
	switch sar.AssignmentType {
	case diameter.SATRegistration, diameter.SATReRegistration, diameter.SATUnregisteredUser:
		if !sar.DataAvailable {
			ans.AVPs = append(ans.AVPs, diameter.New3GPP(diameter.AvpUserData,
				buildUserData(sub)))
		}
	}
	log.Infof("SAR: type=%d impu=%s scscf=%s", sar.AssignmentType,
		logger.Redact(sar.IMPU), sar.ServerName)
	return ans
}

// md5Hex — RFC 2617 H() (specs/ietf/rfc2617 semantics; the digest
// grammar rides in RFC 3261 §22).
func md5Hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// handleLIR — TS 29.228 §6.1.5 "Location retrieval". Terminating
// I-CSCF asks which S-CSCF serves the IMPU.
func (a *App) handleLIR(req *diameter.Message) *diameter.Message {
	lir := diameter.ParseLIR(req)
	is, err := a.store.GetImpu(lir.IMPU)
	if err != nil {
		return a.experimental(req, diameter.ExpErrorUserUnknown)
	}
	if is.ServerName == "" {
		// §6.1.6: a known user WITH services relevant to the
		// unregistered state gets DIAMETER_UNREGISTERED_SERVICE so
		// the I-CSCF selects an S-CSCF to execute the terminating
		// iFC (SMS store-and-forward, CFNRc, …).
		if sub, err := a.store.GetSubscriber(is.IMPI); err == nil && len(sub.IFCs) > 0 {
			return a.experimental(req, diameter.ExpUnregisteredService)
		}
		// No unregistered-state services: 5003, mapped to 480 at
		// the I-CSCF.
		return a.experimental(req, diameter.ExpErrorIdentityNotRegistered)
	}
	ans := a.success(req)
	ans.AVPs = append(ans.AVPs, diameter.New3GPP(diameter.AvpServerName, []byte(is.ServerName)))
	return ans
}

// buildUserData renders the Cx User-Data XML (TS 29.228 Annex B/E
// IMSSubscription schema, reduced to the elements the S-CSCF iFC
// engine consumes: identities + initial filter criteria).
func buildUserData(sub *Subscriber) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	b.WriteString(`<IMSSubscription><PrivateID>`)
	xmlEscape(&b, sub.IMPI)
	b.WriteString(`</PrivateID><ServiceProfile>`)
	for _, impu := range sub.IMPUs {
		b.WriteString(`<PublicIdentity><Identity>`)
		xmlEscape(&b, impu)
		b.WriteString(`</Identity></PublicIdentity>`)
	}
	ifcs := append([]IFC{}, sub.IFCs...)
	sort.Slice(ifcs, func(i, j int) bool { return ifcs[i].Priority < ifcs[j].Priority })
	for _, f := range ifcs {
		fmt.Fprintf(&b, `<InitialFilterCriteria><Priority>%d</Priority>`, f.Priority)
		// ConditionTypeCNF: 0 = CNF (default), 1 = DNF. Note the 3GPP
		// element name is inverted from intuition — 0 means CNF.
		cnf := 0
		if f.DNF {
			cnf = 1
		}
		fmt.Fprintf(&b, `<TriggerPoint><ConditionTypeCNF>%d</ConditionTypeCNF>`, cnf)
		// Synthesize the trigger from the simple form when no explicit
		// SPTs are provisioned. Method and SessionCase are SEPARATE
		// SPTs in SEPARATE groups so CNF evaluates them as an AND
		// (each SPT carries exactly one trigger dimension).
		spts := f.SPTs
		if len(spts) == 0 {
			sc := f.SessionCase
			if f.Method != "" {
				spts = append(spts, SPT{Group: 0, Method: f.Method})
			}
			spts = append(spts, SPT{Group: 1, SessionCase: &sc})
		}
		for _, spt := range spts {
			b.WriteString(`<SPT>`)
			neg := 0
			if spt.Negated {
				neg = 1
			}
			fmt.Fprintf(&b, `<ConditionNegated>%d</ConditionNegated><Group>%d</Group>`, neg, spt.Group)
			// Emit each set trigger dimension (a synthesized simple-
			// form SPT carries Method + SessionCase together).
			if spt.Method != "" {
				fmt.Fprintf(&b, `<Method>%s</Method>`, xmlAttr(spt.Method))
			}
			if spt.RequestURI != "" {
				b.WriteString(`<RequestURI>`)
				xmlEscape(&b, spt.RequestURI)
				b.WriteString(`</RequestURI>`)
			}
			if spt.Header != "" {
				b.WriteString(`<SIPHeader><Header>`)
				xmlEscape(&b, spt.Header)
				b.WriteString(`</Header><Content>`)
				xmlEscape(&b, spt.Content)
				b.WriteString(`</Content></SIPHeader>`)
			}
			if spt.SDPLine != "" {
				b.WriteString(`<SessionDescription><Line>`)
				xmlEscape(&b, spt.SDPLine)
				b.WriteString(`</Line><Content>`)
				xmlEscape(&b, spt.Content)
				b.WriteString(`</Content></SessionDescription>`)
			}
			if spt.SessionCase != nil {
				fmt.Fprintf(&b, `<SessionCase>%d</SessionCase>`, *spt.SessionCase)
			}
			b.WriteString(`</SPT>`)
		}
		b.WriteString(`</TriggerPoint><ApplicationServer><ServerName>`)
		xmlEscape(&b, f.AS)
		fmt.Fprintf(&b, `</ServerName><DefaultHandling>%d</DefaultHandling></ApplicationServer></InitialFilterCriteria>`, f.DefaultHandling)
	}
	b.WriteString(`</ServiceProfile></IMSSubscription>`)
	return []byte(b.String())
}

func xmlAttr(s string) string {
	var b strings.Builder
	xmlEscape(&b, s)
	return b.String()
}

// resyncSQN recovers SQN_MS from an AUTS and verifies MAC-S
// (TS 33.102 §6.3.5). AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S, where
// AK* = f5*(K, RAND) and MAC-S = f1*(K, RAND, SQN_MS, AMF*=0x0000).
// Returns (SQN_MS, true) on a valid MAC-S.
func resyncSQN(opc, k, amf, rand, auts []byte) (uint64, bool) {
	mil := sacrypto.NewMilenage(opc)
	mil.SetOPc(opc)
	akStar, err := mil.F5Star(k, rand)
	if err != nil || len(akStar) != 6 {
		return 0, false
	}
	sqnMS := make([]byte, 6)
	for i := 0; i < 6; i++ {
		sqnMS[i] = auts[i] ^ akStar[i]
	}
	// AMF for resync is fixed to 0x0000 (TS 33.102 §6.3.3).
	macS, err := mil.F1Star(k, rand, sqnMS, []byte{0, 0})
	if err != nil || len(macS) != 8 {
		return 0, false
	}
	for i := 0; i < 8; i++ {
		if macS[i] != auts[6+i] {
			return 0, false
		}
	}
	var v uint64
	for _, b := range sqnMS {
		v = v<<8 | uint64(b)
	}
	return v, true
}

func xmlEscape(b *strings.Builder, s string) {
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(r)
		}
	}
}

func hasIMPU(sub *Subscriber, impu string) bool {
	for _, u := range sub.IMPUs {
		if u == impu {
			return true
		}
	}
	return false
}

// touchStore is referenced by app.go's readiness check.
func (a *App) touchStore() error {
	_, err := a.store.S.List(realm, "sub", "\x00nonexistent")
	if err != nil && err != state.ErrNotFound {
		return err
	}
	return nil
}
