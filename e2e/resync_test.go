// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// AKA sequence-number re-synchronisation e2e (TS 33.102 §6.3.5,
// RFC 3310 §3.2): a UE whose USIM rejects the challenge SQN sends an
// auts= in its Authorization; the S-CSCF drives a resync MAR, the HSS
// advances SQN, and the retried registration succeeds. Also checks
// that roaming enforcement rejects a disallowed visited network.
package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sacrypto"
	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/scscf"
)

func TestAKAResyncAndRoaming(t *testing.T) {
	ctx := context.Background()
	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	probe := func() string { return freeTCPAddr(t) }

	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)
	// alice's HSS SQN is far AHEAD of the USIM, forcing a sync failure
	// on the first challenge. eve may only roam in "othernet".
	hssApp.SubscriberStore().PutSubscriber(&hss.Subscriber{
		IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc, AMF: "8000",
		SQN: 900000, IMPUs: []string{"sip:alice@" + domain},
	})
	hssApp.SubscriberStore().PutSubscriber(&hss.Subscriber{
		IMPI: "001010000000002@" + domain, K: bobK, OPc: bobOPc, AMF: "8000", SQN: 64,
		IMPUs: []string{"sip:eve@" + domain}, RoamingAllowed: []string{"othernet"},
	})

	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", scscfPort),
		HomeDomain: domain, HomeDomains: []string{domain, "127.0.0.1"}, MaxExpires: time.Hour,
	})
	if err := scscfApp.Start(ctx); err != nil {
		t.Fatalf("scscf: %v", err)
	}
	defer scscfApp.Stop(ctx)
	icscfApp := icscf.New(icscf.Config{
		SIPHost: "127.0.0.1", SIPPort: icscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr: hssAddr, SCSCFSet: []string{fmt.Sprintf("sip:127.0.0.1:%d", scscfPort)}, HomeDomain: domain,
	})
	if err := icscfApp.Start(ctx); err != nil {
		t.Fatalf("icscf: %v", err)
	}
	defer icscfApp.Stop(ctx)
	pcscfApp := pcscf.New(pcscf.Config{
		SIPHost: "127.0.0.1", SIPPort: pcscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		ICSCFURI: fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort), HomeDomain: domain, VisitedNet: domain,
	})
	if err := pcscfApp.Start(ctx); err != nil {
		t.Fatalf("pcscf: %v", err)
	}
	defer pcscfApp.Stop(ctx)
	pcscfAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pcscfPort}

	// ═════ AKA resync: first challenge → auts → resync → 200 ═════
	t.Run("Resync", func(t *testing.T) {
		alice := newUE(t, "alice", "001010000000001@"+domain, "sip:alice@"+domain, aliceK, aliceOPc, pcscfAddr)
		defer alice.close()
		if ok := alice.registerWithResync(t, domain, 3600); ok == nil {
			t.Fatal("resync registration did not complete")
		}
	})

	// ═════ Roaming: eve from the home (disallowed) network → fail ═════
	t.Run("RoamingRejected", func(t *testing.T) {
		eve := newUE(t, "eve", "001010000000002@"+domain, "sip:eve@"+domain, bobK, bobOPc, pcscfAddr)
		defer eve.close()
		// The P-CSCF stamps P-Visited-Network-ID = its home domain
		// ("ims.local"), which is NOT in eve's allowed set → the UAR
		// fails and the I-CSCF returns a 4xx (not a 401 challenge).
		reg := eve.foreRequest("REGISTER", "sip:"+domain)
		reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", eve.impu, ""))
		reg.SetHeader(sip.HdrTo, sip.BuildTo("", eve.impu, ""))
		reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=3600", eve.contact()))
		reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
			`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response=""`, eve.impi, domain, domain))
		eve.send(reg)
		code := finalStatus(t, eve, 5*time.Second)
		if code == 401 || code < 400 {
			t.Fatalf("roaming-disallowed eve should be refused, got %d", code)
		}
	})
}

// registerWithResync runs a registration where the USIM reports a
// sync failure on the first challenge (auts=), then completes on the
// resync challenge.
func (u *testUE) registerWithResync(t *testing.T, domain string, expires int) *sip.SipResponse {
	send401 := func() *sip.SipResponse {
		reg := u.foreRequest("REGISTER", "sip:"+domain)
		reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
		reg.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
		reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
		reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
			`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response=""`, u.impi, domain, domain))
		u.send(reg)
		return u.waitResponse(401, 5*time.Second)
	}

	// First challenge: the USIM detects SQN out of range and computes
	// AUTS instead of a response.
	resp := send401()
	params := sip.ParseAuthorization(resp.GetHeader(sip.HdrWWWAuthenticate))
	randAutn, err := base64.StdEncoding.DecodeString(params["nonce"])
	if err != nil || len(randAutn) < 32 {
		t.Fatal("bad first-challenge nonce")
	}
	rand := randAutn[:16]

	// USIM resync: AUTS = (SQN_MS ⊕ AK*) ‖ MAC-S, AMF*=0x0000.
	mil := sacrypto.NewMilenage(u.opc)
	mil.SetOPc(u.opc)
	akStar, _ := mil.F5Star(u.k, rand)
	sqnMS := []byte{0, 0, 0, 0, 0, 10} // USIM's current sequence
	auts := make([]byte, 14)
	for i := 0; i < 6; i++ {
		auts[i] = sqnMS[i] ^ akStar[i]
	}
	macS, _ := mil.F1Star(u.k, rand, sqnMS, []byte{0, 0})
	copy(auts[6:], macS)

	// Send REGISTER with auts= (no response). The S-CSCF drives the
	// resync MAR and issues a FRESH 401.
	reg := u.foreRequest("REGISTER", "sip:"+domain)
	reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="sip:%s", nonce="%s", auts="%s", response=""`,
		u.impi, domain, domain, params["nonce"], base64.StdEncoding.EncodeToString(auts)))
	u.send(reg)
	resp2 := u.waitResponse(401, 5*time.Second)

	// The fresh challenge now uses an in-range SQN; the USIM answers.
	p2 := sip.ParseAuthorization(resp2.GetHeader(sip.HdrWWWAuthenticate))
	ra2, _ := base64.StdEncoding.DecodeString(p2["nonce"])
	if len(ra2) < 32 {
		t.Fatal("bad resync-challenge nonce")
	}
	res, _, _, _, _ := mil.F2345(u.k, ra2[:16])
	nc, cnonce, qop := "00000001", "0a4f113b", "auth"
	ha1 := md5hex(u.impi + ":" + domain + ":" + string(res))
	ha2 := md5hex("REGISTER:sip:" + domain)
	response := md5hex(ha1 + ":" + p2["nonce"] + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)

	reg2 := u.foreRequest("REGISTER", "sip:"+domain)
	reg2.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg2.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg2.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg2.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="sip:%s", nonce="%s", nc=%s, cnonce="%s", qop=%s, algorithm=AKAv1-MD5, response="%s"`,
		u.impi, domain, domain, p2["nonce"], nc, cnonce, qop, response))
	u.send(reg2)
	return u.waitResponse(200, 5*time.Second)
}
