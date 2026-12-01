// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P2 feature e2e — carrier-grade finish on top of P0/P1:
//
//	SIP Digest         non-ISIM subscriber (no K, password only)
//	                   registers via RFC 2617 digest (TS 29.228 SIP
//	                   Digest MAR → H(A1) → S-CSCF verify)
//	GRUU               200 OK Contact carries a deterministic
//	                   pub-gruu (RFC 5627)
//	presence           PUBLISH pidf + SUBSCRIBE → NOTIFY with the
//	                   published document (RFC 3903/3856/3863)
//	SIP-trunk MGCF     breakout proxied to a trunk peer instead of
//	                   the simulated CS UA (the TS 29.163 alternative)
//	number portability BGCF routes on ;rn= not the dialled number
package e2e

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/bgcf"
	"github.com/TelcoFoundry/ims/nf/enumdns"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/mgcf"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/presence"
	"github.com/TelcoFoundry/ims/nf/scscf"
)

func TestP2Features(t *testing.T) {
	ctx := context.Background()

	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	bgcfPort := freeUDPPort(t)
	mgcfPort := freeUDPPort(t)
	presPort := freeUDPPort(t)
	probe := func() string { return freeTCPAddr(t) }

	icscfURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort)
	presURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", presPort)

	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)

	// alice: normal ISIM (AKA). dave: SIP Digest only (no K).
	presenceIFC := []hss.IFC{
		{Priority: 0, Method: "PUBLISH", SessionCase: 0, AS: presURI},
		{Priority: 1, Method: "SUBSCRIBE", SessionCase: 1, AS: presURI},
	}
	for _, sub := range []hss.Subscriber{
		{IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc, AMF: "8000", SQN: 32,
			IMPUs: []string{"sip:alice@" + domain, "tel:+19995550001"}, IFCs: presenceIFC},
		{IMPI: "dave@" + domain, Password: "dave-secret",
			IMPUs: []string{"sip:dave@" + domain}, IFCs: presenceIFC},
	} {
		s := sub
		if err := hssApp.SubscriberStore().PutSubscriber(&s); err != nil {
			t.Fatalf("provision: %v", err)
		}
	}

	dnsApp := enumdns.New(enumdns.Config{
		Addr: "127.0.0.1:0", ProbeAddr: probe(), MetricsAddr: probe(), ENUMZone: "e164.arpa",
	})
	if err := dnsApp.Start(ctx); err != nil {
		t.Fatalf("enumdns: %v", err)
	}
	defer dnsApp.Stop(ctx)

	// A "trunk" UE stands in for the carrier SBC the MGCF proxies to.
	trunk := newUE(t, "trunk", "trunk@"+domain, "sip:trunk@"+domain, aliceK, aliceOPc,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mgcfPort})
	defer trunk.close()

	// MGCF in SIP-trunk mode → the trunk UE.
	mgcfApp := mgcf.New(mgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: mgcfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		TrunkURI: fmt.Sprintf("sip:trunk@%s", trunk.addr.String()),
	})
	if err := mgcfApp.Start(ctx); err != nil {
		t.Fatalf("mgcf: %v", err)
	}
	defer mgcfApp.Stop(ctx)

	// BGCF: a portability route — calls whose routing number (;rn=)
	// is +1999 go to the trunk MGCF; the dialled +1555 alone would
	// hit the default. The NP test relies on ;rn overriding.
	bgcfApp := bgcf.New(bgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: bgcfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		Routes: map[string]string{
			"+1999": fmt.Sprintf("sip:127.0.0.1:%d", mgcfPort),
			"*":     "sip:blackhole@127.0.0.1:1", // default would fail
		},
	})
	if err := bgcfApp.Start(ctx); err != nil {
		t.Fatalf("bgcf: %v", err)
	}
	defer bgcfApp.Stop(ctx)

	presApp := presence.New(presence.Config{
		SIPHost: "127.0.0.1", SIPPort: presPort, ProbeAddr: probe(), MetricsAddr: probe(),
	})
	if err := presApp.Start(ctx); err != nil {
		t.Fatalf("presence: %v", err)
	}
	defer presApp.Stop(ctx)

	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   icscfURI,
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", bgcfPort),
		HomeDomain: domain, HomeDomains: []string{domain, "127.0.0.1"},
		DNSServer: dnsApp.Addr(), ENUMZone: "e164.arpa", MaxExpires: time.Hour,
	})
	if err := scscfApp.Start(ctx); err != nil {
		t.Fatalf("scscf: %v", err)
	}
	defer scscfApp.Stop(ctx)

	icscfApp := icscf.New(icscf.Config{
		SIPHost: "127.0.0.1", SIPPort: icscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		SCSCFSet:   []string{fmt.Sprintf("sip:127.0.0.1:%d", scscfPort)},
		HomeDomain: domain,
	})
	if err := icscfApp.Start(ctx); err != nil {
		t.Fatalf("icscf: %v", err)
	}
	defer icscfApp.Stop(ctx)

	pcscfApp := pcscf.New(pcscf.Config{
		SIPHost: "127.0.0.1", SIPPort: pcscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		ICSCFURI:   icscfURI,
		HomeDomain: domain, VisitedNet: domain,
	})
	if err := pcscfApp.Start(ctx); err != nil {
		t.Fatalf("pcscf: %v", err)
	}
	defer pcscfApp.Stop(ctx)

	pcscfAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pcscfPort}
	alice := newUE(t, "alice", "001010000000001@"+domain, "sip:alice@"+domain, aliceK, aliceOPc, pcscfAddr)
	defer alice.close()
	// dave has no ISIM keys; the digest helper never touches k/opc.
	dave := newUE(t, "dave", "dave@"+domain, "sip:dave@"+domain, "", "", pcscfAddr)
	defer dave.close()

	// ═════ SIP Digest registration (no ISIM) + GRUU ═════
	t.Run("SIPDigestAndGRUU", func(t *testing.T) {
		ok := dave.registerDigest(domain, "dave-secret", 3600)
		if ok == nil {
			t.Fatal("SIP Digest registration failed")
		}
		contact := ok.GetHeader(sip.HdrContact)
		if !strings.Contains(contact, "pub-gruu") {
			t.Fatalf("200 OK without pub-gruu (RFC 5627): %q", contact)
		}
	})

	alice.register(domain, 3600)
	if t.Failed() {
		t.Fatal("alice registration failed")
	}

	// ═════ Presence PUBLISH → SUBSCRIBE → NOTIFY ═════
	t.Run("Presence", func(t *testing.T) {
		pidf := `<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" entity="sip:dave@` + domain +
			`"><tuple id="t1"><status><basic>open</basic></status></tuple></presence>`
		pub := dave.foreRequest("PUBLISH", "sip:dave@"+domain)
		pub.SetHeader(sip.HdrFrom, sip.BuildFrom("", dave.impu, ""))
		pub.SetHeader(sip.HdrTo, sip.BuildTo("", "sip:dave@"+domain, ""))
		pub.SetHeader(sip.HdrEvent, "presence")
		pub.SetHeader(sip.HdrExpires, "3600")
		pub.SetHeader(sip.HdrContentType, "application/pidf+xml")
		pub.Body = pidf
		pub.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(pidf)))
		for _, sr := range dave.serviceRoute {
			pub.AddHeader(sip.HdrRoute, sr, false)
		}
		dave.send(pub)
		pubOK := dave.waitResponse(200, 5*time.Second)
		if pubOK.GetHeader(sip.HdrSIPETag) == "" {
			t.Fatal("PUBLISH 200 without SIP-ETag (RFC 3903)")
		}

		// alice watches dave.
		sub := alice.newRequest("SUBSCRIBE", "sip:dave@"+domain)
		sub.SetHeader(sip.HdrFrom, sip.BuildFrom("", alice.impu, ""))
		sub.SetHeader(sip.HdrTo, sip.BuildTo("", "sip:dave@"+domain, ""))
		sub.SetHeader(sip.HdrContact, "<"+alice.contact()+">")
		sub.SetHeader(sip.HdrEvent, "presence")
		sub.SetHeader(sip.HdrExpires, "3600")
		for _, sr := range alice.serviceRoute {
			sub.AddHeader(sip.HdrRoute, sr, false)
		}
		alice.send(sub)

		// The initial NOTIFY must carry dave's OPEN pidf.
		deadline := time.After(6 * time.Second)
		for {
			select {
			case m := <-alice.msgs:
				if req, ok := m.(*sip.SipRequest); ok && req.Method == "NOTIFY" {
					alice.send(sip.BuildResponse(req, 200))
					if strings.Contains(req.Body, "<basic>open</basic>") {
						return
					}
				}
			case <-deadline:
				t.Fatal("no presence NOTIFY with open state")
			}
		}
	})

	// ═════ Number portability: ;rn routes the breakout ═════
	t.Run("NumberPortability", func(t *testing.T) {
		// Dialled +15551234567 (no route), ported to +1999… network.
		inv := alice.invite("tel:+15551234567;rn=+19998887777")
		trunkInv := trunk.waitRequest("INVITE", 5*time.Second)
		trunk.answer(trunkInv)
		ok := alice.waitResponse(200, 5*time.Second)
		alice.ackFor(inv, ok)
		trunk.waitRequest("ACK", 5*time.Second)
		alice.byeFor(inv, ok)
		tb := trunk.waitRequest("BYE", 5*time.Second)
		trunk.send(sip.BuildResponse(tb, 200))
		alice.waitResponse(200, 5*time.Second)
	})
}

// registerDigest runs a plain RFC 2617 two-round registration (no
// AKA / Milenage) for a SIP Digest subscriber.
func (u *testUE) registerDigest(domain, password string, expires int) *sip.SipResponse {
	reg := u.foreRequest("REGISTER", "sip:"+domain)
	reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg.SetHeader(sip.HdrExpires, fmt.Sprintf("%d", expires))
	reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response=""`,
		u.impi, domain, domain))
	u.send(reg)
	resp := u.waitResponse(401, 5*time.Second)

	params := sip.ParseAuthorization(resp.GetHeader(sip.HdrWWWAuthenticate))
	nonce := params["nonce"]
	uri := "sip:" + domain
	nc, cnonce, qop := "00000001", "0a4f113b", "auth"
	ha1 := md5hex(u.impi + ":" + domain + ":" + password)
	ha2 := md5hex("REGISTER:" + uri)
	response := md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)

	reg2 := u.foreRequest("REGISTER", "sip:"+domain)
	reg2.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg2.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg2.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg2.SetHeader(sip.HdrExpires, fmt.Sprintf("%d", expires))
	reg2.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="%s", nonce="%s", nc=%s, cnonce="%s", qop=%s, algorithm=MD5, response="%s"`,
		u.impi, domain, uri, nonce, nc, cnonce, qop, response))
	u.send(reg2)
	ok := u.waitResponse(200, 5*time.Second)
	u.serviceRoute = nil
	for _, sr := range ok.GetHeaderValues(sip.HdrServiceRoute) {
		u.serviceRoute = append(u.serviceRoute, sr)
	}
	return ok
}
