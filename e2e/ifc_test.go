// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// iFC DefaultHandling e2e (TS 23.218 §6.3): an unreachable Application
// Server with DefaultHandling = SESSION_CONTINUED must be SKIPPED so
// the session proceeds; with SESSION_TERMINATED the session must FAIL.
package e2e

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/scscf"
)

func TestIFCDefaultHandling(t *testing.T) {
	ctx := context.Background()
	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	asPort := freeUDPPort(t)
	probe := func() string { return freeTCPAddr(t) }
	deadASURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", asPort)

	// A failing Application Server: it answers every INVITE with 500
	// (an AS server error — a 5xx, which DefaultHandling governs). A
	// real deployment sees this when an AS is up but broken; it fails
	// fast, unlike an unreachable port (which would wait Timer B).
	as := sip.NewEndpoint("127.0.0.1", asPort)
	as.Resolver = &sip.Resolver{}
	as.OnRequest = func(tx sip.ServerTx) {
		if tx.Request().Method == "ACK" {
			return
		}
		resp := sip.BuildResponse(tx.Request(), 500)
		sip.ToTag(resp)
		tx.Respond(resp)
	}
	if err := as.Start(); err != nil {
		t.Fatalf("as: %v", err)
	}
	defer as.Stop()

	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)

	// alice's ORIGINATING INVITE iFC #0 points at a dead AS. bob is
	// plain. We flip alice's DefaultHandling between the two subtests
	// by re-provisioning + forcing a fresh S-CSCF profile via
	// re-registration.
	provisionAlice := func(dh int) {
		sub := hss.Subscriber{
			IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc, AMF: "8000", SQN: 32,
			IMPUs: []string{"sip:alice@" + domain},
			IFCs: []hss.IFC{
				{Priority: 0, Method: "INVITE", SessionCase: 0, AS: deadASURI, DefaultHandling: dh},
			},
		}
		if err := hssApp.SubscriberStore().PutSubscriber(&sub); err != nil {
			t.Fatalf("provision: %v", err)
		}
	}
	bob := hss.Subscriber{
		IMPI: "001010000000002@" + domain, K: bobK, OPc: bobOPc, AMF: "8000", SQN: 64,
		IMPUs: []string{"sip:bob@" + domain},
	}
	if err := hssApp.SubscriberStore().PutSubscriber(&bob); err != nil {
		t.Fatalf("provision bob: %v", err)
	}

	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", scscfPort), // unused here
		HomeDomain: domain, HomeDomains: []string{domain, "127.0.0.1"},
		MaxExpires: time.Hour,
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
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		HomeDomain: domain, VisitedNet: domain,
	})
	if err := pcscfApp.Start(ctx); err != nil {
		t.Fatalf("pcscf: %v", err)
	}
	defer pcscfApp.Stop(ctx)

	pcscfAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pcscfPort}

	// ═════ SESSION_CONTINUED: dead AS is skipped, bob rings ═════
	t.Run("Continued", func(t *testing.T) {
		provisionAlice(0) // SESSION_CONTINUED
		alice := newUE(t, "alice", "001010000000001@"+domain, "sip:alice@"+domain, aliceK, aliceOPc, pcscfAddr)
		defer alice.close()
		bobUE := newUE(t, "bob", "001010000000002@"+domain, "sip:bob@"+domain, bobK, bobOPc, pcscfAddr)
		defer bobUE.close()
		alice.register(domain, 3600)
		bobUE.register(domain, 3600)

		inv := alice.invite("sip:bob@" + domain)
		// The AS 500s; SESSION_CONTINUED skips it and iFC proceeds to
		// routing — bob rings.
		bobInv := bobUE.waitRequest("INVITE", 10*time.Second)
		bobUE.answer(bobInv)
		ok := alice.waitResponse(200, 10*time.Second)
		alice.ackFor(inv, ok)
		bobUE.waitRequest("ACK", 5*time.Second)
		alice.byeFor(inv, ok)
		bb := bobUE.waitRequest("BYE", 5*time.Second)
		bobUE.send(sip.BuildResponse(bb, 200))
		alice.waitResponse(200, 5*time.Second)
	})

	// ═════ SESSION_TERMINATED: dead AS fails the call ═════
	t.Run("Terminated", func(t *testing.T) {
		provisionAlice(1) // SESSION_TERMINATED
		// Fresh UE (new contact) forces full auth so the S-CSCF
		// re-downloads alice's profile with the updated DH.
		alice := newUE(t, "alice2", "001010000000001@"+domain, "sip:alice@"+domain, aliceK, aliceOPc, pcscfAddr)
		defer alice.close()
		alice.register(domain, 3600)

		alice.invite("sip:bob@" + domain)
		// The AS 500s; SESSION_TERMINATED relays the failure.
		code := 0
		deadline := time.After(10 * time.Second)
		for code == 0 {
			select {
			case m := <-alice.msgs:
				if resp, ok := m.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
					code = resp.StatusCode
				}
			case <-deadline:
				t.Fatal("timeout waiting for terminating failure")
			}
		}
		if code < 400 {
			t.Fatalf("SESSION_TERMINATED should fail the call, got %d", code)
		}
	})
}
