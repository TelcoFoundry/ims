// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P1 feature e2e — service breadth on top of the P0 core:
//
//	MMTel TAS         TS 24.611 barring, TS 24.604 CFU diversion,
//	                  configured over the JSON admin API and Ut/XCAP
//	                  (TS 24.623 simservs)
//	conferencing      TS 24.147 / RFC 4579: factory INVITE, RFC 4575
//	                  conference event package, RFC 3515 REFER add
//	SMS               store-and-forward AS: direct delivery when
//	                  registered, 202 + queue + redelivery around a
//	                  deregistration (TS 24.341-shaped semantics)
//	emergency         urn:service:sos from the UE → P-CSCF detection
//	                  (TS 24.229 §5.2.10) → E-CSCF → PSAP
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/bgcf"
	"github.com/TelcoFoundry/ims/nf/ecscf"
	"github.com/TelcoFoundry/ims/nf/enumdns"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/mgcf"
	"github.com/TelcoFoundry/ims/nf/mrf"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/scscf"
	"github.com/TelcoFoundry/ims/nf/smsc"
	"github.com/TelcoFoundry/ims/nf/tas"
)

const carolK = "8baf473f2f8fd09487cccbd7097c6862"
const carolOPc = "8e27b6af0e692e750f32667a3b14605d"

func TestP1Features(t *testing.T) {
	ctx := context.Background()

	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	bgcfPort := freeUDPPort(t)
	mgcfPort := freeUDPPort(t)
	tasPort := freeUDPPort(t)
	smscPort := freeUDPPort(t)
	mrfPort := freeUDPPort(t)
	ecscfPort := freeUDPPort(t)
	tasProbe := freeTCPAddr(t)
	smscProbe := freeTCPAddr(t)
	probe := func() string { return freeTCPAddr(t) }

	tasURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", tasPort)
	smscURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", smscPort)
	icscfURI := fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort)

	// ── HSS: subscribers WITH iFCs (TAS on INVITE both cases; SMSC
	// on terminating MESSAGE) ────────────────────────────────────
	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)

	ifcs := []hss.IFC{
		{Priority: 0, Method: "INVITE", SessionCase: 0, AS: tasURI},
		{Priority: 1, Method: "INVITE", SessionCase: 1, AS: tasURI},
		{Priority: 2, Method: "MESSAGE", SessionCase: 1, AS: smscURI},
	}
	for _, sub := range []hss.Subscriber{
		{IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc, AMF: "8000", SQN: 32,
			IMPUs: []string{"sip:alice@" + domain, "tel:+19995550001"}, IFCs: ifcs},
		{IMPI: "001010000000002@" + domain, K: bobK, OPc: bobOPc, AMF: "8000", SQN: 64,
			IMPUs: []string{"sip:bob@" + domain, "tel:+19995550002"}, IFCs: ifcs},
		{IMPI: "001010000000003@" + domain, K: carolK, OPc: carolOPc, AMF: "8000", SQN: 96,
			IMPUs: []string{"sip:carol@" + domain, "tel:+19995550003"}, IFCs: ifcs},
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

	mgcfApp := mgcf.New(mgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: mgcfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		RingDelay: 20 * time.Millisecond, BusyPrefix: "+99986", NoAnswerPrefix: "+99980",
	})
	if err := mgcfApp.Start(ctx); err != nil {
		t.Fatalf("mgcf: %v", err)
	}
	defer mgcfApp.Stop(ctx)

	bgcfApp := bgcf.New(bgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: bgcfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		Routes: map[string]string{"*": fmt.Sprintf("sip:127.0.0.1:%d", mgcfPort)},
	})
	if err := bgcfApp.Start(ctx); err != nil {
		t.Fatalf("bgcf: %v", err)
	}
	defer bgcfApp.Stop(ctx)

	tasApp := tas.New(tas.Config{
		SIPHost: "127.0.0.1", SIPPort: tasPort,
		ProbeAddr: tasProbe, MetricsAddr: probe(),
		HomeCountryPrefix: "+1",
	})
	if err := tasApp.Start(ctx); err != nil {
		t.Fatalf("tas: %v", err)
	}
	defer tasApp.Stop(ctx)

	smscApp := smsc.New(smsc.Config{
		SIPHost: "127.0.0.1", SIPPort: smscPort,
		ProbeAddr: smscProbe, MetricsAddr: probe(),
		RouteURI:      icscfURI,
		RetryInterval: 500 * time.Millisecond,
		Validity:      time.Hour,
	})
	if err := smscApp.Start(ctx); err != nil {
		t.Fatalf("smsc: %v", err)
	}
	defer smscApp.Stop(ctx)

	mrfApp := mrf.New(mrf.Config{
		SIPHost: "127.0.0.1", SIPPort: mrfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		Domain: domain, RouteURI: icscfURI,
		MediaPortMin: 43000, MediaPortMax: 43099, MaxParties: 4,
	})
	if err := mrfApp.Start(ctx); err != nil {
		t.Fatalf("mrf: %v", err)
	}
	defer mrfApp.Stop(ctx)

	// The PSAP answers back toward the E-CSCF (its upstream peer).
	psap := newUE(t, "psap", "psap@"+domain, "sip:psap@"+domain, aliceK, aliceOPc,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ecscfPort})
	defer psap.close()
	ecscfApp := ecscf.New(ecscf.Config{
		SIPHost: "127.0.0.1", SIPPort: ecscfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		PSAPRoutes: map[string]string{"": fmt.Sprintf("sip:psap@%s", psap.addr.String())},
	})
	if err := ecscfApp.Start(ctx); err != nil {
		t.Fatalf("ecscf: %v", err)
	}
	defer ecscfApp.Stop(ctx)

	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   icscfURI,
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", bgcfPort),
		MRFURI:     fmt.Sprintf("sip:127.0.0.1:%d;lr", mrfPort),
		HomeDomain: domain, HomeDomains: []string{domain, "127.0.0.1"},
		DNSServer: dnsApp.Addr(), ENUMZone: "e164.arpa",
		MaxExpires: time.Hour, SessionMaxHours: 24,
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
		ECSCFURI:         fmt.Sprintf("sip:127.0.0.1:%d;lr", ecscfPort),
		EmergencyNumbers: []string{"112", "911"},
	})
	if err := pcscfApp.Start(ctx); err != nil {
		t.Fatalf("pcscf: %v", err)
	}
	defer pcscfApp.Stop(ctx)

	pcscfAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pcscfPort}
	alice := newUE(t, "alice", "001010000000001@"+domain, "sip:alice@"+domain, aliceK, aliceOPc, pcscfAddr)
	defer alice.close()
	bob := newUE(t, "bob", "001010000000002@"+domain, "sip:bob@"+domain, bobK, bobOPc, pcscfAddr)
	defer bob.close()
	carol := newUE(t, "carol", "001010000000003@"+domain, "sip:carol@"+domain, carolK, carolOPc, pcscfAddr)
	defer carol.close()

	alice.register(domain, 3600)
	bob.register(domain, 3600)
	carol.register(domain, 3600)
	if t.Failed() {
		t.Fatal("baseline registration failed")
	}
	tasHTTP := "http://" + tasProbe

	// ═════ MMTel: barring + CFU diversion via the TAS ═════
	t.Run("SupplementaryServices", func(t *testing.T) {
		// BAOC for alice → her INVITE dies with 603 at the TAS.
		putSS(t, tasHTTP, "sip:alice@"+domain, `{"service":"BAOC","active":true}`)
		alice.invite("sip:bob@" + domain)
		if code := finalStatus(t, alice, 5*time.Second); code != 603 {
			t.Fatalf("BAOC: want 603 Decline, got %d", code)
		}
		putSS(t, tasHTTP, "sip:alice@"+domain, `{"service":"BAOC","active":false}`)

		// ACR (TS 24.611 §4.5.2.7): carol rejects anonymous callers.
		// alice calls with Privacy: id → 433 Anonymity Disallowed.
		putSS(t, tasHTTP, "sip:carol@"+domain, `{"service":"ACR","active":true}`)
		acr := alice.foreRequest("INVITE", "sip:carol@"+domain)
		acr.SetHeader(sip.HdrFrom, sip.BuildFrom("", alice.impu, ""))
		acr.SetHeader(sip.HdrTo, sip.BuildTo("", "sip:carol@"+domain, ""))
		acr.SetHeader(sip.HdrContact, "<"+alice.contact()+">")
		acr.SetHeader(sip.HdrPrivacy, "id")
		for _, sr := range alice.serviceRoute {
			acr.AddHeader(sip.HdrRoute, sr, false)
		}
		alice.send(acr)
		if code := finalStatus(t, alice, 5*time.Second); code != 433 {
			t.Fatalf("ACR: want 433 Anonymity Disallowed, got %d", code)
		}
		putSS(t, tasHTTP, "sip:carol@"+domain, `{"service":"ACR","active":false}`)

		// CFU: bob diverts to carol → alice's call rings CAROL.
		putSS(t, tasHTTP, "sip:bob@"+domain,
			`{"service":"CFU","active":true,"target":"sip:carol@`+domain+`"}`)
		inv := alice.invite("sip:bob@" + domain)
		carolInv := carol.waitRequest("INVITE", 5*time.Second)
		if div := carolInv.GetHeader("Diversion"); !strings.Contains(div, "bob") {
			t.Fatalf("diverted INVITE without Diversion context: %q", div)
		}
		carol.answer(carolInv)
		ok := alice.waitResponse(200, 5*time.Second)
		alice.ackFor(inv, ok)
		carol.waitRequest("ACK", 5*time.Second)
		alice.byeFor(inv, ok)
		carolBye := carol.waitRequest("BYE", 5*time.Second)
		carol.send(sip.BuildResponse(carolBye, 200))
		alice.waitResponse(200, 5*time.Second)
		putSS(t, tasHTTP, "sip:bob@"+domain, `{"service":"CFU","active":false}`)
	})

	// ═════ Ut/XCAP simservs round trip ═════
	t.Run("XCAP", func(t *testing.T) {
		doc := `<?xml version="1.0"?><simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap">` +
			`<outgoing-communication-barring active="true"/></simservs>`
		u := tasHTTP + "/xcap/simservs.ngn.etsi.org/users/" + "sip:alice@" + domain + "/simservs.xml"
		req, _ := http.NewRequest(http.MethodPut, u, strings.NewReader(doc))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("XCAP PUT: %v %v", err, resp)
		}
		resp.Body.Close()

		alice.invite("sip:bob@" + domain)
		if code := finalStatus(t, alice, 5*time.Second); code != 603 {
			t.Fatalf("XCAP barring: want 603, got %d", code)
		}

		get, err := http.Get(u)
		if err != nil || get.StatusCode != 200 {
			t.Fatalf("XCAP GET: %v", err)
		}
		get.Body.Close()

		del, _ := http.NewRequest(http.MethodDelete, u, nil)
		if resp, err := http.DefaultClient.Do(del); err != nil || resp.StatusCode != 200 {
			t.Fatalf("XCAP DELETE: %v", err)
		}
	})

	// ═════ Conferencing: factory, event package, REFER add ═════
	t.Run("Conference", func(t *testing.T) {
		inv := alice.invite("sip:conference-factory@" + domain)
		ok := alice.waitResponse(200, 5*time.Second)
		contact := ok.GetHeader(sip.HdrContact)
		if !strings.Contains(contact, "isfocus") {
			t.Fatalf("factory 200 without ;isfocus: %q", contact)
		}
		confAddr, err := sip.ParseAddress(contact)
		if err != nil {
			t.Fatal(err)
		}
		confURI := confAddr.URI.String()
		alice.ackFor(inv, ok)

		// Subscribe to the conference event package.
		sub := alice.newRequest("SUBSCRIBE", confURI)
		sub.SetHeader(sip.HdrFrom, sip.BuildFrom("", alice.impu, ""))
		sub.SetHeader(sip.HdrTo, sip.BuildTo("", confURI, ""))
		sub.SetHeader(sip.HdrContact, "<"+alice.contact()+">")
		sub.SetHeader(sip.HdrEvent, "conference")
		sub.SetHeader(sip.HdrExpires, "300")
		for _, sr := range alice.serviceRoute {
			sub.AddHeader(sip.HdrRoute, sr, false)
		}
		alice.send(sub)

		// REFER bob into the conference.
		ref := alice.newRequest("REFER", confURI)
		ref.SetHeader(sip.HdrFrom, sip.BuildFrom("", alice.impu, ""))
		ref.SetHeader(sip.HdrTo, sip.BuildTo("", confURI, ""))
		ref.SetHeader(sip.HdrContact, "<"+alice.contact()+">")
		ref.SetHeader(sip.HdrReferTo, "<sip:bob@"+domain+">")
		for _, sr := range alice.serviceRoute {
			ref.AddHeader(sip.HdrRoute, sr, false)
		}
		alice.send(ref)

		// Bob receives the focus INVITE and answers.
		bobInv := bob.waitRequest("INVITE", 5*time.Second)
		if rb := bobInv.GetHeader(sip.HdrReferredBy); !strings.Contains(rb, "alice") {
			t.Fatalf("focus INVITE without Referred-By: %q", rb)
		}
		bob.answer(bobInv)
		bob.waitRequest("ACK", 5*time.Second)

		// Alice's side: 200s for SUBSCRIBE/REFER, a sipfrag NOTIFY
		// confirming bob, and a conference-info NOTIFY listing 2
		// users. Respond 200 to every NOTIFY (RFC 6665 §4.3).
		sawSipfrag, sawTwoUsers := false, false
		deadline := time.After(6 * time.Second)
		for !(sawSipfrag && sawTwoUsers) {
			select {
			case m := <-alice.msgs:
				switch msg := m.(type) {
				case *sip.SipRequest:
					if msg.Method == "NOTIFY" {
						alice.send(sip.BuildResponse(msg, 200))
						ct := msg.GetHeader(sip.HdrContentType)
						if strings.Contains(ct, "sipfrag") && strings.Contains(msg.Body, "200") {
							sawSipfrag = true
						}
						if strings.Contains(ct, "conference-info") &&
							strings.Count(msg.Body, "<user ") >= 2 {
							sawTwoUsers = true
						}
					}
				case *sip.SipResponse:
					// 202 for REFER / 200 for SUBSCRIBE — fine.
				}
			case <-deadline:
				t.Fatalf("conference notifications incomplete (sipfrag=%v twoUsers=%v)",
					sawSipfrag, sawTwoUsers)
			}
		}
	})

	// ═════ SMS: direct delivery + store-and-forward ═════
	t.Run("SMS", func(t *testing.T) {
		// Registered target: direct delivery.
		alice.message("sip:bob@"+domain, "hello bob")
		bobMsg := bob.waitRequest("MESSAGE", 5*time.Second)
		if bobMsg.Body != "hello bob" {
			t.Fatalf("message body %q", bobMsg.Body)
		}
		bob.send(sip.BuildResponse(bobMsg, 200))
		if code := finalStatus(t, alice, 5*time.Second); code != 200 {
			t.Fatalf("direct delivery: want 200, got %d", code)
		}

		// Deregister bob → message is stored, sender sees 202.
		bob.register(domain, 0)
		alice.message("sip:bob@"+domain, "while you were out")
		if code := finalStatus(t, alice, 5*time.Second); code != 202 {
			t.Fatalf("offline delivery: want 202 Accepted, got %d", code)
		}
		if q := smscQueue(t, smscProbe); q != 1 {
			t.Fatalf("queue: want 1 stored, got %d", q)
		}

		// Re-register → the sweeper redelivers.
		bob.register(domain, 3600)
		redelivered := bob.waitRequest("MESSAGE", 10*time.Second)
		if redelivered.Body != "while you were out" {
			t.Fatalf("redelivered body %q", redelivered.Body)
		}
		bob.send(sip.BuildResponse(redelivered, 200))
		if !waitFor(func() bool { return smscQueue(t, smscProbe) == 0 }) {
			t.Fatal("queue not drained after redelivery")
		}
	})

	// ═════ Emergency: urn:service:sos → E-CSCF → PSAP ═════
	t.Run("Emergency", func(t *testing.T) {
		inv := alice.invite("urn:service:sos")
		psapInv := psap.waitRequest("INVITE", 5*time.Second)
		if pai := psapInv.GetHeader(sip.HdrPAssertedIdentity); !strings.Contains(pai, "alice") {
			t.Fatalf("emergency INVITE without asserted caller: %q", pai)
		}
		psap.answer(psapInv)
		ok := alice.waitResponse(200, 5*time.Second)
		alice.ackFor(inv, ok)
		psap.waitRequest("ACK", 5*time.Second)
	})
}

// ── helpers ───────────────────────────────────────────────────────

func putSS(t *testing.T, base, impu, body string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, base+"/ss/"+impu, strings.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode >= 300 {
		t.Fatalf("TAS admin PUT %s: %v %v", impu, err, resp)
	}
	resp.Body.Close()
}

func smscQueue(t *testing.T, probe string) int {
	resp, err := http.Get("http://" + probe + "/queue")
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	var out struct {
		Queued int `json:"queued"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return -1
	}
	return out.Queued
}

// finalStatus drains messages until a final response appears.
func finalStatus(t *testing.T, u *testUE, timeout time.Duration) int {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case m := <-u.msgs:
			if resp, ok := m.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
				return resp.StatusCode
			}
		case <-deadline:
			t.Fatal("timeout waiting for final response")
			return 0
		}
	}
}

// message sends a pager-mode MESSAGE (RFC 3428) with the registered
// route preloaded.
func (u *testUE) message(ruri, text string) *sip.SipRequest {
	msg := u.foreRequest("MESSAGE", ruri)
	msg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	msg.SetHeader(sip.HdrTo, sip.BuildTo("", ruri, ""))
	for _, sr := range u.serviceRoute {
		msg.AddHeader(sip.HdrRoute, sr, false)
	}
	msg.Body = text
	msg.SetHeader(sip.HdrContentType, "text/plain")
	msg.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(text)))
	u.send(msg)
	return msg
}
