// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// P0 feature e2e: the production-hardening behaviours added on top
// of the base call flows —
//
//	fast re-REGISTER      TS 24.229 §5.4.1.4 re-auth skip (ceiling C4)
//	media authorization   TS 23.228 §5.4a — P-CSCF (AF) ↔ PCF app
//	                      sessions bound at answer, freed at BYE
//	100rel / PRACK        RFC 3262 through the whole proxy chain to
//	                      the MGCF, with an RFC 3312 precondition SDP
//	network-initiated     TS 29.228 §6.1.7 RTR from the HSS →
//	deregistration        S-CSCF eviction → reg-event NOTIFY →
//	                      P-CSCF path teardown (TS 24.229 §5.2.3)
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
	"github.com/TelcoFoundry/ims/nf/enumdns"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/mgcf"
	"github.com/TelcoFoundry/ims/nf/pcfsim"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/scscf"
)

func TestP0Features(t *testing.T) {
	ctx := context.Background()

	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	bgcfPort := freeUDPPort(t)
	mgcfPort := freeUDPPort(t)
	pcfAddr := freeTCPAddr(t)
	probe := func() string { return freeTCPAddr(t) }

	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)
	for _, sub := range []hss.Subscriber{
		{IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc, AMF: "8000", SQN: 32,
			IMPUs: []string{"sip:alice@" + domain, "tel:+19995550001"}},
		{IMPI: "001010000000002@" + domain, K: bobK, OPc: bobOPc, AMF: "8000", SQN: 64,
			IMPUs: []string{"sip:bob@" + domain, "tel:+19995550002"}},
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

	pcfApp := pcfsim.New(pcfsim.Config{Addr: pcfAddr, ProbeAddr: probe(), MetricsAddr: probe()})
	if err := pcfApp.Start(ctx); err != nil {
		t.Fatalf("pcfsim: %v", err)
	}
	defer pcfApp.Stop(ctx)

	mgcfApp := mgcf.New(mgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: mgcfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		RingDelay: 30 * time.Millisecond, BusyPrefix: "+99986", NoAnswerPrefix: "+99980",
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

	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort, ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", bgcfPort),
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
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		HomeDomain: domain, VisitedNet: domain,
		PCFEndpoint: "http://" + pcfAddr,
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

	alice.register(domain, 3600)
	bob.register(domain, 3600)
	if t.Failed() {
		t.Fatal("baseline registration failed")
	}

	// ═════ C4: re-REGISTER without re-authentication ═════
	t.Run("FastReRegister", func(t *testing.T) {
		ok := alice.reRegister(domain, 3600)
		if len(ok.GetHeaderValues(sip.HdrServiceRoute)) == 0 {
			t.Fatal("fast re-REGISTER 200 without Service-Route")
		}
	})

	// ═════ Media authorization: PCF app session lifecycle ═════
	t.Run("MediaAuthorization", func(t *testing.T) {
		inv := alice.invite("sip:bob@" + domain)
		bobInv := bob.waitRequest("INVITE", 5*time.Second)
		bob.answer(bobInv)
		ok := alice.waitResponse(200, 5*time.Second)
		alice.ackFor(inv, ok)
		bob.waitRequest("ACK", 5*time.Second)

		if n := pcfSessions(t, pcfAddr); !waitFor(func() bool { return pcfSessions(t, pcfAddr) >= 1 }) {
			t.Fatalf("no PCF app session after answer (have %d)", n)
		}

		alice.byeFor(inv, ok)
		bobBye := bob.waitRequest("BYE", 5*time.Second)
		bob.send(sip.BuildResponse(bobBye, 200))
		alice.waitResponse(200, 5*time.Second)

		if !waitFor(func() bool { return pcfSessions(t, pcfAddr) == 0 }) {
			t.Fatalf("PCF app session not released after BYE (%d left)", pcfSessions(t, pcfAddr))
		}
	})

	// ═════ RFC 3262 reliable provisionals to the MGCF ═════
	t.Run("ReliableProvisionals", func(t *testing.T) {
		inv := alice.inviteWith("tel:+15559990001", map[string]string{
			sip.HdrSupported: "100rel",
		}, "a=des:qos mandatory local sendrecv\r\n")

		sess := alice.waitResponse(183, 5*time.Second)
		if req := sess.GetHeader(sip.HdrRequire); !strings.Contains(req, "100rel") {
			t.Fatalf("183 not reliable: Require=%q", req)
		}
		if sess.GetHeader(sip.HdrRSeq) == "" {
			t.Fatal("reliable 183 without RSeq")
		}
		if !strings.Contains(sess.Body, "a=curr:qos") {
			t.Fatalf("183 SDP without precondition answer: %q", sess.Body)
		}

		alice.prackFor(inv, sess)

		// PRACK's 200, then the INVITE's ringing + 200 (match on CSeq).
		sawPrackOK, sawInviteOK := false, false
		var final *sip.SipResponse
		deadline := time.After(5 * time.Second)
		for !sawInviteOK {
			select {
			case m := <-alice.msgs:
				resp, ok := m.(*sip.SipResponse)
				if !ok {
					continue
				}
				_, method := sip.CSeqParts(&resp.SipMessage)
				switch {
				case method == "PRACK" && resp.StatusCode == 200:
					sawPrackOK = true
				case method == "INVITE" && resp.StatusCode == 200:
					sawInviteOK = true
					final = resp
				case resp.StatusCode >= 300:
					t.Fatalf("unexpected final %d %s (CSeq %s)", resp.StatusCode, resp.Reason, method)
				}
			case <-deadline:
				t.Fatalf("timeout (PRACK OK seen: %v, INVITE OK seen: %v)", sawPrackOK, sawInviteOK)
			}
		}
		if !sawPrackOK {
			t.Fatal("PRACK was never answered")
		}
		alice.ackFor(inv, final)
	})

	// ═════ HSS-initiated deregistration (RTR → reg-event → edge) ═════
	t.Run("NetworkInitiatedDereg", func(t *testing.T) {
		acked, err := hssApp.PushDeregister(ctx, "001010000000002@"+domain, false)
		if err != nil || acked == 0 {
			t.Fatalf("RTR delivery: acked=%d err=%v", acked, err)
		}
		// S-CSCF eviction: terminating INVITE to bob → 480.
		alice.invite("sip:bob@" + domain)
		deadline := time.After(5 * time.Second)
		for {
			select {
			case m := <-alice.msgs:
				if resp, ok := m.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
					if resp.StatusCode != 480 {
						t.Fatalf("expected 480 after RTR, got %d", resp.StatusCode)
					}
					goto edge
				}
			case <-deadline:
				t.Fatal("timeout waiting for 480")
			}
		}
	edge:
		// P-CSCF path teardown via reg-event NOTIFY: bob's ORIGINATING
		// requests must now be rejected at the edge (403 — source no
		// longer matches a registration path).
		if !waitFor(func() bool {
			bob.invite("sip:alice@" + domain)
			deadline := time.After(2 * time.Second)
			for {
				select {
				case m := <-bob.msgs:
					if resp, ok := m.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
						return resp.StatusCode == 403
					}
				case <-deadline:
					return false
				}
			}
		}) {
			t.Fatal("P-CSCF did not tear the registration path down after reg-event NOTIFY")
		}
	})
}

// waitFor polls cond for up to 5s.
func waitFor(cond func() bool) bool {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// pcfSessions reads the pcfsim active-session count.
func pcfSessions(t *testing.T, addr string) int {
	resp, err := http.Get("http://" + addr + "/sessions")
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	var out struct {
		Count int `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return -1
	}
	return out.Count
}

// ── UE helper extensions (P0) ─────────────────────────────────────

// reRegister sends ONE unprotected REGISTER and expects a direct 200
// (the C4 fast path — no 401 challenge round).
func (u *testUE) reRegister(domain string, expires int) *sip.SipResponse {
	reg := u.foreRequest("REGISTER", "sip:"+domain)
	reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg.SetHeader(sip.HdrExpires, fmt.Sprintf("%d", expires))
	reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response=""`,
		u.impi, domain, domain))
	u.send(reg)
	return u.waitResponse(200, 5*time.Second)
}

// inviteWith is invite() plus extra headers and extra SDP lines.
func (u *testUE) inviteWith(ruri string, headers map[string]string, extraSDP string) *sip.SipRequest {
	inv := u.foreRequest("INVITE", ruri)
	inv.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	inv.SetHeader(sip.HdrTo, sip.BuildTo("", ruri, ""))
	inv.SetHeader(sip.HdrContact, "<"+u.contact()+">")
	for k, v := range headers {
		inv.SetHeader(k, v)
	}
	for _, sr := range u.serviceRoute {
		inv.AddHeader(sip.HdrRoute, sr, false)
	}
	sdp := "v=0\r\no=ue 0 0 IN IP4 127.0.0.1\r\ns=call\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4002 RTP/AVP 0\r\n" + extraSDP
	inv.Body = sdp
	inv.SetHeader(sip.HdrContentType, "application/sdp")
	inv.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
	u.send(inv)
	return inv
}

// prackFor acknowledges a reliable provisional (RFC 3262 §4).
func (u *testUE) prackFor(inv *sip.SipRequest, prov *sip.SipResponse) {
	ruri := inv.RequestURI
	if c := prov.GetHeader(sip.HdrContact); c != "" {
		if addr, err := sip.ParseAddress(c); err == nil {
			ruri = addr.URI.String()
		}
	}
	prack := u.newRequest("PRACK", ruri)
	prack.SetHeader(sip.HdrFrom, inv.GetHeader(sip.HdrFrom))
	prack.SetHeader(sip.HdrTo, prov.GetHeader(sip.HdrTo))
	prack.SetHeader(sip.HdrCallID, inv.GetHeader(sip.HdrCallID))
	num, _ := sip.CSeqParts(&inv.SipMessage)
	prack.SetHeader(sip.HdrRAck, fmt.Sprintf("%s %s INVITE", prov.GetHeader(sip.HdrRSeq), num))
	rrs := prov.GetHeaderValues(sip.HdrRecordRoute)
	for i := len(rrs) - 1; i >= 0; i-- {
		prack.AddHeader(sip.HdrRoute, rrs[i], false)
	}
	u.send(prack)
}
