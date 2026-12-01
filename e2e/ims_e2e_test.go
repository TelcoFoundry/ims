// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// End-to-end IMS core test: the whole core — P-CSCF, I-CSCF, S-CSCF,
// HSS (Cx over real Diameter/TCP), BGCF, MGCF, ENUM/DNS — boots
// in-process on loopback and two scripted UEs run the canonical
// call flows of TS 23.228:
//
//	registration      §5.2.2.3 (two-round IMS-AKA through P→I→S + HSS)
//	UE-to-UE session  §5.6/§5.7 (orig + term through both S-CSCF roles)
//	tel-URI session   §5.10 ENUM hit → on-net termination
//	PSTN breakout     §5.10 ENUM miss → BGCF → MGCF
//	deregistration    §5.3.2 (Expires: 0)
//
// Everything runs on 127.0.0.1 with kernel/fixed test ports — no
// external network, no external DNS: the "completely local" claim,
// executed.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/bgcf"
	"github.com/TelcoFoundry/ims/nf/enumdns"
	"github.com/TelcoFoundry/ims/nf/hss"
	"github.com/TelcoFoundry/ims/nf/icscf"
	"github.com/TelcoFoundry/ims/nf/mgcf"
	"github.com/TelcoFoundry/ims/nf/pcscf"
	"github.com/TelcoFoundry/ims/nf/scscf"
)

const (
	domain   = "ims.local"
	aliceK   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	aliceOPc = "cd63cb71954a9f4e48a5994e37a02baf"
	bobK     = "fec86ba6eb707ed08905757b1bb44b8f"
	bobOPc   = "1006020f0a478bf6b699f15c062e42b3"
)

// freeUDPPort asks the kernel for an unused UDP port.
func freeUDPPort(t *testing.T) int {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()
	return port
}

func freeTCPAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// chfStub is a minimal Nchf ConvergedCharging peer (the shape the
// BSS/OSS charging-mediation serves) recording create/release bodies.
type chfStub struct {
	mu       sync.Mutex
	creates  []map[string]any
	releases []map[string]any
}

func (c *chfStub) handler(baseURL func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		c.mu.Lock()
		defer c.mu.Unlock()
		switch {
		case r.URL.Path == "/nchf-convergedcharging/v3/chargingdata":
			c.creates = append(c.creates, body)
			w.Header().Set("Location",
				fmt.Sprintf("%s/nchf-convergedcharging/v3/chargingdata/cd-%d", baseURL(), len(c.creates)))
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(r.URL.Path, "/release"):
			c.releases = append(c.releases, body)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
}

func (c *chfStub) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.creates), len(c.releases)
}

func TestIMSCoreEndToEnd(t *testing.T) {
	ctx := context.Background()

	// ── port plan ────────────────────────────────────────────────
	hssAddr := freeTCPAddr(t)
	pcscfPort := freeUDPPort(t)
	icscfPort := freeUDPPort(t)
	scscfPort := freeUDPPort(t)
	bgcfPort := freeUDPPort(t)
	mgcfPort := freeUDPPort(t)

	// Probe/metrics listeners bind TCP — allocate TCP ports (a free
	// UDP port may sit in a Windows-excluded TCP range and fail bind).
	probe := func() string { return freeTCPAddr(t) }

	// ── HSS + provisioning ───────────────────────────────────────
	hssApp := hss.New(hss.Config{
		CxAddr: hssAddr, ProbeAddr: probe(), MetricsAddr: probe(),
		OriginHost: "hss." + domain, Realm: domain,
	})
	if err := hssApp.Start(ctx); err != nil {
		t.Fatalf("hss: %v", err)
	}
	defer hssApp.Stop(ctx)

	for _, sub := range []hss.Subscriber{
		{
			IMPI: "001010000000001@" + domain, K: aliceK, OPc: aliceOPc,
			AMF: "8000", SQN: 32,
			IMPUs: []string{"sip:alice@" + domain, "tel:+19995550001"},
		},
		{
			IMPI: "001010000000002@" + domain, K: bobK, OPc: bobOPc,
			AMF: "8000", SQN: 64,
			IMPUs: []string{"sip:bob@" + domain, "tel:+19995550002"},
		},
	} {
		s := sub
		if err := hssApp.SubscriberStore().PutSubscriber(&s); err != nil {
			t.Fatalf("provision: %v", err)
		}
	}

	// ── ENUM/DNS ─────────────────────────────────────────────────
	dnsApp := enumdns.New(enumdns.Config{
		Addr: "127.0.0.1:0", ProbeAddr: probe(), MetricsAddr: probe(),
		ENUMZone: "e164.arpa",
	})
	if err := dnsApp.Start(ctx); err != nil {
		t.Fatalf("enumdns: %v", err)
	}
	defer dnsApp.Stop(ctx)
	dnsApp.SetZone(enumdns.Zone{
		Numbers: map[string]string{
			"+19995550001": "sip:alice@" + domain,
			"+19995550002": "sip:bob@" + domain,
		},
	})
	dnsAddr := dnsApp.Addr()

	// ── MGCF / BGCF ──────────────────────────────────────────────
	mgcfApp := mgcf.New(mgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: mgcfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		RingDelay:  50 * time.Millisecond,
		BusyPrefix: "+99986", NoAnswerPrefix: "+99980",
	})
	if err := mgcfApp.Start(ctx); err != nil {
		t.Fatalf("mgcf: %v", err)
	}
	defer mgcfApp.Stop(ctx)

	bgcfApp := bgcf.New(bgcf.Config{
		SIPHost: "127.0.0.1", SIPPort: bgcfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		Routes: map[string]string{"*": fmt.Sprintf("sip:127.0.0.1:%d", mgcfPort)},
	})
	if err := bgcfApp.Start(ctx); err != nil {
		t.Fatalf("bgcf: %v", err)
	}
	defer bgcfApp.Stop(ctx)

	// ── stub CHF (the BSS/OSS charging-mediation stand-in) ──────
	chf := &chfStub{}
	var chfURL string
	chfSrv := httptest.NewServer(chf.handler(func() string { return chfURL }))
	chfURL = chfSrv.URL
	defer chfSrv.Close()

	// ── S-CSCF / I-CSCF / P-CSCF ─────────────────────────────────
	scscfApp := scscf.New(scscf.Config{
		SIPHost: "127.0.0.1", SIPPort: scscfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		BGCFURI:    fmt.Sprintf("sip:127.0.0.1:%d;lr", bgcfPort),
		HomeDomain: domain, HomeDomains: []string{domain, "127.0.0.1"},
		DNSServer: dnsAddr, ENUMZone: "e164.arpa",
		MaxExpires:  time.Hour,
		CHFEndpoint: chfURL,
	})
	if err := scscfApp.Start(ctx); err != nil {
		t.Fatalf("scscf: %v", err)
	}
	defer scscfApp.Stop(ctx)

	icscfApp := icscf.New(icscf.Config{
		SIPHost: "127.0.0.1", SIPPort: icscfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		HSSAddr:    hssAddr,
		SCSCFSet:   []string{fmt.Sprintf("sip:127.0.0.1:%d", scscfPort)},
		HomeDomain: domain,
	})
	if err := icscfApp.Start(ctx); err != nil {
		t.Fatalf("icscf: %v", err)
	}
	defer icscfApp.Stop(ctx)

	pcscfApp := pcscf.New(pcscf.Config{
		SIPHost: "127.0.0.1", SIPPort: pcscfPort,
		ProbeAddr: probe(), MetricsAddr: probe(),
		ICSCFURI:   fmt.Sprintf("sip:127.0.0.1:%d;lr", icscfPort),
		HomeDomain: domain, VisitedNet: domain,
	})
	if err := pcscfApp.Start(ctx); err != nil {
		t.Fatalf("pcscf: %v", err)
	}
	defer pcscfApp.Stop(ctx)

	pcscfAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pcscfPort}

	// ── UEs ──────────────────────────────────────────────────────
	alice := newUE(t, "alice", "001010000000001@"+domain, "sip:alice@"+domain,
		aliceK, aliceOPc, pcscfAddr)
	defer alice.close()
	bob := newUE(t, "bob", "001010000000002@"+domain, "sip:bob@"+domain,
		bobK, bobOPc, pcscfAddr)
	defer bob.close()

	// ═════ Registration (TS 23.228 §5.2.2.3) ═════
	t.Run("Registration", func(t *testing.T) {
		ok := alice.register(domain, 3600)
		if len(ok.GetHeaderValues(sip.HdrServiceRoute)) == 0 {
			t.Fatal("200 OK without Service-Route (RFC 3608)")
		}
		assoc := ok.GetHeaderValues(sip.HdrPAssociatedURI)
		if len(assoc) < 2 {
			t.Fatalf("P-Associated-URI should carry the implicit set, got %v", assoc)
		}
		bob.register(domain, 3600)
	})
	if t.Failed() {
		t.Fatal("registration failed — aborting")
	}

	// ═════ UE-to-UE call (TS 23.228 §5.6/§5.7) ═════
	t.Run("BasicCall", func(t *testing.T) {
		inv := alice.invite("sip:bob@" + domain)

		bobInv := bob.waitRequest("INVITE", 5*time.Second)
		if pai := bobInv.GetHeader(sip.HdrPAssertedIdentity); !strings.Contains(pai, "alice") {
			t.Fatalf("terminating INVITE without asserted originator: %q", pai)
		}
		if pcpi := bobInv.GetHeader(sip.HdrPCalledPartyID); !strings.Contains(pcpi, "bob") {
			t.Fatalf("P-Called-Party-ID missing/wrong: %q", pcpi)
		}
		if len(bobInv.GetHeaderValues(sip.HdrRecordRoute)) < 2 {
			t.Fatalf("expected Record-Route chain (P+S CSCFs), got %v",
				bobInv.GetHeaderValues(sip.HdrRecordRoute))
		}

		bob.answer(bobInv)
		ok := alice.waitResponse(200, 5*time.Second)

		alice.ackFor(inv, ok)
		bob.waitRequest("ACK", 5*time.Second)

		alice.byeFor(inv, ok)
		bobBye := bob.waitRequest("BYE", 5*time.Second)
		byeOK := sip.BuildResponse(bobBye, 200)
		bob.send(byeOK)
		alice.waitResponse(200, 5*time.Second)
	})

	// ═════ Charging (TS 32.260 CTF → Nchf, Phase-2 integration) ═════
	t.Run("ChargingRecords", func(t *testing.T) {
		// The S-CSCF served BOTH roles of the call: one charging
		// session per role, both released by the BYE. Creation and
		// release run off the signalling path, so poll.
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, r := chf.counts()
			if c >= 2 && r >= 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("charging sessions: %d created, %d released (want 2/2)", c, r)
			}
			time.Sleep(20 * time.Millisecond)
		}
		chf.mu.Lock()
		defer chf.mu.Unlock()
		roles := map[string]bool{}
		for _, body := range chf.creates {
			ims, ok := body["iMSChargingInformation"].(map[string]any)
			if !ok {
				t.Fatalf("create without iMSChargingInformation: %v", body)
			}
			// The ICID travels P-CSCF (P-Charging-Vector icid-value)
			// → S-CSCF → charging record; empty means that chain broke.
			if icid, _ := ims["imsChargingIdentifier"].(string); icid == "" {
				t.Fatalf("ICID missing (P-Charging-Vector path broken): %v", ims)
			}
			roles[ims["roleOfNode"].(string)] = true
		}
		if !roles["ORIGINATING"] || !roles["TERMINATING"] {
			t.Fatalf("want both charging roles, got %v", roles)
		}
		rel := chf.releases[0]
		muu := rel["multipleUnitUsage"].([]any)[0].(map[string]any)
		used := muu["usedUnitContainer"].([]any)[0].(map[string]any)
		if _, hasTime := used["time"]; !hasTime && used["totalVolume"] == nil {
			// Sub-second call: duration may round to 0 and omitempty
			// drops it — the container itself must still be present.
			t.Logf("zero-duration call (ok): %v", used)
		}
	})

	// ═════ tel URI on-net (ENUM hit) ═════
	t.Run("TelURICall", func(t *testing.T) {
		inv := alice.invite("tel:+19995550002")
		bobInv := bob.waitRequest("INVITE", 5*time.Second)
		bob.answer(bobInv)
		ok := alice.waitResponse(200, 5*time.Second)
		alice.ackFor(inv, ok)
		bob.waitRequest("ACK", 5*time.Second)
		alice.byeFor(inv, ok)
		bobBye := bob.waitRequest("BYE", 5*time.Second)
		bob.send(sip.BuildResponse(bobBye, 200))
		alice.waitResponse(200, 5*time.Second)
	})

	// ═════ PSTN breakout (ENUM miss → BGCF → MGCF) ═════
	t.Run("PSTNBreakout", func(t *testing.T) {
		inv := alice.invite("tel:+15551234567")
		ok := alice.waitResponse(200, 5*time.Second)
		if ct := ok.GetHeader(sip.HdrContentType); ct != "application/sdp" {
			t.Fatalf("MGCF answer without SDP: %q", ct)
		}
		alice.ackFor(inv, ok)
	})

	// ═════ Deregistration (Expires: 0) ═════
	t.Run("Deregistration", func(t *testing.T) {
		alice.register(domain, 0)
		// A terminating call to a deregistered user must now fail
		// with 480 at the caller (S-CSCF finds no binding).
		bob.invite("sip:alice@" + domain)
		deadline := time.After(5 * time.Second)
		for {
			select {
			case m := <-bob.msgs:
				if resp, ok := m.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
					if resp.StatusCode != 480 {
						t.Fatalf("expected 480 for deregistered callee, got %d", resp.StatusCode)
					}
					return
				}
			case <-deadline:
				t.Fatal("timeout waiting for 480")
			}
		}
	})
}
