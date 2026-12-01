// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// TestTCPTransport_RequestResponseOnSameConn exercises RFC 3261
// §18.2.2: the response to a request received over TCP goes back on
// the same connection, framed by Content-Length (§18.3).
func TestTCPTransport_RequestResponseOnSameConn(t *testing.T) {
	// Bind race: NewEndpoint takes a kernel UDP port, then EnableTCP
	// binds the SAME number on TCP. Under parallel package tests
	// another process can hold that TCP port, and Start degrades to
	// UDP-only (EnableTCP flips false). Retry until the TCP listener
	// actually came up — this is test-harness robustness, not a
	// product path (a real NF has a fixed configured port).
	var ep *Endpoint
	for attempt := 0; attempt < 10; attempt++ {
		ep = NewEndpoint("127.0.0.1", 0)
		ep.Transport.EnableTCP = true
		ep.Resolver = &Resolver{}
		ep.OnRequest = func(tx ServerTx) {
			resp := BuildResponse(tx.Request(), 200)
			ToTag(resp)
			tx.Respond(resp)
		}
		if err := ep.Start(); err != nil {
			t.Fatal(err)
		}
		if ep.Transport.EnableTCP {
			break // TCP listener bound
		}
		ep.Stop()
		ep = nil
	}
	if ep == nil {
		t.Skip("could not bind a TCP listener after 10 attempts (port contention)")
	}
	defer ep.Stop()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ep.ViaPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	req := "OPTIONS sip:test@127.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/TCP 127.0.0.1:9;branch=z9hG4bKtcp1\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sip:test@127.0.0.1>\r\n" +
		"Call-ID: tcp-test-1\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n" +
		"Content-Length: 0\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err := readStreamMessage(bufio.NewReader(conn))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.HasPrefix(string(msg), "SIP/2.0 200") {
		t.Fatalf("want 200 on same conn, got %q", string(msg)[:40])
	}
}

// TestOverloadShedding: above OverloadRPS, NEW initial requests get
// 503 + Retry-After; the admitted ones are served.
func TestOverloadShedding(t *testing.T) {
	ep := NewEndpoint("127.0.0.1", 0)
	ep.OverloadRPS = 1
	ep.Resolver = &Resolver{}
	ep.OnRequest = func(tx ServerTx) {
		resp := BuildResponse(tx.Request(), 200)
		ToTag(resp)
		tx.Respond(resp)
	}
	if err := ep.Start(); err != nil {
		t.Fatal(err)
	}
	defer ep.Stop()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ep.ViaPort}

	for i := 0; i < 3; i++ {
		req := fmt.Sprintf("MESSAGE sip:x@127.0.0.1 SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKol%d\r\n"+
			"From: <sip:a@x>;tag=1\r\nTo: <sip:x@127.0.0.1>\r\n"+
			"Call-ID: ol-%d\r\nCSeq: 1 MESSAGE\r\nMax-Forwards: 70\r\n"+
			"Content-Length: 0\r\n\r\n", conn.LocalAddr().(*net.UDPAddr).Port, i, i)
		conn.WriteToUDP([]byte(req), dst)
	}

	got200, got503 := 0, 0
	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for got200+got503 < 3 {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		s := string(buf[:n])
		switch {
		case strings.HasPrefix(s, "SIP/2.0 200"):
			got200++
		case strings.HasPrefix(s, "SIP/2.0 503"):
			if !strings.Contains(s, "Retry-After") {
				t.Fatal("503 without Retry-After")
			}
			got503++
		}
	}
	if got200 < 1 || got503 < 1 {
		t.Fatalf("want ≥1 admitted and ≥1 shed, got 200=%d 503=%d", got200, got503)
	}
}
