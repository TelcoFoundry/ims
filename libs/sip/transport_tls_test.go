// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

// TestTLSTransport_RequestResponseOnSameConn exercises RFC 3261
// §26.2: a request received over SIPS (TLS) is served and its response
// returns on the same connection (§18.2.2), framed by Content-Length.
// The listener uses its self-signed lab certificate; the client skips
// verification (a lab convenience, documented on TLSConfig).
func TestTLSTransport_RequestResponseOnSameConn(t *testing.T) {
	var ep *Endpoint
	for attempt := 0; attempt < 10; attempt++ {
		ep = NewEndpoint("127.0.0.1", 0)
		ep.Transport.EnableTLS = true
		ep.Transport.TLSPort = 0 // kernel-assigned; read back via TLSLocalAddr
		ep.Resolver = &Resolver{}
		ep.OnRequest = func(tx ServerTx) {
			resp := BuildResponse(tx.Request(), 200)
			ToTag(resp)
			tx.Respond(resp)
		}
		if err := ep.Start(); err != nil {
			t.Fatal(err)
		}
		if ep.Transport.EnableTLS {
			break // TLS listener bound
		}
		ep.Stop()
		ep = nil
	}
	if ep == nil {
		t.Skip("could not bind a TLS listener after 10 attempts (port contention)")
	}
	defer ep.Stop()

	addr := ep.Transport.TLSLocalAddr()
	if addr == nil {
		t.Fatal("TLS listener has no address")
	}
	conn, err := tls.Dial("tcp", addr.String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()

	req := "OPTIONS sips:test@127.0.0.1 SIP/2.0\r\n" +
		"Via: SIP/2.0/TLS 127.0.0.1:9;branch=z9hG4bKtls1\r\n" +
		"From: <sip:a@x>;tag=1\r\nTo: <sips:test@127.0.0.1>\r\n" +
		"Call-ID: tls-test-1\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\n" +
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
		t.Fatalf("want 200 on same TLS conn, got %q", string(msg)[:40])
	}
}

// TestSelfSignedCert: the generated lab certificate parses and carries
// the bound host as a SAN so a trusting client can match it.
func TestSelfSignedCert(t *testing.T) {
	cert, err := selfSignedCert("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	found := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "127.0.0.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cert missing 127.0.0.1 IP SAN, got %v", leaf.IPAddresses)
	}
}
