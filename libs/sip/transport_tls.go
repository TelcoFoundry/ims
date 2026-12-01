// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SIPS — SIP over TLS (RFC 3261 §26.2, the sips: scheme).
//
// Spec anchors (specs/ietf/rfc3261.txt):
//   - §26.2.1: "callers MAY use the SIPS URI scheme ... TLS ... a
//     TLS connection is established" — the secured Gm access edge.
//   - §26.3.2.1: a UAS that receives a request over TLS uses the same
//     framing (§18.3, Content-Length) as any stream transport.
//   - §18.2.2: a response to a request received over a reliable
//     connection is sent back over that same connection.
//
// A TLS connection is a net.Conn, so once accepted it reuses the whole
// TCP machinery unchanged: the same Content-Length framing
// (readStreamMessage), the same per-connection write serialization
// (tcpConn), and the same address-keyed pool (tcpConns). Accepted TLS
// connections join that shared pool, so SendResponseTo and request
// connection-reuse route back over TLS with no additional wiring.
//
// Deferred (SPECS.md): proactively DIALING a sips: next hop that has
// no established connection — the trust-domain core speaks TCP/UDP
// between CSCFs, and the realistic SIPS surface is the P-CSCF access
// edge terminating UE connections it accepts.
package sip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"time"
)

// startTLS binds the SIPS listener and begins accepting. Accepted
// connections are tracked in the shared TCP pool so responses and
// reuse flow over them transparently.
func (t *SipTransport) startTLS() error {
	cfg, err := t.tlsServerConfig()
	if err != nil {
		return err
	}
	port := t.TLSPort
	if port == 0 {
		port = 5061 // RFC 3261 §26.2.1 default SIPS port
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(t.Host, strconv.Itoa(port)), cfg)
	if err != nil {
		return fmt.Errorf("sip: tls listen: %w", err)
	}
	t.tlsLn = ln
	// Reflect the kernel-assigned port back (tests bind :0).
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		t.TLSPort = a.Port
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			key := conn.RemoteAddr().String()
			t.tcp.put(key, conn)
			go t.tcpReadLoop(conn, key)
		}
	}()
	tlog.Infof("SIP transport listening on %s:%d/TLS", t.Host, t.TLSPort)
	return nil
}

// tlsServerConfig loads TLSCertFile/TLSKeyFile, or generates a
// self-signed lab certificate when both are empty.
func (t *SipTransport) tlsServerConfig() (*tls.Config, error) {
	if t.TLSCertFile != "" && t.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(t.TLSCertFile, t.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("sip: load keypair: %w", err)
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	cert, err := selfSignedCert(t.Host)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

// selfSignedCert mints an ephemeral ECDSA P-256 certificate for the
// lab. It carries the bound host as both CN and a SAN (IP or DNS) so a
// verifying client that trusts it can match the name.
func selfSignedCert(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"mmt-ims-core lab"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if host != "" {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// TLSLocalAddr returns the SIPS listener address (nil when TLS is not
// running). Tests bind :0 and read the kernel port back here.
func (t *SipTransport) TLSLocalAddr() net.Addr {
	if t.tlsLn == nil {
		return nil
	}
	return t.tlsLn.Addr()
}
