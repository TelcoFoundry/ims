// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Test UE — a minimal IMS UE (UAC/UAS) for the e2e suite.
//
// Implements exactly what TS 24.229 §5.1 requires of a UE for the
// flows under test: two-round IMS-AKA REGISTER (RFC 3310 digest over
// a Milenage USIM simulation), Route preloading from Service-Route
// (§5.1.2A.1), INVITE/180/200/ACK/BYE dialog handling.
package e2e

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/sacrypto"
	"github.com/TelcoFoundry/ims/libs/sip"
)

type testUE struct {
	t     *testing.T
	name  string
	impi  string
	impu  string
	k     []byte
	opc   []byte
	conn  *net.UDPConn
	addr  *net.UDPAddr
	pcscf *net.UDPAddr

	msgs chan any // *sip.SipRequest | *sip.SipResponse

	serviceRoute []string
	cseq         int
	// foreMethod is the CSeq method of the UE's current "foreground"
	// transaction. waitResponse ignores final responses from OTHER
	// transactions (e.g. a background SUBSCRIBE's late 200 arriving
	// while we await an INVITE 200) so cross-subtest dialog traffic
	// can't be mistaken for the response under test.
	foreMethod string
}

func newUE(t *testing.T, name, impi, impu, kHex, opcHex string, pcscf *net.UDPAddr) *testUE {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ue %s: listen: %v", name, err)
	}
	k, _ := hex.DecodeString(kHex)
	opc, _ := hex.DecodeString(opcHex)
	ue := &testUE{
		t: t, name: name, impi: impi, impu: impu, k: k, opc: opc,
		conn: conn, addr: conn.LocalAddr().(*net.UDPAddr), pcscf: pcscf,
		msgs: make(chan any, 64), cseq: 1,
	}
	go ue.recvLoop()
	return ue
}

func (u *testUE) close() { u.conn.Close() }

func (u *testUE) contact() string {
	return fmt.Sprintf("sip:%s@%s", u.name, u.addr.String())
}

func (u *testUE) recvLoop() {
	buf := make([]byte, 65535)
	seenFinal := map[string]bool{} // CallID/CSeq → already surfaced (dedup retransmits)
	for {
		n, _, err := u.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg, err := sip.Parse(append([]byte(nil), buf[:n]...))
		if err != nil {
			continue
		}
		// UAC hygiene so transaction retransmissions don't pollute
		// later subtests: ACK every 3xx-6xx INVITE final (RFC 3261
		// §17.1.1.3) and dedup retransmitted finals.
		if resp, ok := msg.(*sip.SipResponse); ok && resp.StatusCode >= 200 {
			_, method := sip.CSeqParts(&resp.SipMessage)
			key := resp.GetHeader(sip.HdrCallID) + "/" + resp.GetHeader(sip.HdrCSeq)
			if method == "INVITE" && resp.StatusCode >= 300 {
				u.ackError(resp)
			}
			if seenFinal[key] {
				continue
			}
			seenFinal[key] = true
		}
		u.msgs <- msg
	}
}

// ackError sends the non-2xx ACK (same branch/Via as the INVITE per
// §17.1.1.3 — the transaction layer upstream only needs the dialog
// identifiers to stop retransmitting).
func (u *testUE) ackError(resp *sip.SipResponse) {
	ack := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "ACK",
		RequestURI: "sip:" + u.pcscfHost(),
	}
	via := resp.GetHeaderValues(sip.HdrVia)
	if len(via) > 0 {
		ack.SetHeader(sip.HdrVia, via[len(via)-1])
	}
	ack.SetHeader(sip.HdrFrom, resp.GetHeader(sip.HdrFrom))
	ack.SetHeader(sip.HdrTo, resp.GetHeader(sip.HdrTo))
	ack.SetHeader(sip.HdrCallID, resp.GetHeader(sip.HdrCallID))
	num, _ := sip.CSeqParts(&resp.SipMessage)
	ack.SetHeader(sip.HdrCSeq, num+" ACK")
	ack.SetHeader(sip.HdrMaxForwards, "70")
	ack.SetHeader(sip.HdrContentLength, "0")
	u.send(ack)
}

func (u *testUE) pcscfHost() string {
	if u.pcscf == nil {
		return "127.0.0.1"
	}
	return u.pcscf.String()
}

func (u *testUE) send(msg any) {
	var data []byte
	switch m := msg.(type) {
	case *sip.SipRequest:
		data = m.Serialize()
	case *sip.SipResponse:
		data = m.Serialize()
	}
	if _, err := u.conn.WriteToUDP(data, u.pcscf); err != nil {
		u.t.Fatalf("ue %s: send: %v", u.name, err)
	}
}

// waitResponse pulls messages until a response with the wanted
// status arrives (collecting is deliberate: 100/180 may precede it).
// Fails the test on timeout or on a different FINAL response.
func (u *testUE) waitResponse(want int, timeout time.Duration) *sip.SipResponse {
	deadline := time.After(timeout)
	for {
		select {
		case m := <-u.msgs:
			resp, ok := m.(*sip.SipResponse)
			if !ok {
				// Stray in-dialog request from an earlier flow
				// (subscription NOTIFY, redelivered MESSAGE): answer
				// 200 and keep waiting — a UA serves its dialogs
				// while placing calls.
				if req, isReq := m.(*sip.SipRequest); isReq &&
					(req.Method == "NOTIFY" || req.Method == "MESSAGE") {
					u.send(sip.BuildResponse(req, 200))
					continue
				}
				u.t.Fatalf("ue %s: expected response %d, got request %v", u.name, want, m)
			}
			// Ignore finals from a different (background) transaction.
			if u.foreMethod != "" && resp.StatusCode >= 200 {
				if _, method := sip.CSeqParts(&resp.SipMessage); method != u.foreMethod {
					continue
				}
			}
			if resp.StatusCode == want {
				return resp
			}
			if resp.StatusCode >= 200 {
				u.t.Fatalf("ue %s: expected %d, got final %d %s", u.name, want, resp.StatusCode, resp.Reason)
			}
			// provisional — keep waiting
		case <-deadline:
			u.t.Fatalf("ue %s: timeout waiting for %d", u.name, want)
			return nil
		}
	}
}

// waitRequest pulls messages until a request with the given method
// arrives.
func (u *testUE) waitRequest(method string, timeout time.Duration) *sip.SipRequest {
	deadline := time.After(timeout)
	for {
		select {
		case m := <-u.msgs:
			req, ok := m.(*sip.SipRequest)
			if !ok {
				continue // stray retransmitted response
			}
			if req.Method == method {
				return req
			}
			if req.Method == "NOTIFY" || req.Method == "MESSAGE" {
				u.send(sip.BuildResponse(req, 200))
				continue
			}
			u.t.Fatalf("ue %s: expected %s, got %s", u.name, method, req.Method)
		case <-deadline:
			u.t.Fatalf("ue %s: timeout waiting for %s", u.name, method)
			return nil
		}
	}
}

// foreRequest is newRequest for a foreground (response-awaited)
// transaction — it marks foreMethod so waitResponse filters.
func (u *testUE) foreRequest(method, ruri string) *sip.SipRequest {
	u.foreMethod = method
	return u.newRequest(method, ruri)
}

func (u *testUE) newRequest(method, ruri string) *sip.SipRequest {
	req := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     method,
		RequestURI: ruri,
	}
	req.SetHeader(sip.HdrVia, sip.BuildVia("UDP", "127.0.0.1", u.addr.Port, ""))
	req.SetHeader(sip.HdrMaxForwards, "70")
	req.SetHeader(sip.HdrCallID, sip.GenerateCallID())
	req.SetHeader(sip.HdrCSeq, fmt.Sprintf("%d %s", u.cseq, method))
	u.cseq++
	req.SetHeader(sip.HdrContentLength, "0")
	return req
}

// register runs the full two-round IMS-AKA registration.
// expires==0 deregisters.
func (u *testUE) register(domain string, expires int) *sip.SipResponse {
	// Round 1: unprotected REGISTER (TS 24.229 §5.1.1.2).
	reg := u.foreRequest("REGISTER", "sip:"+domain)
	reg.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="sip:%s", nonce="", response=""`,
		u.impi, domain, domain))
	// sec-agree offer (RFC 3329 §2.3.1) — exercises the P-CSCF strip
	// + Security-Server path.
	reg.SetHeader(sip.HdrSecurityClient, "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1;spi-s=2;port-c=1000;port-s=1001")
	u.send(reg)

	resp := u.waitResponse(401, 5*time.Second)

	// The 401 must NOT leak CK/IK to the UE (TS 33.203 §6.1.1 — the
	// P-CSCF consumes them).
	wa := resp.GetHeader(sip.HdrWWWAuthenticate)
	if strings.Contains(wa, "ck=") || strings.Contains(wa, "ik=") {
		u.t.Fatalf("ue %s: 401 leaked session keys to the UE: %s", u.name, wa)
	}
	params := sip.ParseAuthorization(wa)
	nonce := params["nonce"]
	if nonce == "" {
		u.t.Fatalf("ue %s: 401 without nonce", u.name)
	}

	// USIM simulation: RES = f2(K, RAND) via Milenage.
	randAutn, err := base64.StdEncoding.DecodeString(nonce)
	if err != nil || len(randAutn) < 32 {
		u.t.Fatalf("ue %s: bad nonce", u.name)
	}
	mil := sacrypto.NewMilenage(u.opc)
	mil.SetOPc(u.opc)
	res, _, _, _, err := mil.F2345(u.k, randAutn[:16])
	if err != nil {
		u.t.Fatalf("ue %s: milenage: %v", u.name, err)
	}

	// Round 2: protected REGISTER with the RFC 3310 §3.3 digest.
	uri := "sip:" + domain
	nc, cnonce, qop := "00000001", "abcd1234", "auth"
	ha1 := md5hex(u.impi + ":" + domain + ":" + hex.EncodeToString(res))
	ha2 := md5hex("REGISTER:" + uri)
	response := md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)

	reg2 := u.foreRequest("REGISTER", "sip:"+domain)
	reg2.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	reg2.SetHeader(sip.HdrTo, sip.BuildTo("", u.impu, ""))
	reg2.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;expires=%d", u.contact(), expires))
	reg2.SetHeader(sip.HdrAuthorization, fmt.Sprintf(
		`Digest username="%s", realm="%s", uri="%s", nonce="%s", nc=%s, cnonce="%s", qop=%s, algorithm=AKAv1-MD5, response="%s"`,
		u.impi, domain, uri, nonce, nc, cnonce, qop, response))
	u.send(reg2)

	ok := u.waitResponse(200, 5*time.Second)
	u.serviceRoute = nil
	for _, sr := range ok.GetHeaderValues(sip.HdrServiceRoute) {
		u.serviceRoute = append(u.serviceRoute, sr)
	}
	return ok
}

// invite sends an INVITE with the registered route set preloaded
// (TS 24.229 §5.1.2A.1: Route = P-CSCF + Service-Route).
func (u *testUE) invite(ruri string) *sip.SipRequest {
	inv := u.foreRequest("INVITE", ruri)
	inv.SetHeader(sip.HdrFrom, sip.BuildFrom("", u.impu, ""))
	inv.SetHeader(sip.HdrTo, sip.BuildTo("", ruri, ""))
	inv.SetHeader(sip.HdrContact, "<"+u.contact()+">")
	for _, sr := range u.serviceRoute {
		inv.AddHeader(sip.HdrRoute, sr, false)
	}
	sdp := "v=0\r\no=ue 0 0 IN IP4 127.0.0.1\r\ns=call\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4002 RTP/AVP 0\r\n"
	inv.Body = sdp
	inv.SetHeader(sip.HdrContentType, "application/sdp")
	inv.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
	u.send(inv)
	return inv
}

// answer rings then answers an incoming INVITE; returns the To tag.
func (u *testUE) answer(inv *sip.SipRequest) string {
	ring := sip.BuildResponse(inv, 180)
	tag := sip.ToTag(ring)
	u.copyRecordRoute(inv, ring)
	u.send(ring)

	ok := sip.BuildResponse(inv, 200)
	ok.SetHeader(sip.HdrTo, inv.GetHeader(sip.HdrTo)+";tag="+tag)
	u.copyRecordRoute(inv, ok)
	ok.SetHeader(sip.HdrContact, "<"+u.contact()+">")
	sdp := "v=0\r\no=ue 0 0 IN IP4 127.0.0.1\r\ns=answer\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4004 RTP/AVP 0\r\n"
	ok.Body = sdp
	ok.SetHeader(sip.HdrContentType, "application/sdp")
	ok.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
	u.send(ok)
	return tag
}

// copyRecordRoute mirrors Record-Route into a UAS response
// (RFC 3261 §12.1.1).
func (u *testUE) copyRecordRoute(req *sip.SipRequest, resp *sip.SipResponse) {
	for _, rr := range req.GetHeaderValues(sip.HdrRecordRoute) {
		resp.AddHeader(sip.HdrRecordRoute, rr, false)
	}
}

// ackFor builds the ACK for a 2xx: Route set = reversed Record-Route
// of the response, Request-URI = remote Contact (RFC 3261 §12.1.2 +
// §13.2.2.4).
func (u *testUE) ackFor(inv *sip.SipRequest, ok *sip.SipResponse) *sip.SipRequest {
	remote := ok.GetHeader(sip.HdrContact)
	ruri := inv.RequestURI
	if addr, err := sip.ParseAddress(remote); err == nil {
		ruri = addr.URI.String()
	}
	ack := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "ACK",
		RequestURI: ruri,
	}
	ack.SetHeader(sip.HdrVia, sip.BuildVia("UDP", "127.0.0.1", u.addr.Port, ""))
	ack.SetHeader(sip.HdrMaxForwards, "70")
	ack.SetHeader(sip.HdrFrom, inv.GetHeader(sip.HdrFrom))
	ack.SetHeader(sip.HdrTo, ok.GetHeader(sip.HdrTo))
	ack.SetHeader(sip.HdrCallID, inv.GetHeader(sip.HdrCallID))
	num, _ := sip.CSeqParts(&inv.SipMessage)
	ack.SetHeader(sip.HdrCSeq, num+" ACK")
	ack.SetHeader(sip.HdrContentLength, "0")
	rrs := ok.GetHeaderValues(sip.HdrRecordRoute)
	for i := len(rrs) - 1; i >= 0; i-- {
		ack.AddHeader(sip.HdrRoute, rrs[i], false)
	}
	u.send(ack)
	return ack
}

// byeFor sends BYE inside the established dialog.
func (u *testUE) byeFor(inv *sip.SipRequest, ok *sip.SipResponse) {
	remote := ok.GetHeader(sip.HdrContact)
	ruri := inv.RequestURI
	if addr, err := sip.ParseAddress(remote); err == nil {
		ruri = addr.URI.String()
	}
	bye := u.foreRequest("BYE", ruri)
	bye.SetHeader(sip.HdrFrom, inv.GetHeader(sip.HdrFrom))
	bye.SetHeader(sip.HdrTo, ok.GetHeader(sip.HdrTo))
	bye.SetHeader(sip.HdrCallID, inv.GetHeader(sip.HdrCallID))
	rrs := ok.GetHeaderValues(sip.HdrRecordRoute)
	for i := len(rrs) - 1; i >= 0; i-- {
		bye.AddHeader(sip.HdrRoute, rrs[i], false)
	}
	u.send(bye)
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}
