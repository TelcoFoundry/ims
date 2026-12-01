// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import "testing"

func TestParseRegisterRequest(t *testing.T) {
	raw := "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK776\r\n" +
		"From: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>;tag=abc\r\n" +
		"To: <sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org>\r\n" +
		"Call-ID: 12345@10.0.0.1\r\n" +
		"CSeq: 1 REGISTER\r\n" +
		"Contact: <sip:001010000000001@10.0.0.1:5060>\r\n" +
		"Expires: 3600\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	req, ok := msg.(*SipRequest)
	if !ok {
		t.Fatalf("expected *SipRequest, got %T", msg)
	}
	if req.Method != "REGISTER" {
		t.Errorf("Method = %q", req.Method)
	}
	if req.RequestURI != "sip:ims.mnc001.mcc001.3gppnetwork.org" {
		t.Errorf("RequestURI = %q", req.RequestURI)
	}
	if req.GetHeader("Call-ID") != "12345@10.0.0.1" {
		t.Errorf("Call-ID = %q", req.GetHeader("Call-ID"))
	}
	if req.GetHeader("Expires") != "3600" {
		t.Errorf("Expires = %q", req.GetHeader("Expires"))
	}
}

func TestParse200OK(t *testing.T) {
	raw := "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK776\r\n" +
		"From: <sip:alice@example.com>;tag=1928301774\r\n" +
		"To: <sip:bob@example.com>;tag=a6c85cf\r\n" +
		"Call-ID: a84b4c76e66710\r\n" +
		"CSeq: 314159 INVITE\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
	msg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := msg.(*SipResponse)
	if !ok {
		t.Fatalf("expected *SipResponse, got %T", msg)
	}
	if resp.StatusCode != 200 || resp.Reason != "OK" {
		t.Errorf("status = %d %q", resp.StatusCode, resp.Reason)
	}
}

func TestRoundTripSerialize(t *testing.T) {
	req := &SipRequest{
		SipMessage: SipMessage{
			Headers: map[string][]string{
				"Via":  {"SIP/2.0/UDP 10.0.0.1:5060"},
				"CSeq": {"1 REGISTER"},
			},
		},
		Method:     "REGISTER",
		RequestURI: "sip:example.com",
	}
	raw := req.Serialize()
	msg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	req2, ok := msg.(*SipRequest)
	if !ok {
		t.Fatal("re-parse lost type")
	}
	if req2.Method != "REGISTER" || req2.RequestURI != "sip:example.com" {
		t.Errorf("round-trip lost data: %s %s", req2.Method, req2.RequestURI)
	}
}
