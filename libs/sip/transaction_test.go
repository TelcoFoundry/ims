// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Tests for the RFC 3261 §17 transaction state machines. Spec anchor:
// specs/ietf/rfc3261.txt.
package sip

import (
	"sync"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/libs/fsm"
)

// Helper: build a minimal SIP request.
func makeReq(method, branch string) *SipRequest {
	r := &SipRequest{
		SipMessage: SipMessage{
			Headers: map[string][]string{
				HdrVia:    {"SIP/2.0/UDP 10.0.0.1:5060;branch=" + branch},
				HdrFrom:   {"<sip:a@ex.com>;tag=f1"},
				HdrTo:     {"<sip:b@ex.com>"},
				HdrCallID: {"call-1"},
				HdrCSeq:   {"1 " + method},
			},
		},
		Method:     method,
		RequestURI: "sip:b@ex.com",
	}
	return r
}

func makeResp(code int) *SipResponse {
	return &SipResponse{
		SipMessage: SipMessage{Headers: map[string][]string{
			HdrTo: {"<sip:b@ex.com>;tag=t1"},
		}},
		StatusCode: code,
		Reason:     "TEST",
	}
}

// waitUntil polls f() every 2ms up to d for a true return.
func waitUntil(f func() bool, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return f()
}

// ── INVITE client (§17.1.1) ──

func TestIC_Calling_SendsInitialAndArmsTimers(t *testing.T) {
	var sent []string
	var mu sync.Mutex
	send := func(r *SipRequest) { mu.Lock(); sent = append(sent, r.Method); mu.Unlock() }

	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK1"), false, send)
	defer ct.Stop()

	ct.Fire()
	if !waitUntil(func() bool { mu.Lock(); defer mu.Unlock(); return len(sent) >= 1 }, 50*time.Millisecond) {
		t.Fatalf("initial INVITE not sent")
	}
	if ct.State() != "Calling" {
		t.Fatalf("state = %s, want Calling", ct.State())
	}
}

func TestIC_ProvisionalMovesToProceeding(t *testing.T) {
	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK2"), false, func(*SipRequest) {})
	defer ct.Stop()
	ct.Fire()
	ct.ReceiveResponse(makeResp(180))

	if !waitUntil(func() bool { return ct.State() == "Proceeding" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Proceeding", ct.State())
	}
}

func TestIC_2xxTerminatesImmediately(t *testing.T) {
	terminated := make(chan struct{}, 1)
	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK3"), false, func(*SipRequest) {})
	ct.OnTerminated = func() { terminated <- struct{}{} }
	defer ct.Stop()

	ct.Fire()
	ct.ReceiveResponse(makeResp(200))

	select {
	case <-terminated:
	case <-time.After(2 * time.Second):
		// Generous deadline: this is pure event dispatch (no timers
		// involved), but the FSM goroutine competes with the whole
		// parallel test suite for CPU — 100ms flaked under load.
		t.Fatalf("OnTerminated not called; state = %s", ct.State())
	}
	if ct.State() != "Terminated" {
		t.Fatalf("state = %s, want Terminated", ct.State())
	}
}

func TestIC_FinalErrorSendsAckAndEntersCompleted(t *testing.T) {
	var methods []string
	var mu sync.Mutex
	send := func(r *SipRequest) { mu.Lock(); methods = append(methods, r.Method); mu.Unlock() }
	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK4"), false, send)
	defer ct.Stop()

	ct.Fire()
	ct.ReceiveResponse(makeResp(486)) // Busy Here

	if !waitUntil(func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, m := range methods {
			if m == "ACK" {
				return true
			}
		}
		return false
	}, 100*time.Millisecond) {
		t.Fatalf("ACK not sent for 486; methods=%v", methods)
	}
	if ct.State() != "Completed" {
		t.Fatalf("state = %s, want Completed", ct.State())
	}
}

func TestIC_TimerA_RetransmitsUntilCancelled(t *testing.T) {
	var count int
	var mu sync.Mutex
	send := func(r *SipRequest) { mu.Lock(); count++; mu.Unlock() }

	req := makeReq("INVITE", "z9hG4bK5")
	ct := NewInviteClientTxn(req, false, send)
	defer ct.Stop()

	// Force a tight timer A by sending icEvTimerA directly a few times.
	ct.Fire()
	// Simulate Timer A fires by sending the event several times.
	for i := 0; i < 3; i++ {
		ct.fsm.Send(fakeTimerEvent(icEvTimerA))
	}
	// Give the loop a moment to process.
	time.Sleep(20 * time.Millisecond)

	mu.Lock()
	got := count
	mu.Unlock()
	// One initial + three synthetic timer fires = 4 sends.
	if got < 4 {
		t.Fatalf("send count = %d, want ≥ 4 (1 initial + 3 retransmits)", got)
	}
}

func TestIC_ReliableTransport_NoTimerARetransmits(t *testing.T) {
	var count int
	var mu sync.Mutex
	send := func(r *SipRequest) { mu.Lock(); count++; mu.Unlock() }

	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK6"), true, send)
	defer ct.Stop()
	ct.Fire()
	time.Sleep(50 * time.Millisecond) // no Timer A should fire
	mu.Lock()
	got := count
	mu.Unlock()
	if got != 1 {
		t.Fatalf("send count = %d, want 1 (reliable transport: no retransmits)", got)
	}
}

// ── non-INVITE client (§17.1.2) ──

func TestNIC_Trying_ProvisionalMovesToProceeding(t *testing.T) {
	ct := NewNonInviteClientTxn(makeReq("OPTIONS", "z9hG4bK10"), false, func(*SipRequest) {})
	defer ct.Stop()
	ct.Fire()
	ct.ReceiveResponse(makeResp(100))

	if !waitUntil(func() bool { return ct.State() == "Proceeding" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Proceeding", ct.State())
	}
}

func TestNIC_Final_EntersCompletedThenTerminates(t *testing.T) {
	ct := NewNonInviteClientTxn(makeReq("OPTIONS", "z9hG4bK11"), true, func(*SipRequest) {})
	defer ct.Stop()
	ct.Fire()
	ct.ReceiveResponse(makeResp(200))

	// Reliable transport → Timer K = 0 → jump straight to Terminated.
	if !waitUntil(func() bool { return ct.State() == "Terminated" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Terminated (reliable)", ct.State())
	}
}

func TestNIC_TimerE_IntervalDoublesUpToT2(t *testing.T) {
	var count int
	var mu sync.Mutex
	send := func(r *SipRequest) { mu.Lock(); count++; mu.Unlock() }
	ct := NewNonInviteClientTxn(makeReq("OPTIONS", "z9hG4bK12"), false, send)
	defer ct.Stop()
	ct.Fire()

	for i := 0; i < 5; i++ {
		ct.fsm.Send(fakeTimerEvent(nicEvTimerE))
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	got := count
	mu.Unlock()
	if got < 6 {
		t.Fatalf("count = %d, want ≥ 6 (1 initial + 5 retransmits)", got)
	}
}

// ── INVITE server (§17.2.1) ──

func TestIS_Proceeding_2xxTerminates(t *testing.T) {
	var responses []int
	var mu sync.Mutex
	send := func(r *SipResponse) { mu.Lock(); responses = append(responses, r.StatusCode); mu.Unlock() }

	st := NewInviteServerTxn(makeReq("INVITE", "z9hG4bK20"), false, send)
	defer st.Stop()

	st.SendProvisional(makeResp(180))
	st.Send2xx(makeResp(200))

	if !waitUntil(func() bool { return st.State() == "Terminated" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Terminated after 2xx", st.State())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(responses) < 2 || responses[len(responses)-1] != 200 {
		t.Fatalf("responses = %v, want final 200", responses)
	}
}

func TestIS_FinalError_EntersCompletedThenConfirmedOnAck(t *testing.T) {
	st := NewInviteServerTxn(makeReq("INVITE", "z9hG4bK21"), false, func(*SipResponse) {})
	defer st.Stop()

	st.SendFinalError(makeResp(486))
	if !waitUntil(func() bool { return st.State() == "Completed" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Completed", st.State())
	}
	st.ReceiveAck()
	if !waitUntil(func() bool { return st.State() == "Confirmed" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Confirmed after ACK", st.State())
	}
}

func TestIS_Completed_RetransmitAbsorbedByResendLast(t *testing.T) {
	var sent []int
	var mu sync.Mutex
	send := func(r *SipResponse) { mu.Lock(); sent = append(sent, r.StatusCode); mu.Unlock() }

	st := NewInviteServerTxn(makeReq("INVITE", "z9hG4bK22"), false, send)
	defer st.Stop()
	st.SendFinalError(makeResp(480))

	waitUntil(func() bool { return st.State() == "Completed" }, 50*time.Millisecond)

	// Duplicate INVITE arrives — must resend last response.
	st.ReceiveRetransmit()
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	got := sent
	mu.Unlock()
	if len(got) < 2 || got[len(got)-1] != 480 {
		t.Fatalf("sent = %v, want 480 resent", got)
	}
}

// ── non-INVITE server (§17.2.2) ──

func TestNIS_Trying_FinalDirectlyCompletes(t *testing.T) {
	st := NewNonInviteServerTxn(makeReq("OPTIONS", "z9hG4bK30"), true, func(*SipResponse) {})
	defer st.Stop()

	st.SendFinal(makeResp(200))
	// Reliable transport → Timer J = 0 → Terminated directly.
	if !waitUntil(func() bool { return st.State() == "Terminated" }, 50*time.Millisecond) {
		t.Fatalf("state = %s, want Terminated (reliable)", st.State())
	}
}

func TestNIS_Completed_RetransmitResendsFinal(t *testing.T) {
	var sent []int
	var mu sync.Mutex
	send := func(r *SipResponse) { mu.Lock(); sent = append(sent, r.StatusCode); mu.Unlock() }

	st := NewNonInviteServerTxn(makeReq("OPTIONS", "z9hG4bK31"), false, send)
	defer st.Stop()

	st.SendFinal(makeResp(200))
	waitUntil(func() bool { return st.State() == "Completed" }, 50*time.Millisecond)

	st.ReceiveRetransmit()
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	got := sent
	mu.Unlock()
	if len(got) < 2 || got[len(got)-1] != 200 {
		t.Fatalf("sent = %v, want 200 resent on retransmit", got)
	}
}

// ── TransactionManager ──

func TestManager_AddGetRemove(t *testing.T) {
	tm := NewTransactionManager()
	ct := NewInviteClientTxn(makeReq("INVITE", "z9hG4bK40"), true, func(*SipRequest) {})
	tm.Add(ct)

	got := tm.Get("z9hG4bK40", "INVITE")
	if got != ct {
		t.Fatalf("Get returned %+v, want the registered txn", got)
	}

	tm.Remove("z9hG4bK40", "INVITE")
	if tm.Get("z9hG4bK40", "INVITE") != nil {
		t.Fatal("Remove did not drop the entry")
	}
}

// fakeTimerEvent injects a timer-fire event directly into a
// transaction's FSM without waiting for wall-clock time.
func fakeTimerEvent(evType int) fsm.Event {
	return fsm.Event{Type: evType}
}
