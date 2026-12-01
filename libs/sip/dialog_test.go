// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Tests for the RFC 3261 §12 dialog FSM. Spec anchor:
// specs/ietf/rfc3261.txt.
package sip

import (
	"strings"
	"sync"
	"testing"
)

func resp1xx(toTag string, code int) *SipResponse {
	r := &SipResponse{
		SipMessage: SipMessage{Headers: map[string][]string{
			HdrTo: {"<sip:b@ex.com>;tag=" + toTag},
		}},
		StatusCode: code,
		Reason:     "TEST",
	}
	return r
}

func resp2xx(toTag string, routeSet []string) *SipResponse {
	h := map[string][]string{
		HdrTo: {"<sip:b@ex.com>;tag=" + toTag},
	}
	if len(routeSet) > 0 {
		h[HdrRecordRoute] = routeSet
	}
	return &SipResponse{
		SipMessage: SipMessage{Headers: h},
		StatusCode: 200,
		Reason:     "OK",
	}
}

// §12.1.2 — a 1xx with a to-tag transitions Init → Early.
func TestDialog_Provisional_InitToEarly(t *testing.T) {
	d := NewDialog("call-1", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()

	if d.State() != DialogInit {
		t.Fatalf("initial state = %s, want INIT", d.State())
	}
	d.OnProvisional(resp1xx("t1", 180))

	snap := d.Snapshot()
	if snap["state"] != "EARLY" {
		t.Fatalf("state = %v, want EARLY", snap["state"])
	}
	if snap["remote_tag"] != "t1" {
		t.Fatalf("remote_tag = %v, want t1", snap["remote_tag"])
	}
}

// §12.1.2 — a 2xx from Init jumps directly to Confirmed (skipping
// Early is legal if the UAC sent INVITE and got 200 without any
// provisional carrying a tag).
func TestDialog_2xx_InitToConfirmed(t *testing.T) {
	d := NewDialog("call-2", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()
	d.On2xx(resp2xx("t1", nil))

	if s := d.State(); s != DialogConfirmed {
		t.Fatalf("state = %s, want CONFIRMED", s)
	}
}

// §12.1.2 — a 2xx from Early transitions Early → Confirmed.
func TestDialog_Early_To_Confirmed(t *testing.T) {
	d := NewDialog("call-3", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()
	d.OnProvisional(resp1xx("t1", 180))
	d.On2xx(resp2xx("t1", nil))

	if s := d.State(); s != DialogConfirmed {
		t.Fatalf("state = %s, want CONFIRMED", s)
	}
}

// §12.1.2 — the 2xx's Record-Route becomes the dialog route set.
func TestDialog_2xx_RouteSetRecorded(t *testing.T) {
	d := NewDialog("call-4", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()

	rs := []string{
		"<sip:proxy1.ex.com;lr>",
		"<sip:proxy2.ex.com;lr>",
	}
	d.On2xx(resp2xx("t1", rs))

	// §12.1.2 (UAC): the route set is the Record-Route of the 2xx in
	// REVERSE order.
	want := []string{"<sip:proxy2.ex.com;lr>", "<sip:proxy1.ex.com;lr>"}
	snap := d.Snapshot()
	gotRS, _ := snap["route_set"].([]string)
	if len(gotRS) != 2 || gotRS[0] != want[0] || gotRS[1] != want[1] {
		t.Fatalf("route_set = %v, want %v (reversed)", gotRS, want)
	}
}

// §12.2.1.1 — in-dialog requests have monotonically-increasing CSeq.
// Multiple concurrent CreateRequest calls must all succeed without
// duplicate CSeq values.
func TestDialog_CreateRequest_MonotonicCSeq(t *testing.T) {
	d := NewDialog("call-5", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()
	d.On2xx(resp2xx("t1", nil))

	const N = 100
	const goroutines = 8
	var wg sync.WaitGroup
	seen := make(chan int, N*goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < N; i++ {
				req := d.CreateRequest("INFO")
				if req == nil {
					t.Error("CreateRequest returned nil")
					return
				}
				// Extract CSeq number.
				cs := req.GetHeader(HdrCSeq)
				parts := strings.SplitN(cs, " ", 2)
				if len(parts) != 2 {
					t.Errorf("bad CSeq header %q", cs)
					return
				}
				var n int
				fmtSscanf(parts[0], &n)
				seen <- n
			}
		}()
	}
	wg.Wait()
	close(seen)

	// Every CSeq value must be unique and between 1 and N*goroutines.
	values := map[int]bool{}
	for n := range seen {
		if values[n] {
			t.Fatalf("duplicate CSeq %d — handler is racing", n)
		}
		values[n] = true
	}
	if len(values) != N*goroutines {
		t.Fatalf("got %d unique CSeqs, want %d", len(values), N*goroutines)
	}
}

// §12.2.1.1 — in-dialog request built after Terminate returns nil.
func TestDialog_CreateRequest_AfterTerminate_Nil(t *testing.T) {
	d := NewDialog("call-6", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()

	d.Terminate()
	if got := d.CreateRequest("BYE"); got != nil {
		t.Fatalf("CreateRequest after Terminate = %+v, want nil", got)
	}
}

// §12.1.2 — 3xx-6xx response terminates the dialog.
func TestDialog_ErrorResponse_Terminates(t *testing.T) {
	d := NewDialog("call-7", "sip:a@ex.com", "sip:b@ex.com", "f1")
	defer d.Stop()

	d.OnError(&SipResponse{StatusCode: 486, Reason: "Busy Here", SipMessage: SipMessage{Headers: map[string][]string{}}})
	if s := d.State(); s != DialogTerminated {
		t.Fatalf("state = %s, want TERMINATED", s)
	}
}

// §12.1.1 — UAS-side dialog built from an incoming INVITE.
func TestDialog_FromRequest_UASSide(t *testing.T) {
	req := makeReq("INVITE", "z9hG4bK-uas")
	req.SetHeader(HdrFrom, "<sip:a@ex.com>;tag=origTag")
	req.SetHeader(HdrCallID, "call-uas")
	req.AddHeader(HdrRecordRoute, "<sip:proxy.ex.com;lr>", false)

	d := NewDialogFromRequest(req, "localTagA")
	defer d.Stop()

	if d.CallID != "call-uas" {
		t.Fatalf("CallID = %q", d.CallID)
	}
	snap := d.Snapshot()
	if snap["remote_tag"] != "origTag" {
		t.Fatalf("remote_tag = %v, want origTag", snap["remote_tag"])
	}
	if snap["local_tag"] != "localTagA" {
		t.Fatalf("local_tag = %v, want localTagA", snap["local_tag"])
	}
}

// DialogManager indexing by §12.1 tuple.
func TestDialogManager_AddGetRemove(t *testing.T) {
	dm := NewDialogManager()
	d := NewDialog("call-m", "sip:a@ex.com", "sip:b@ex.com", "f1")
	d.On2xx(resp2xx("t1", nil))
	dm.Add(d)

	got := dm.Get("call-m", "f1", "t1")
	if got != d {
		t.Fatalf("Get = %+v, want the registered dialog", got)
	}

	byCall := dm.FindByCallID("call-m")
	if len(byCall) != 1 || byCall[0] != d {
		t.Fatalf("FindByCallID = %+v, want [d]", byCall)
	}

	dm.Remove(d)
	if got := dm.Get("call-m", "f1", "t1"); got != nil {
		t.Fatal("Remove did not drop the entry")
	}
}

// fmtSscanf is a minimal helper that parses a decimal integer.
func fmtSscanf(s string, out *int) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	*out = n
}
