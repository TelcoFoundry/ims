// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package sip

import (
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestTransactionsReaped: transactions wired with the endpoint's reap
// hook are removed from the manager and their FSM goroutines stop when
// they terminate — no per-transaction goroutine + map leak. An INVITE
// client transaction terminates immediately on a 2xx (§17.1.1.2), so
// this drains fast.
func TestTransactionsReaped(t *testing.T) {
	tm := NewTransactionManager()
	before := runtime.NumGoroutine()

	const N = 300
	for i := 0; i < N; i++ {
		req := makeReq("INVITE", "z9hG4bKreap"+strconv.Itoa(i))
		req.SetHeader(HdrCSeq, "1 INVITE")
		ct := NewInviteClientTxn(req, false, func(*SipRequest) {})
		ct.reap = func(c *InviteClientTxn) func() {
			return func() { tm.Remove(c.Branch(), c.Method()) }
		}(ct)
		tm.Add(ct)
		ct.Fire()
		ct.ReceiveResponse(makeResp(200)) // 2xx → Terminated immediately
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(tm.All()) != 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(tm.All()); n != 0 {
		t.Fatalf("transaction table not drained: %d/%d remain", n, N)
	}
	time.Sleep(200 * time.Millisecond) // let stopped goroutines exit
	after := runtime.NumGoroutine()
	if after > before+25 {
		t.Fatalf("goroutine leak after %d transactions: before=%d after=%d", N, before, after)
	}
}
