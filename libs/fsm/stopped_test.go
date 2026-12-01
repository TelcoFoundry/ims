// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package fsm

import (
	"testing"
	"time"
)

type intState int

func (s intState) String() string { return "s" }

// TestSyncSendOnStoppedMachineDoesNotHang: a synchronous caller
// (Send with a Reply channel, then <-reply) must NOT block forever
// when the machine was already stopped — the classic sync-over-
// stopped deadlock.
func TestSyncSendOnStoppedMachineDoesNotHang(t *testing.T) {
	m := New("t", intState(0), func(State, Event) Action { return Action{} }, 4)
	m.Start()
	m.Stop() // stop BEFORE the synchronous send

	reply := make(chan any, 1)
	done := make(chan struct{})
	go func() {
		m.Send(Event{Type: 1, Reply: reply})
		<-reply // must not hang
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("synchronous Send on a stopped machine hung")
	}
}
