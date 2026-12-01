// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package mns

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/TelcoFoundry/ims/platform/observability/health"
)

// fakeMnS records FaultMnS alarm posts and ProvMnS MOI puts.
type fakeMnS struct {
	mu     sync.Mutex
	alarms []map[string]any
	mois   map[string]map[string]any
}

func (f *fakeMnS) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/3GPPManagement/FaultMnS/alarms", func(w http.ResponseWriter, r *http.Request) {
		var a map[string]any
		json.NewDecoder(r.Body).Decode(&a)
		f.mu.Lock()
		f.alarms = append(f.alarms, a)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/3GPPManagement/ProvMnS/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var attrs map[string]any
		json.NewDecoder(r.Body).Decode(&attrs)
		f.mu.Lock()
		if f.mois == nil {
			f.mois = map[string]map[string]any{}
		}
		f.mois[r.URL.Path] = attrs
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (f *fakeMnS) alarmSeverities() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, a := range f.alarms {
		s, _ := a["perceivedSeverity"].(string)
		out = append(out, s)
	}
	return out
}

// TestWatcherTransitions: ready→failed raises MAJOR once (not per
// sweep), failed→ready posts CLEARED.
func TestWatcherTransitions(t *testing.T) {
	fake := &fakeMnS{}
	ts := httptest.NewServer(fake.handler())
	defer ts.Close()

	var mu sync.Mutex
	healthy := true
	reg := health.NewRegistry()
	reg.Register("hss-peer", func() error {
		mu.Lock()
		defer mu.Unlock()
		if healthy {
			return nil
		}
		return errors.New("Cx peer not open")
	})

	w := NewWatcher(Config{
		Endpoint: ts.URL, ClassName: "SCSCFFunction",
		InstanceID: "scscf.test:5062", PollInterval: 10 * time.Millisecond,
	}, reg)
	w.Start(nil)
	defer w.Stop(nil)

	time.Sleep(50 * time.Millisecond) // healthy sweeps: no alarms
	if got := fake.alarmSeverities(); len(got) != 0 {
		t.Fatalf("healthy state must be silent, got %v", got)
	}

	mu.Lock()
	healthy = false
	mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	if got := fake.alarmSeverities(); len(got) != 1 || got[0] != "MAJOR" {
		t.Fatalf("want exactly one MAJOR, got %v", got)
	}

	mu.Lock()
	healthy = true
	mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	if got := fake.alarmSeverities(); len(got) != 2 || got[1] != "CLEARED" {
		t.Fatalf("want MAJOR then CLEARED, got %v", got)
	}
}

// TestRegisterMOI: the PUT lands on /ProvMnS/{class}/{id} with the
// attribute document.
func TestRegisterMOI(t *testing.T) {
	fake := &fakeMnS{}
	ts := httptest.NewServer(fake.handler())
	defer ts.Close()

	err := RegisterMOI(Config{
		Endpoint: ts.URL, ClassName: "PCSCFFunction", InstanceID: "pcscf.test:5060",
	}, map[string]any{"sipPort": 5060})
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	attrs, ok := fake.mois["/3GPPManagement/ProvMnS/PCSCFFunction/pcscf.test:5060"]
	if !ok {
		t.Fatalf("MOI not stored at expected path; have %v", fake.mois)
	}
	if attrs["sipPort"].(float64) != 5060 {
		t.Fatalf("attrs mismatch: %v", attrs)
	}
}

// TestDisabled: empty endpoint is a complete no-op.
func TestDisabled(t *testing.T) {
	if w := NewWatcher(Config{}, health.NewRegistry()); w != nil {
		t.Fatal("empty endpoint must yield a nil watcher")
	}
	if err := RegisterMOI(Config{}, nil); err != nil {
		t.Fatal(err)
	}
	c := NewComponent(Config{}, nil, health.NewRegistry())
	if err := c.Start(nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(nil); err != nil {
		t.Fatal(err)
	}
}
