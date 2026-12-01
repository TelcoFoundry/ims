// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package nchf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestCreateRelease verifies the wire shape against the TS 32.291
// field names the BSS/OSS charging-mediation parses.
func TestCreateRelease(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	var paths []string
	var baseURL string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/nchf-convergedcharging/v3/chargingdata" {
			w.Header().Set("Location", baseURL+"/nchf-convergedcharging/v3/chargingdata/cd-42")
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	baseURL = ts.URL

	c := New(ts.URL, "scscf.test")
	ref := c.Create("sip:alice@ims.local", []MultipleUnitUsage{{
		RatingGroup:   100,
		RequestedUnit: &RequestedUnit{Time: 300},
	}}, &IMSChargingInformation{
		IMSNodeFunctionality:  NodeSCSCF,
		RoleOfNode:            RoleOriginating,
		UserSessionID:         "call-1",
		CallingPartyAddresses: []string{"<sip:alice@ims.local>"},
		CalledPartyAddress:    "sip:bob@ims.local",
		ImsChargingIdentifier: "icid-abc",
	})
	if ref != "cd-42" {
		t.Fatalf("ref = %q", ref)
	}
	c.Release(ref, "sip:alice@ims.local", []MultipleUnitUsage{{
		RatingGroup:       100,
		UsedUnitContainer: []UsedUnitContainer{{Time: 61}},
	}}, nil)

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("want 2 requests, got %d", len(bodies))
	}
	if paths[1] != "/nchf-convergedcharging/v3/chargingdata/cd-42/release" {
		t.Fatalf("release path %q", paths[1])
	}
	// TS 32.291 property spellings — these exact keys are what the
	// peer decodes; a rename here is a silent charging outage.
	create := bodies[0]
	ims, ok := create["iMSChargingInformation"].(map[string]any)
	if !ok {
		t.Fatalf("iMSChargingInformation missing: %v", create)
	}
	if ims["imsChargingIdentifier"] != "icid-abc" || ims["roleOfNode"] != "ORIGINATING" {
		t.Fatalf("IMS fields wrong: %v", ims)
	}
	muu, ok := create["multipleUnitUsage"].([]any)
	if !ok || len(muu) != 1 {
		t.Fatalf("multipleUnitUsage missing: %v", create)
	}
	first := muu[0].(map[string]any)
	if first["ratingGroup"].(float64) != 100 {
		t.Fatalf("ratingGroup wrong: %v", first)
	}
	if first["requestedUnit"].(map[string]any)["time"].(float64) != 300 {
		t.Fatalf("requestedUnit.time wrong: %v", first)
	}
	rel := bodies[1]
	used := rel["multipleUnitUsage"].([]any)[0].(map[string]any)["usedUnitContainer"].([]any)[0].(map[string]any)
	if used["time"].(float64) != 61 {
		t.Fatalf("usedUnitContainer.time wrong: %v", used)
	}
}

// TestDisabledClient: empty endpoint is a silent no-op.
func TestDisabledClient(t *testing.T) {
	c := New("", "x")
	if c.Enabled() {
		t.Fatal("empty endpoint must be disabled")
	}
	if ref := c.Create("supi", nil, nil); ref != "" {
		t.Fatalf("disabled Create returned %q", ref)
	}
	c.Release("ref", "supi", nil, nil) // must not panic or dial
}
