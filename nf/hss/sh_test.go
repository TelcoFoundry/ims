// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
package hss

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TelcoFoundry/ims/libs/diameter"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
	"github.com/TelcoFoundry/ims/platform/state"
)

// newTestHSS builds an HSS App backed by the in-process state store,
// with no Diameter server (handlers are driven directly).
func newTestHSS(t *testing.T) *App {
	t.Helper()
	reg := metrics.NewRegistry()
	a := &App{
		node:  diameter.Node{OriginHost: "hss.test", OriginRealm: "test", AuthApps: []uint32{diameter.AppCx, diameter.AppSh}},
		store: &Store{S: state.Open("")},
		mCx:   metricsSet{reg: reg, cxReqs: reg.Counter("hss_cx_requests_total", "")},
	}
	return a
}

// TestShUDRServesIFC: UDR for InitialFilterCriteria returns the Cx
// User-Data XML with the provisioned iFC.
func TestShUDRServesIFC(t *testing.T) {
	a := newTestHSS(t)
	sub := &Subscriber{
		IMPI:  "bob@ims.local",
		IMPUs: []string{"sip:bob@ims.local"},
		IFCs:  []IFC{{Priority: 0, Method: "INVITE", SessionCase: 0, AS: "sip:as.ims.local"}},
	}
	if err := a.store.PutSubscriber(sub); err != nil {
		t.Fatal(err)
	}
	req := diameter.UDR{PublicID: "sip:bob@ims.local", DataRef: diameter.DRInitialFilterCriteria}.
		Build(a.node, "test")
	ans := a.handleUDR(req)
	if ans.ResultOrExperimental() != diameter.ResultSuccess {
		t.Fatalf("UDR result = %d", ans.ResultOrExperimental())
	}
	data := ans.Get(diameter.AvpShUserData)
	if data == nil || !strings.Contains(string(data.Data), "InitialFilterCriteria") {
		t.Fatalf("UDA missing iFC: %q", data)
	}
}

// TestShUDRUnknownUser: UDR for a non-provisioned identity returns
// DIAMETER_ERROR_USER_UNKNOWN.
func TestShUDRUnknownUser(t *testing.T) {
	a := newTestHSS(t)
	req := diameter.UDR{PublicID: "sip:ghost@ims.local", DataRef: diameter.DRIMSUserState}.
		Build(a.node, "test")
	if rc := a.handleUDR(req).ResultOrExperimental(); rc != diameter.ExpErrorUserUnknown {
		t.Fatalf("result = %d, want USER_UNKNOWN", rc)
	}
}

// TestShRepositoryWriteThenRead: PUR stores an opaque blob that a
// subsequent UDR returns verbatim (the transparent-data contract).
func TestShRepositoryWriteThenRead(t *testing.T) {
	a := newTestHSS(t)
	blob := []byte("<mmtel><cfu>sip:vm@ims.local</cfu></mmtel>")

	pur := diameter.PUR{PublicID: "sip:bob@ims.local", ServiceIndication: "mmtel", UserData: blob}.
		Build(a.node, "test")
	if rc := a.handlePUR(pur).ResultOrExperimental(); rc != diameter.ResultSuccess {
		t.Fatalf("PUR result = %d", rc)
	}

	udr := diameter.UDR{PublicID: "sip:bob@ims.local", DataRef: diameter.DRRepositoryData, ServiceIndication: "mmtel"}.
		Build(a.node, "test")
	ans := a.handleUDR(udr)
	got := ans.Get(diameter.AvpShUserData)
	if got == nil || !bytes.Equal(got.Data, blob) {
		t.Fatalf("read-back mismatch: %q", got)
	}
}

// TestShRepositoryMissing: UDR for a repository slice never written
// returns DIAMETER_ERROR_USER_DATA_NOT_AVAILABLE.
func TestShRepositoryMissing(t *testing.T) {
	a := newTestHSS(t)
	udr := diameter.UDR{PublicID: "sip:bob@ims.local", DataRef: diameter.DRRepositoryData, ServiceIndication: "none"}.
		Build(a.node, "test")
	if rc := a.handleUDR(udr).ResultOrExperimental(); rc != diameter.ExpErrorUserDataNotAvailable {
		t.Fatalf("result = %d, want USER_DATA_NOT_AVAILABLE", rc)
	}
}

// TestShSNRRecordsSubscription: SNR with an Origin-Host records a
// subscriber; Unsubscribe withdraws it.
func TestShSNRRecordsSubscription(t *testing.T) {
	a := newTestHSS(t)
	snr := diameter.SNR{PublicID: "sip:bob@ims.local", DataRef: diameter.DRRepositoryData,
		ServiceIndication: "mmtel", SubsReqType: diameter.SubsReqSubscribe}.Build(a.node, "test")
	// Build() sets Origin-Host to a.node's host; the AS side would be
	// distinct, but for the handler the Origin-Host is what matters.
	if rc := a.handleSNR(snr).ResultOrExperimental(); rc != diameter.ResultSuccess {
		t.Fatalf("SNR result = %d", rc)
	}
	sub, err := a.store.GetShSubscription("sip:bob@ims.local", "mmtel")
	if err != nil || len(sub.Hosts) != 1 {
		t.Fatalf("subscription not recorded: %+v %v", sub, err)
	}

	unsub := diameter.SNR{PublicID: "sip:bob@ims.local", DataRef: diameter.DRRepositoryData,
		ServiceIndication: "mmtel", SubsReqType: diameter.SubsReqUnsubscribe}.Build(a.node, "test")
	a.handleSNR(unsub)
	if sub, _ := a.store.GetShSubscription("sip:bob@ims.local", "mmtel"); sub != nil && len(sub.Hosts) != 0 {
		t.Fatalf("subscription not withdrawn: %+v", sub)
	}
}
