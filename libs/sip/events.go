// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// SIP event notification framework — RFC 6665 (UNLOADED, SPECS.md).
//
// One EventServer instance per NF hosts any number of event packages
// (reg — TS 24.229 §5.4.2.1; conference — RFC 4575; presence —
// RFC 3856). The framework owns the subscription dialog mechanics:
//
//	SUBSCRIBE in  → §4.2: Event validation (489 Bad Event), expiry
//	                bounding, dialog establishment (To tag, route
//	                set from Record-Route, remote target from
//	                Contact), refresh and un-SUBSCRIBE handling
//	NOTIFY out    → §4.3: in-dialog NOTIFY with Subscription-State
//	                active;expires=… / terminated;reason=…, CSeq
//	                sequencing persisted per subscription
//
// Subscription state lives behind the SubStore interface so the NF
// decides the tier: the CSCFs persist to platform/state (any replica
// can NOTIFY a subscription another replica accepted — the stateless
// contract), tests use the in-memory MemSubStore.
//
// The package OWNER stays responsible for package semantics: what
// bodies mean, when state changes, authorization of the subscriber.
// The framework calls back through EventPackage.
package sip

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Subscription is one active subscription dialog (UAS side).
type Subscription struct {
	ID           string    `json:"id"` // deterministic: <event>/<callid>/<remotetag>
	Event        string    `json:"event"`
	Resource     string    `json:"resource"` // subscribed-to URI (Request-URI of SUBSCRIBE)
	CallID       string    `json:"callId"`
	LocalTag     string    `json:"localTag"`           // our To tag
	RemoteTag    string    `json:"remoteTag"`          // subscriber's From tag
	LocalURI     string    `json:"localUri"`           // To header value (w/o tag)
	RemoteURI    string    `json:"remoteUri"`          // From header value (w/o our edits)
	RemoteTarget string    `json:"remoteTarget"`       // Contact URI of the subscriber
	RouteSet     []string  `json:"routeSet,omitempty"` // Record-Route values as received (§12.1.1)
	LocalCSeq    uint32    `json:"localCSeq"`
	Expires      time.Time `json:"expires"`
}

// SubStore persists subscriptions. Implementations must be safe for
// concurrent use.
type SubStore interface {
	PutSub(s Subscription) error
	GetSub(id string) (Subscription, bool)
	DelSub(id string)
	// ListSubs returns subscriptions for an event package whose
	// Resource equals resource ("" = all for the package).
	ListSubs(event, resource string) []Subscription
	// NextCSeq atomically returns the next NOTIFY CSeq for the
	// subscription id. RFC 6665 requires NOTIFY CSeq to increase
	// monotonically within the dialog; a plain read-modify-write on
	// the Subscription record races across concurrent NOTIFYs and
	// across replicas — this is the tier's atomic counter.
	NextCSeq(id string) uint32
}

// MemSubStore is the in-memory SubStore (tests, single-process lab).
type MemSubStore struct {
	mu    sync.Mutex
	subs  map[string]Subscription
	cseqs map[string]uint32
}

func NewMemSubStore() *MemSubStore {
	return &MemSubStore{subs: map[string]Subscription{}, cseqs: map[string]uint32{}}
}

func (m *MemSubStore) NextCSeq(id string) uint32 {
	m.mu.Lock()
	m.cseqs[id]++
	v := m.cseqs[id]
	m.mu.Unlock()
	return v
}

func (m *MemSubStore) PutSub(s Subscription) error {
	m.mu.Lock()
	m.subs[s.ID] = s
	m.mu.Unlock()
	return nil
}
func (m *MemSubStore) GetSub(id string) (Subscription, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.subs[id]
	return s, ok
}
func (m *MemSubStore) DelSub(id string) {
	m.mu.Lock()
	delete(m.subs, id)
	m.mu.Unlock()
}
func (m *MemSubStore) ListSubs(event, resource string) []Subscription {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Subscription
	for _, s := range m.subs {
		if s.Event == event && (resource == "" || s.Resource == resource) {
			out = append(out, s)
		}
	}
	return out
}

// EventPackage is the owner-side contract for one Event value.
type EventPackage struct {
	// Name is the Event header token ("reg", "conference", "presence").
	Name string
	// Authorize decides whether this SUBSCRIBE is allowed and
	// normalizes the resource. Return code 0 to accept; a SIP
	// status (403, 404, …) to refuse.
	Authorize func(sub *Subscription, tx ServerTx) int
	// InitialBody produces the immediate NOTIFY body after a new
	// subscription or refresh (§4.2.2: "MUST send a NOTIFY ...
	// immediately"). contentType "" ⇒ empty NOTIFY.
	InitialBody func(sub *Subscription) (contentType, body string)
}

// EventServer hosts event packages on an Endpoint.
type EventServer struct {
	EP             *Endpoint
	Store          SubStore
	DefaultExpires time.Duration // default 3600s
	MaxExpires     time.Duration // cap; default 7200s

	mu       sync.Mutex
	packages map[string]*EventPackage
}

func NewEventServer(ep *Endpoint, store SubStore) *EventServer {
	return &EventServer{EP: ep, Store: store,
		DefaultExpires: time.Hour, MaxExpires: 2 * time.Hour,
		packages: map[string]*EventPackage{}}
}

func (es *EventServer) Register(p *EventPackage) {
	es.mu.Lock()
	es.packages[p.Name] = p
	es.mu.Unlock()
}

// HandleSubscribe fully processes one SUBSCRIBE server transaction.
// Returns true if the request was consumed (it always is — errors
// are answered here too).
func (es *EventServer) HandleSubscribe(tx ServerTx) bool {
	req := tx.Request()
	eventTok := strings.TrimSpace(strings.SplitN(req.GetHeader(HdrEvent), ";", 2)[0])
	es.mu.Lock()
	pkg := es.packages[eventTok]
	es.mu.Unlock()
	if pkg == nil {
		// §4.2.1: unknown packages get 489 with Allow-Events.
		resp := BuildResponse(req, 489)
		resp.SetHeader("Allow-Events", es.packageNames())
		ToTag(resp)
		tx.Respond(resp)
		return true
	}

	// Requested expiry, bounded (§4.2.1.1).
	exp := es.DefaultExpires
	if v := req.GetHeader(HdrExpires); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			exp = time.Duration(n) * time.Second
		}
	}
	if exp > es.MaxExpires {
		exp = es.MaxExpires
	}

	from, _ := ParseAddress(req.GetHeader(HdrFrom))
	remoteTag := from.Params["tag"]
	callID := req.GetHeader(HdrCallID)
	id := eventTok + "/" + callID + "/" + remoteTag

	sub, known := es.Store.GetSub(id)
	if !known {
		contact, err := ParseAddress(req.GetHeader(HdrContact))
		if err != nil {
			tx.Respond(BuildResponse(req, 400))
			return true
		}
		sub = Subscription{
			ID: id, Event: eventTok, Resource: req.RequestURI,
			CallID: callID, RemoteTag: remoteTag,
			LocalTag:     GenerateTag(),
			LocalURI:     req.GetHeader(HdrTo),
			RemoteURI:    req.GetHeader(HdrFrom),
			RemoteTarget: contact.URI.String(),
			RouteSet:     append([]string{}, req.GetHeaderValues(HdrRecordRoute)...),
		}
		if code := pkg.Authorize(&sub, tx); code != 0 {
			resp := BuildResponse(req, code)
			ToTag(resp)
			tx.Respond(resp)
			return true
		}
	}
	sub.Expires = time.Now().Add(exp)

	// Answer the SUBSCRIBE (§4.2.1.4: 200 class carries the granted
	// Expires; the To tag pins the dialog).
	resp := BuildResponse(req, 200)
	resp.SetHeader(HdrExpires, strconv.Itoa(int(exp/time.Second)))
	resp.SetHeader(HdrContact, "<"+strings.TrimSuffix(es.EP.Self(), ";lr")+">")
	to := resp.GetHeader(HdrTo)
	resp.SetHeader(HdrTo, to+";tag="+sub.LocalTag)
	tx.Respond(resp)

	if exp == 0 {
		// Un-SUBSCRIBE: final NOTIFY terminated (§4.4.1).
		ct, body := pkg.InitialBody(&sub)
		es.notify(&sub, ct, body, "terminated;reason=timeout")
		es.Store.DelSub(sub.ID)
		return true
	}
	if err := es.Store.PutSub(sub); err != nil {
		eplog.Errorf("event sub persist: %v", err)
	}
	// Immediate NOTIFY (§4.2.2).
	ct, body := pkg.InitialBody(&sub)
	es.notify(&sub, ct, body, fmt.Sprintf("active;expires=%d", int(exp/time.Second)))
	return true
}

// NotifyResource fans a state change out to every active
// subscription on (event, resource).
func (es *EventServer) NotifyResource(event, resource, contentType, body string) {
	for _, sub := range es.Store.ListSubs(event, resource) {
		s := sub
		if time.Now().After(s.Expires) {
			es.terminate(&s, "timeout", contentType, body)
			continue
		}
		remaining := int(time.Until(s.Expires) / time.Second)
		es.notify(&s, contentType, body, fmt.Sprintf("active;expires=%d", remaining))
	}
}

// Terminate ends every subscription on (event, resource) with a
// reason ("deactivated" ⇒ subscriber should re-SUBSCRIBE, §4.4.1).
func (es *EventServer) Terminate(event, resource, reason, contentType, body string) {
	for _, sub := range es.Store.ListSubs(event, resource) {
		s := sub
		es.terminate(&s, reason, contentType, body)
	}
}

func (es *EventServer) terminate(sub *Subscription, reason, ct, body string) {
	es.notify(sub, ct, body, "terminated;reason="+reason)
	es.Store.DelSub(sub.ID)
}

// notify sends one in-dialog NOTIFY (§4.3).
func (es *EventServer) notify(sub *Subscription, contentType, body, subState string) {
	// Atomic, collision-free CSeq (RFC 6665 §4.3) — see SubStore.
	sub.LocalCSeq = es.Store.NextCSeq(sub.ID)
	req := &SipRequest{
		SipMessage: SipMessage{Headers: map[string][]string{}, Body: body},
		Method:     "NOTIFY",
		RequestURI: sub.RemoteTarget,
	}
	// Dialog identification: local=To-of-SUBSCRIBE (+our tag) is now
	// the From of the NOTIFY (§12.2.1.1 role swap).
	req.SetHeader(HdrFrom, sub.LocalURI+";tag="+sub.LocalTag)
	req.SetHeader(HdrTo, sub.RemoteURI)
	req.SetHeader(HdrCallID, sub.CallID)
	req.SetHeader(HdrCSeq, fmt.Sprintf("%d NOTIFY", sub.LocalCSeq))
	req.SetHeader(HdrMaxForwards, "70")
	req.SetHeader(HdrEvent, sub.Event)
	req.SetHeader(HdrSubscriptionState, subState)
	req.SetHeader(HdrContact, "<"+strings.TrimSuffix(es.EP.Self(), ";lr")+">")
	for _, r := range sub.RouteSet {
		req.AddHeader(HdrRoute, r, false)
	}
	if contentType != "" && body != "" {
		req.SetHeader(HdrContentType, contentType)
		req.SetHeader(HdrContentLength, strconv.Itoa(len(body)))
	} else {
		req.SetHeader(HdrContentLength, "0")
	}

	// Wire target: topmost loose Route wins, else the remote target.
	dest := sub.RemoteTarget
	if len(sub.RouteSet) > 0 {
		if a, err := ParseAddress(sub.RouteSet[0]); err == nil && a.URI.HasLR() {
			dest = a.URI.String()
		}
	}
	target, err := ParseURI(dest)
	if err != nil {
		eplog.Warnf("notify %s: bad target %q", sub.ID, dest)
		return
	}
	if err := es.EP.SendRequest(req, target); err != nil {
		eplog.Warnf("notify %s: %v", sub.ID, err)
	}
	// CSeq is the atomic counter now; no per-NOTIFY record write.
}

// SweepExpired terminates subscriptions past their expiry. NFs call
// this on a timer (the lab default is 30s; production hangs it off
// the timer wheel).
func (es *EventServer) SweepExpired() {
	es.mu.Lock()
	names := make([]string, 0, len(es.packages))
	for n := range es.packages {
		names = append(names, n)
	}
	es.mu.Unlock()
	now := time.Now()
	for _, n := range names {
		for _, sub := range es.Store.ListSubs(n, "") {
			if now.After(sub.Expires) {
				s := sub
				es.terminate(&s, "timeout", "", "")
			}
		}
	}
}

func (es *EventServer) packageNames() string {
	es.mu.Lock()
	defer es.mu.Unlock()
	names := make([]string, 0, len(es.packages))
	for n := range es.packages {
		names = append(names, n)
	}
	sortStrings(names)
	return strings.Join(names, ", ")
}
