// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package mrf — Multimedia Resource Function: the conferencing AS
// (focus + factory, MRFC role) fused with the ported MRFP mixer.
//
// Spec anchors:
//   - TS 24.147 §5.3.2 "Conference focus" / §5.3.3 "Conference
//     notification service" —
//     specs/3gpp/ims-voice/ts_124147v190000p__IMS-Conferencing.pdf.
//   - RFC 4579 (UNLOADED): call-control conferencing — factory URI
//     INVITE creates the conference; Contact carries ;isfocus.
//   - RFC 4575 (UNLOADED): the conference event package bodies,
//     served through the RFC 6665 framework in libs/sip.
//   - RFC 3515 §2 REFER — specs/ietf/rfc3515.txt: a participant
//     REFERs the focus to bring a third party in; the implicit
//     refer subscription's NOTIFYs carry message/sipfrag progress.
//   - TS 23.228 §4.7: MRFC/MRFP split — the mrfp subpackage is the
//     processor (L16 mixer, active-speaker video forwarding).
//
// ARCHITECTURAL POSTURE: the MRF is Pattern-A stateful BY NATURE —
// media mixing pins a conference to the pod that owns its RTP
// ports. Conference signalling state therefore lives in-process
// (unlike every CSCF), and conference URIs carry the owning
// instance's cluster address. Scale-out is by conference count
// (HRW over factory requests), not by splitting one conference.
package mrf

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/libs/sip"
	"github.com/TelcoFoundry/ims/nf/mrf/mrfp"
	"github.com/TelcoFoundry/ims/oam/logger"
	"github.com/TelcoFoundry/ims/platform/config"
	"github.com/TelcoFoundry/ims/platform/httpcomp"
	"github.com/TelcoFoundry/ims/platform/lifecycle"
	"github.com/TelcoFoundry/ims/platform/mns"
	"github.com/TelcoFoundry/ims/platform/observability/health"
	"github.com/TelcoFoundry/ims/platform/observability/metrics"
)

var log = logger.Get("ims.mrf")

type Config struct {
	SIPHost     string
	SIPPort     int
	ProbeAddr   string
	MetricsAddr string
	Domain      string
	// RouteURI is the entry point for focus-originated INVITEs
	// (REFER-driven participant adds) — the I-CSCF.
	RouteURI     string
	MediaPortMin int
	MediaPortMax int
	MaxParties   int
	MNSEndpoint  string
	StaticHosts  string
	DNSServer    string
}

func ConfigFromEnv() Config {
	return Config{
		SIPHost:      config.String("MRF_SIP_HOST", "127.0.0.1"),
		SIPPort:      config.Int("MRF_SIP_PORT", 5066),
		ProbeAddr:    config.String("MRF_PROBE_ADDR", ":8088"),
		MetricsAddr:  config.String("MRF_METRICS_ADDR", ":9098"),
		Domain:       config.String("IMS_HOME_DOMAIN", "ims.local"),
		RouteURI:     config.String("MRF_ROUTE_URI", "sip:127.0.0.1:5061;lr"),
		MediaPortMin: config.Int("MRF_MEDIA_PORT_MIN", 42000),
		MediaPortMax: config.Int("MRF_MEDIA_PORT_MAX", 42999),
		MaxParties:   config.Int("MRF_MAX_PARTIES", 6),
		MNSEndpoint:  config.String("MNS_ENDPOINT", ""),
		StaticHosts:  config.String("IMS_STATIC_HOSTS", ""),
		DNSServer:    config.String("IMS_DNS_SERVER", ""),
	}
}

// conference is one active conference (focus-owned, in-process —
// see the package doc posture note).
type conference struct {
	ID      string
	URI     string
	Host    string
	Parties map[string]string // IMPU → dialog call-id
	Mixer   *mrfp.MixerSession
	Version uint32
}

// referJob tracks one REFER-driven participant add.
type referJob struct {
	ConfID   string
	Target   string
	Referrer sip.Subscription // implicit refer subscription (RFC 3515 §2.4.4)
}

type App struct {
	cfg    Config
	ep     *sip.Endpoint
	events *sip.EventServer
	mgr    *lifecycle.Manager
	proc   *mrfp.MRFP

	mu      sync.Mutex
	confs   map[string]*conference // by conf id
	byCall  map[string]string      // dialog call-id → conf id
	refers  map[string]*referJob   // focus-INVITE call-id → job
	counter int

	mConfs *metrics.Counter
}

func New(cfg Config) *App {
	a := &App{
		cfg: cfg, mgr: lifecycle.New(),
		proc:   mrfp.New(cfg.SIPHost, cfg.MediaPortMin, cfg.MediaPortMax),
		confs:  map[string]*conference{},
		byCall: map[string]string{},
		refers: map[string]*referJob{},
	}
	reg := metrics.NewRegistry()
	a.mConfs = reg.Counter("mrf_conferences_total", "conferences created")

	a.ep = sip.NewEndpoint(cfg.SIPHost, cfg.SIPPort)
	a.ep.Transport.EnableTCP = true
	// The conference focus is a terminating UAS (RFC 4579): it answers
	// every method locally and never re-proxies a request, so RFC 3261
	// §8.2.2.2 merged-request detection is safe and correct here.
	a.ep.DetectMergedRequests = true
	a.ep.Resolver = &sip.Resolver{
		Static:    sip.ParseStaticHosts(cfg.StaticHosts),
		DNSServer: cfg.DNSServer,
	}
	a.events = sip.NewEventServer(a.ep, sip.NewMemSubStore())
	a.events.Register(&sip.EventPackage{
		Name: "conference",
		Authorize: func(sub *sip.Subscription, tx sip.ServerTx) int {
			if a.confByURI(sub.Resource) == nil {
				return 404
			}
			return 0
		},
		InitialBody: func(sub *sip.Subscription) (string, string) {
			c := a.confByURI(sub.Resource)
			if c == nil {
				return "", ""
			}
			return "application/conference-info+xml", a.conferenceXML(c)
		},
	})
	a.ep.OnRequest = a.handle
	a.ep.OnResponse = func(resp *sip.SipResponse, _ *net.UDPAddr) { a.onResponse(resp) }

	a.mgr.Register(lifecycle.Func{
		CompName:  "sip-endpoint",
		StartFunc: func(context.Context) error { return a.ep.Start() },
		StopFunc:  func(context.Context) error { a.ep.Stop(); return nil },
	})
	healthReg := health.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("/healthz", health.LiveHandler())
	mux.Handle("/readyz", healthReg.ReadyHandler())
	mux.Handle("/debug/log/level", logger.LevelHandler())
	a.mgr.Register(httpcomp.New("probe", cfg.ProbeAddr, mux))
	a.mgr.Register(httpcomp.New("metrics", cfg.MetricsAddr, reg.Handler()))
	a.mgr.Register(mns.NewComponent(mns.Config{
		Endpoint: cfg.MNSEndpoint, ClassName: "MRFFunction",
		InstanceID: fmt.Sprintf("mrf:%d", cfg.SIPPort),
	}, map[string]any{"sipHost": cfg.SIPHost, "sipPort": cfg.SIPPort}, healthReg))
	return a
}

// conferenceSDP builds the focus answer for a participant: an L16
// audio stream, plus an H.264 video stream when the participant
// offered video (the MRFP forwards the active speaker's stream).
func (a *App) conferenceSDP(confID string, media map[string]interface{}, withVideo bool) string {
	ap := 0
	if p, ok := media["audio_port"].(int); ok {
		ap = p
	}
	sdp := fmt.Sprintf("v=0\r\no=mrf 0 0 IN IP4 %s\r\ns=%s\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP 96\r\na=rtpmap:96 L16/16000\r\n",
		a.cfg.SIPHost, confID, a.cfg.SIPHost, ap)
	if withVideo {
		vp := 0
		if p, ok := media["video_port"].(int); ok {
			vp = p
		}
		sdp += fmt.Sprintf("m=video %d RTP/AVP 99\r\na=rtpmap:99 H264/90000\r\n", vp)
	}
	return sdp
}

// IsConferenceURI — factory or per-conference URI (RFC 4579 §5.2).
func IsConferenceURI(uri string) bool {
	return strings.HasPrefix(uri, "sip:conf-") || strings.HasPrefix(uri, "sip:conference-factory@")
}

func (a *App) confByURI(uri string) *conference {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.confs {
		if c.URI == uri {
			return c
		}
	}
	return nil
}

func (a *App) handle(tx sip.ServerTx) {
	req := tx.Request()
	if resp := a.ep.Validate(req); resp != nil {
		tx.Respond(resp)
		return
	}
	a.ep.PreprocessRoutes(req)
	switch req.Method {
	case "INVITE":
		a.handleInvite(tx)
	case "SUBSCRIBE":
		a.events.HandleSubscribe(tx)
	case "REFER":
		a.handleRefer(tx)
	case "BYE":
		a.handleBye(tx)
	case "ACK":
		// 2xx ACK for a focus UAS dialog: absorbed (we are the UAS).
	case "CANCEL":
		tx.Respond(sip.BuildResponse(req, 200))
	default:
		tx.Respond(sip.BuildResponse(req, 405))
	}
}

// handleInvite: factory create (RFC 4579 §5.4) or join (§5.2).
func (a *App) handleInvite(tx sip.ServerTx) {
	req := tx.Request()
	tx.Respond(sip.BuildResponse(req, 100))

	uri, err := sip.ParseURI(req.RequestURI)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	who := participantOf(req)

	a.mu.Lock()
	var conf *conference
	if strings.HasPrefix(uri.User, "conference-factory") {
		a.counter++
		id := fmt.Sprintf("conf-%d", a.counter)
		conf = &conference{
			ID: id, Host: who,
			URI:     fmt.Sprintf("sip:%s@%s", id, a.cfg.Domain),
			Parties: map[string]string{},
			Mixer:   a.proc.Create(id),
		}
		a.confs[id] = conf
		a.mConfs.Inc()
		log.Infof("conference %s created by %s", id, logger.Redact(who))
	} else {
		conf = a.confs[uri.User]
	}
	if conf == nil {
		a.mu.Unlock()
		tx.Respond(sip.BuildResponse(req, 404))
		return
	}
	if len(conf.Parties) >= a.cfg.MaxParties {
		// TS 24.147 §5.3.2.2: policy violation → 4xx.
		a.mu.Unlock()
		resp := sip.BuildResponse(req, 486)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}
	callID := req.GetHeader(sip.HdrCallID)
	conf.Parties[who] = callID
	a.byCall[callID] = conf.ID
	conf.Version++
	a.mu.Unlock()

	// Media set from the offered SDP: video is mixed too when the
	// participant offered it (the MRFP VideoCompositor forwards the
	// active speaker's stream).
	wantVideo := strings.Contains(req.Body, "m=video")
	mediaTypes := []string{"audio"}
	if wantVideo {
		mediaTypes = append(mediaTypes, "video")
	}
	media := a.proc.AddParticipant(conf.ID, who, mediaTypes)

	resp := sip.BuildResponse(req, 200)
	sip.ToTag(resp)
	for _, rr := range req.GetHeaderValues(sip.HdrRecordRoute) {
		resp.AddHeader(sip.HdrRecordRoute, rr, false)
	}
	// ;isfocus (RFC 4579 §5.1): tells the UA this dialog is with a
	// conference focus; the URI is the conference to REFER others to.
	resp.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;isfocus", conf.URI))
	sdp := a.conferenceSDP(conf.ID, media, wantVideo)
	resp.Body = sdp
	resp.SetHeader(sip.HdrContentType, "application/sdp")
	resp.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))
	tx.Respond(resp)

	a.notifyConference(conf)
}

// handleRefer — RFC 3515 + RFC 4579 §5.5: participant asks the focus
// to INVITE Refer-To into the conference.
func (a *App) handleRefer(tx sip.ServerTx) {
	req := tx.Request()
	uri, err := sip.ParseURI(req.RequestURI)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	a.mu.Lock()
	conf := a.confs[uri.User]
	a.mu.Unlock()
	if conf == nil {
		tx.Respond(sip.BuildResponse(req, 404))
		return
	}
	referTo := req.GetHeader(sip.HdrReferTo)
	target, err := sip.ParseAddress(referTo)
	if err != nil {
		tx.Respond(sip.BuildResponse(req, 400))
		return
	}
	if len(conf.Parties) >= a.cfg.MaxParties {
		resp := sip.BuildResponse(req, 486)
		sip.ToTag(resp)
		tx.Respond(resp)
		return
	}

	// 202 + implicit refer subscription (RFC 3515 §2.4.4): the
	// referrer gets NOTIFYs with message/sipfrag progress.
	resp := sip.BuildResponse(req, 202)
	localTag := sip.ToTag(resp)
	tx.Respond(resp)

	from, _ := sip.ParseAddress(req.GetHeader(sip.HdrFrom))
	contact, _ := sip.ParseAddress(req.GetHeader(sip.HdrContact))
	referrerSub := sip.Subscription{
		ID:    "refer/" + req.GetHeader(sip.HdrCallID),
		Event: "refer", Resource: conf.URI,
		CallID:   req.GetHeader(sip.HdrCallID),
		LocalTag: localTag, RemoteTag: from.Params["tag"],
		LocalURI: req.GetHeader(sip.HdrTo), RemoteURI: req.GetHeader(sip.HdrFrom),
		RemoteTarget: contact.URI.String(),
		RouteSet:     append([]string{}, req.GetHeaderValues(sip.HdrRecordRoute)...),
		Expires:      time.Now().Add(2 * time.Minute),
	}

	// Focus-originated INVITE to the target (RFC 4579 §5.5.1).
	inv := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "INVITE",
		RequestURI: target.URI.String(),
	}
	callID := sip.GenerateCallID()
	inv.SetHeader(sip.HdrFrom, sip.BuildFrom("", conf.URI, ""))
	inv.SetHeader(sip.HdrTo, sip.BuildTo("", target.URI.String(), ""))
	inv.SetHeader(sip.HdrCallID, callID)
	inv.SetHeader(sip.HdrCSeq, "1 INVITE")
	inv.SetHeader(sip.HdrMaxForwards, "70")
	inv.SetHeader(sip.HdrContact, fmt.Sprintf("<%s>;isfocus", conf.URI))
	inv.SetHeader(sip.HdrReferredBy, req.GetHeader(sip.HdrFrom)) // RFC 3892
	inv.AddHeader(sip.HdrRoute, "<"+a.cfg.RouteURI+">", false)
	// The focus offers audio to the referred party; video is added
	// when it answers with a video stream (renegotiation is a
	// follow-up — the offer here is audio+video-capable via the
	// conference SDP builder if the deployment enables it).
	media := a.proc.AddParticipant(conf.ID, target.URI.String(), []string{"audio"})
	sdp := a.conferenceSDP(conf.ID, media, false)
	inv.Body = sdp
	inv.SetHeader(sip.HdrContentType, "application/sdp")
	inv.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(sdp)))

	a.mu.Lock()
	a.refers[callID] = &referJob{ConfID: conf.ID, Target: target.URI.String(), Referrer: referrerSub}
	a.mu.Unlock()

	routeURI, _ := sip.ParseURI(a.cfg.RouteURI)
	if err := a.ep.SendRequest(inv, routeURI); err != nil {
		log.Warnf("focus INVITE to %s: %v", logger.Redact(target.URI.String()), err)
	}
}

// onResponse handles responses to focus-originated requests
// (REFER-driven INVITEs; NOTIFY finals are ignored).
func (a *App) onResponse(resp *sip.SipResponse) {
	if resp.StatusCode < 200 {
		return
	}
	callID := resp.GetHeader(sip.HdrCallID)
	a.mu.Lock()
	job := a.refers[callID]
	if job != nil && resp.StatusCode >= 200 {
		delete(a.refers, callID)
	}
	conf := (*conference)(nil)
	if job != nil {
		conf = a.confs[job.ConfID]
	}
	a.mu.Unlock()
	if job == nil {
		return
	}

	frag := fmt.Sprintf("SIP/2.0 %d %s", resp.StatusCode, resp.Reason)
	if resp.StatusCode < 300 && conf != nil {
		a.mu.Lock()
		conf.Parties[job.Target] = callID
		a.byCall[callID] = conf.ID
		conf.Version++
		a.mu.Unlock()
		// ACK the 2xx (end-to-end, RFC 3261 §13.2.2.4).
		a.ackFocusInvite(resp, callID)
		a.notifyConference(conf)
	} else {
		a.proc.RemoveParticipant(job.ConfID, job.Target)
	}
	// Refer progress NOTIFY (RFC 3515 §2.4.5, message/sipfrag).
	a.notifyRefer(&job.Referrer, frag)
}

func (a *App) ackFocusInvite(resp *sip.SipResponse, callID string) {
	contact := resp.GetHeader(sip.HdrContact)
	addr, err := sip.ParseAddress(contact)
	if err != nil {
		return
	}
	ack := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}},
		Method:     "ACK",
		RequestURI: addr.URI.String(),
	}
	ack.SetHeader(sip.HdrVia, sip.BuildVia("UDP", a.cfg.SIPHost, a.cfg.SIPPort, ""))
	ack.SetHeader(sip.HdrFrom, resp.GetHeader(sip.HdrFrom))
	ack.SetHeader(sip.HdrTo, resp.GetHeader(sip.HdrTo))
	ack.SetHeader(sip.HdrCallID, callID)
	num, _ := sip.CSeqParts(&resp.SipMessage)
	ack.SetHeader(sip.HdrCSeq, num+" ACK")
	ack.SetHeader(sip.HdrMaxForwards, "70")
	ack.SetHeader(sip.HdrContentLength, "0")
	rrs := resp.GetHeaderValues(sip.HdrRecordRoute)
	for i := len(rrs) - 1; i >= 0; i-- {
		ack.AddHeader(sip.HdrRoute, rrs[i], false)
	}
	dest := addr.URI
	if len(rrs) > 0 {
		if r, err := sip.ParseAddress(rrs[len(rrs)-1]); err == nil && r.URI.HasLR() {
			dest = r.URI
		}
	}
	if resolved, err := a.ep.Resolver.Resolve(dest); err == nil {
		a.ep.SendStateless(ack.Serialize(), resolved)
	}
}

// notifyRefer sends one implicit-subscription NOTIFY (sipfrag).
func (a *App) notifyRefer(sub *sip.Subscription, frag string) {
	sub.LocalCSeq++
	req := &sip.SipRequest{
		SipMessage: sip.SipMessage{Headers: map[string][]string{}, Body: frag + "\r\n"},
		Method:     "NOTIFY",
		RequestURI: sub.RemoteTarget,
	}
	req.SetHeader(sip.HdrFrom, sub.LocalURI+";tag="+sub.LocalTag)
	req.SetHeader(sip.HdrTo, sub.RemoteURI)
	req.SetHeader(sip.HdrCallID, sub.CallID)
	req.SetHeader(sip.HdrCSeq, fmt.Sprintf("%d NOTIFY", sub.LocalCSeq))
	req.SetHeader(sip.HdrMaxForwards, "70")
	req.SetHeader(sip.HdrEvent, "refer")
	req.SetHeader(sip.HdrSubscriptionState, "terminated;reason=noresource")
	req.SetHeader(sip.HdrContentType, "message/sipfrag")
	req.SetHeader(sip.HdrContentLength, fmt.Sprintf("%d", len(req.Body)))
	for _, r := range sub.RouteSet {
		req.AddHeader(sip.HdrRoute, r, false)
	}
	dest := sub.RemoteTarget
	if len(sub.RouteSet) > 0 {
		if a2, err := sip.ParseAddress(sub.RouteSet[0]); err == nil && a2.URI.HasLR() {
			dest = a2.URI.String()
		}
	}
	if target, err := sip.ParseURI(dest); err == nil {
		a.ep.SendRequest(req, target)
	}
}

func (a *App) handleBye(tx sip.ServerTx) {
	req := tx.Request()
	callID := req.GetHeader(sip.HdrCallID)
	resp := sip.BuildResponse(req, 200)
	sip.ToTag(resp)
	tx.Respond(resp)

	a.mu.Lock()
	confID, ok := a.byCall[callID]
	var conf *conference
	if ok {
		delete(a.byCall, callID)
		conf = a.confs[confID]
		if conf != nil {
			for impu, cid := range conf.Parties {
				if cid == callID {
					delete(conf.Parties, impu)
					a.proc.RemoveParticipant(confID, impu)
				}
			}
			conf.Version++
			if len(conf.Parties) == 0 {
				a.proc.Destroy(confID)
				delete(a.confs, confID)
				log.Infof("conference %s ended", confID)
				conf = nil
			}
		}
	}
	a.mu.Unlock()
	if conf != nil {
		a.notifyConference(conf)
	}
}

// conferenceXML — RFC 4575 conference-info document.
func (a *App) conferenceXML(c *conference) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	x := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<conference-info xmlns="urn:ietf:params:xml:ns:conference-info" entity="%s" state="full" version="%d">
  <conference-description><subject>%s</subject></conference-description>
  <users>`, c.URI, c.Version, c.ID)
	for impu := range c.Parties {
		x += fmt.Sprintf(`
    <user entity="%s" state="full"><endpoint entity="%s"><media id="1"><type>audio</type><status>sendrecv</status></media></endpoint></user>`, impu, impu)
	}
	return x + "\n  </users>\n</conference-info>"
}

func (a *App) notifyConference(c *conference) {
	a.events.NotifyResource("conference", c.URI, "application/conference-info+xml", a.conferenceXML(c))
}

// participantOf: the asserted identity, else the From URI.
func participantOf(req *sip.SipRequest) string {
	if pai := req.GetHeader(sip.HdrPAssertedIdentity); pai != "" {
		if addr, err := sip.ParseAddress(pai); err == nil {
			return addr.URI.String()
		}
	}
	if from, err := sip.ParseAddress(req.GetHeader(sip.HdrFrom)); err == nil {
		return from.URI.String()
	}
	return "sip:unknown@invalid"
}

func (a *App) Run(ctx context.Context) error   { return a.mgr.Run(ctx) }
func (a *App) Start(ctx context.Context) error { return a.mgr.Start(ctx) }
func (a *App) Stop(ctx context.Context)        { a.mgr.Stop(ctx) }
func (a *App) Endpoint() *sip.Endpoint         { return a.ep }
