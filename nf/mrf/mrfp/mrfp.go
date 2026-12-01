// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package mrfp — Media Resource Function Processor.
//
// The MRFP is the media-plane half of the Multimedia Resource
// Function (MRF) — TS 23.228 §4.7 splits the MRF into MRFC
// (controller) and MRFP (processor); this package implements the
// processor side: audio mixer, video compositor, and per-
// participant RTP send/receive sessions.
//
// Spec anchors (PDFs under specs/3gpp/):
//
//   - TS 23.228 §4.7   Multimedia Resource Function entity split
//     (MRFC controls; MRFP processes media).
//
// IETF anchors:
//   - RFC 3550 §5      RTP fixed header layout (V=2, P, X, CC, M,
//     PT, sequence number, timestamp, SSRC) —
//     BuildRTPPacket / ParseRTPHeader implement
//     this layout.
//   - RFC 3551         RTP profile for audio/video — payload type
//     assignments. The fixed PayloadTypeL16=96
//     constant is the dynamic-PT range; static
//     PT mapping per §6 of RFC 3551 is not
//     encoded here.
//
// RTCP SR/RR (RFC 3550 §6.4) is generated per session — see rtcp.go:
// each ParticipantRtpSession emits a Sender Report every 5s over the
// rtcp-mux'd port (RFC 5761) carrying sender info and a reception
// report block (loss fraction, cumulative loss, extended highest
// sequence, interarrival jitter, LSR/DLSR) for the participant's
// uplink; incoming SR is parsed for the LSR echo.
// TODO(spec: RFC 3611): RTCP-XR media-quality blocks are not built.
//
// TODO(spec: TS 23.228 §4.7): MRFP-level transcoding (e.g. AMR
// ↔ G.711 ↔ Opus) is not implemented. ParticipantRtpSession
// forwards payload bytes verbatim; mixed-codec conferences need
// transcoding hooks here.
package mrfp

import (
	"encoding/binary"
	"math"
	"net"
	"sync"
	"time"

	"github.com/TelcoFoundry/ims/oam/logger"
)

var log = logger.Get("ims.mrfp")

const (
	SampleRate     = 16000
	FrameMS        = 20
	FrameSamples   = SampleRate * FrameMS / 1000
	FrameBytes     = FrameSamples * 2
	PayloadTypeL16 = 96
	RTPHeaderSize  = 12
)

func BuildRTPPacket(pt byte, seq uint16, ts, ssrc uint32, payload []byte, marker bool) []byte {
	hdr := make([]byte, 12)
	hdr[0] = 0x80
	mpt := pt & 0x7F
	if marker {
		mpt |= 0x80
	}
	hdr[1] = mpt
	binary.BigEndian.PutUint16(hdr[2:4], seq)
	binary.BigEndian.PutUint32(hdr[4:8], ts)
	binary.BigEndian.PutUint32(hdr[8:12], ssrc)
	return append(hdr, payload...)
}

func ParseRTPHeader(data []byte) (pt byte, seq uint16, ts, ssrc uint32, payload []byte, ok bool) {
	if len(data) < RTPHeaderSize {
		return 0, 0, 0, 0, nil, false
	}
	if (data[0]>>6)&0x3 != 2 {
		return 0, 0, 0, 0, nil, false
	}
	cc := data[0] & 0x0F
	ext := (data[0] >> 4) & 0x1
	pt = data[1] & 0x7F
	seq = binary.BigEndian.Uint16(data[2:4])
	ts = binary.BigEndian.Uint32(data[4:8])
	ssrc = binary.BigEndian.Uint32(data[8:12])
	off := RTPHeaderSize + int(cc)*4
	if ext != 0 && len(data) > off+4 {
		el := binary.BigEndian.Uint16(data[off+2 : off+4])
		off += 4 + int(el)*4
	}
	if off > len(data) {
		off = len(data)
	}
	return pt, seq, ts, ssrc, data[off:], true
}

// ParticipantRtpSession manages RTP recv/send for one conference participant.
type ParticipantRtpSession struct {
	ID, Host  string
	LocalPort int
	SSRC      uint32
	sock      *net.UDPConn
	running   bool
	peerAddr  *net.UDPAddr
	mu        sync.Mutex
	latest    []byte
	latestPT  byte
	sendSeq   uint16
	sendTS    uint32

	// RTCP state (RFC 3550 §6.4). rmu guards it independently of the
	// media mutex so the RTCP loop never contends with the mixer.
	rmu           sync.Mutex
	sendPackets   uint32
	sendOctets    uint32
	remoteSSRC    uint32
	baseSeq       uint32
	maxSeq        uint32 // extended (cycles<<16 | seq)
	cycles        uint32
	lastSeq       uint16
	seenSeq       bool
	recvPackets   uint32
	expectedPrior uint32
	receivedPrior uint32
	jitter        float64
	lastTransit   int64
	lastSRLSR     uint32    // middle-32 NTP of the last SR the peer sent us
	lastSRAt      time.Time // arrival of that SR (for DLSR)
	startAt       time.Time
	rtcpStop      chan struct{}
}

func NewParticipantRtp(id string, port int, host string) *ParticipantRtpSession {
	h := uint32(0)
	for _, c := range id {
		h = h*31 + uint32(c)
	}
	return &ParticipantRtpSession{ID: id, LocalPort: port, Host: host, SSRC: h}
}

func (p *ParticipantRtpSession) Start() error {
	var err error
	p.sock, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(p.Host), Port: p.LocalPort})
	if err != nil {
		return err
	}
	p.running = true
	p.startAt = time.Now()
	p.rtcpStop = make(chan struct{})
	go p.recv()
	go p.rtcpLoop()
	return nil
}
func (p *ParticipantRtpSession) Stop() {
	p.running = false
	if p.rtcpStop != nil {
		close(p.rtcpStop)
		p.rtcpStop = nil
	}
	if p.sock != nil {
		p.sock.Close()
	}
}
func (p *ParticipantRtpSession) recv() {
	buf := make([]byte, 4096)
	for p.running {
		p.sock.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, addr, err := p.sock.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		p.mu.Lock()
		if p.peerAddr == nil {
			p.peerAddr = addr
		}
		p.mu.Unlock()
		// RFC 5761 rtcp-mux: RTCP and RTP share the port.
		if isRTCP(buf[:n]) {
			if lsr := parseSRTimestamp(buf[:n]); lsr != 0 {
				p.rmu.Lock()
				p.lastSRLSR = lsr
				p.lastSRAt = time.Now()
				p.rmu.Unlock()
			}
			continue
		}
		pt, seq, ts, ssrc, payload, ok := ParseRTPHeader(buf[:n])
		if !ok {
			continue
		}
		p.updateRecv(seq, ts, ssrc, len(payload))
		if len(payload) > 0 {
			p.mu.Lock()
			p.latest = make([]byte, len(payload))
			copy(p.latest, payload)
			p.latestPT = pt
			p.mu.Unlock()
		}
	}
}

// updateRecv folds one received RTP packet into the reception stats
// (RFC 3550 §A.1 sequence tracking + §A.8 jitter estimator).
func (p *ParticipantRtpSession) updateRecv(seq uint16, rtpTS, ssrc uint32, plen int) {
	arrival := time.Since(p.startAt).Seconds() * SampleRate // RTP clock units
	p.rmu.Lock()
	defer p.rmu.Unlock()
	p.remoteSSRC = ssrc
	if !p.seenSeq {
		p.seenSeq = true
		p.baseSeq = uint32(seq)
		p.maxSeq = uint32(seq)
		p.lastSeq = seq
	} else {
		if seq < p.lastSeq && uint16(p.lastSeq-seq) < 0x8000 {
			// out-of-order/duplicate; ignore for max tracking
		} else if seq < p.lastSeq {
			p.cycles += 0x10000 // sequence wrapped
		}
		p.lastSeq = seq
		ext := p.cycles | uint32(seq)
		if ext > p.maxSeq {
			p.maxSeq = ext
		}
	}
	p.recvPackets++
	// Interarrival jitter (§A.8): D = (arrival - rtpTS) difference.
	transit := int64(arrival) - int64(rtpTS)
	if p.lastTransit != 0 {
		d := transit - p.lastTransit
		if d < 0 {
			d = -d
		}
		p.jitter += (float64(d) - p.jitter) / 16
	}
	p.lastTransit = transit
}

// reportBlock builds the reception report block describing this
// participant's uplink (RFC 3550 §6.4.1).
func (p *ParticipantRtpSession) reportBlock() (reportBlock, bool) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	if !p.seenSeq {
		return reportBlock{}, false
	}
	extMax := p.maxSeq
	expected := extMax - p.baseSeq + 1
	lost := expected - p.recvPackets
	// Fraction lost over the interval since the last report (§A.3).
	expectedInterval := expected - p.expectedPrior
	receivedInterval := p.recvPackets - p.receivedPrior
	p.expectedPrior = expected
	p.receivedPrior = p.recvPackets
	var fraction byte
	if expectedInterval > 0 && expectedInterval > receivedInterval {
		fraction = byte(((expectedInterval - receivedInterval) << 8) / expectedInterval)
	}
	var dlsr uint32
	if !p.lastSRAt.IsZero() {
		dlsr = uint32(time.Since(p.lastSRAt).Seconds() * 65536) // 1/65536 s units
	}
	return reportBlock{
		SSRC:           p.remoteSSRC,
		FractionLost:   fraction,
		CumulativeLost: lost & 0xffffff,
		ExtHighSeq:     extMax,
		Jitter:         uint32(p.jitter),
		LSR:            p.lastSRLSR,
		DLSR:           dlsr,
	}, true
}

// rtcpLoop emits an SR toward the participant every 5s (RFC 3550 §6.2
// interval, fixed here for the lab), carrying the reception report for
// their uplink.
func (p *ParticipantRtpSession) rtcpLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.rtcpStop:
			return
		case <-t.C:
			p.sendRTCP()
		}
	}
}

func (p *ParticipantRtpSession) sendRTCP() {
	p.mu.Lock()
	peer := p.peerAddr
	sock := p.sock
	p.mu.Unlock()
	if peer == nil || sock == nil {
		return
	}
	p.rmu.Lock()
	pkts, octets := p.sendPackets, p.sendOctets
	rtpTS := p.sendTS
	p.rmu.Unlock()
	var blocks []reportBlock
	if rb, ok := p.reportBlock(); ok {
		blocks = []reportBlock{rb}
	}
	sr := buildSenderReport(p.SSRC, ntpNow(time.Now()), rtpTS, pkts, octets, blocks)
	sock.WriteToUDP(sr, peer)
}
func (p *ParticipantRtpSession) GetLatest() ([]byte, byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.latest, p.latestPT
}
func (p *ParticipantRtpSession) SendRTP(payload []byte, pt byte) {
	p.mu.Lock()
	peer := p.peerAddr
	p.mu.Unlock()
	if peer == nil || p.sock == nil {
		return
	}
	pkt := BuildRTPPacket(pt, p.sendSeq, p.sendTS, p.SSRC, payload, false)
	p.sock.WriteToUDP(pkt, peer)
	p.sendSeq++
	p.sendTS += uint32(FrameSamples)
	p.rmu.Lock()
	p.sendPackets++
	p.sendOctets += uint32(len(payload))
	p.rmu.Unlock()
}

// AudioMixer mixes PCM from N participants.
type AudioMixer struct {
	ConfID string
	parts  map[string]*ParticipantRtpSession
	levels map[string]float64
	Active string
	OnSpkr func(string)
	run    bool
	mu     sync.Mutex
}

func NewAudioMixer(id string) *AudioMixer {
	return &AudioMixer{ConfID: id, parts: map[string]*ParticipantRtpSession{}, levels: map[string]float64{}}
}
func (m *AudioMixer) Add(pid string, r *ParticipantRtpSession) {
	m.mu.Lock()
	m.parts[pid] = r
	m.levels[pid] = 0
	m.mu.Unlock()
}
func (m *AudioMixer) Remove(pid string) {
	m.mu.Lock()
	delete(m.parts, pid)
	delete(m.levels, pid)
	m.mu.Unlock()
}
func (m *AudioMixer) Start() {
	m.run = true
	go m.loop()
	log.Infof("MRFP mixer started conf=%s", m.ConfID)
}
func (m *AudioMixer) Stop() { m.run = false }

func (m *AudioMixer) loop() {
	for m.run {
		t := time.Now()
		m.mu.Lock()
		if len(m.parts) < 2 {
			m.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			continue
		}
		frames := map[string][]int16{}
		for pid, r := range m.parts {
			pl, pt := r.GetLatest()
			frames[pid] = decode(pl, pt)
			m.levels[pid] = energy(frames[pid])
		}
		top, topE := "", float64(0)
		for pid, e := range m.levels {
			if e > topE {
				topE = e
				top = pid
			}
		}
		if topE > 100 && top != m.Active {
			m.Active = top
			if m.OnSpkr != nil {
				go m.OnSpkr(top)
			}
		}
		for pid, r := range m.parts {
			r.SendRTP(encode(mixEx(frames, pid)), PayloadTypeL16)
		}
		m.mu.Unlock()
		if d := 20*time.Millisecond - time.Since(t); d > 0 {
			time.Sleep(d)
		}
	}
}

func decode(pl []byte, pt byte) []int16 {
	if pt == PayloadTypeL16 && len(pl) >= FrameBytes {
		s := make([]int16, FrameSamples)
		for i := range s {
			s[i] = int16(binary.BigEndian.Uint16(pl[i*2:]))
		}
		return s
	}
	if len(pl) >= 4 {
		s := make([]int16, FrameSamples)
		r := float64(len(pl)) / float64(FrameSamples)
		for i := range s {
			idx := int(float64(i) * r)
			if idx < len(pl) {
				s[i] = int16((int(pl[idx]) - 128) * 256)
			}
		}
		return s
	}
	return make([]int16, FrameSamples)
}
func encode(s []int16) []byte {
	o := make([]byte, len(s)*2)
	for i, v := range s {
		binary.BigEndian.PutUint16(o[i*2:], uint16(v))
	}
	return o
}
func energy(s []int16) float64 {
	if len(s) == 0 {
		return 0
	}
	sq := float64(0)
	for _, v := range s {
		sq += float64(v) * float64(v)
	}
	return math.Sqrt(sq / float64(len(s)))
}
func mixEx(f map[string][]int16, ex string) []int16 {
	r := make([]int16, FrameSamples)
	for pid, pcm := range f {
		if pid == ex {
			continue
		}
		for i := 0; i < FrameSamples && i < len(pcm); i++ {
			v := int(r[i]) + int(pcm[i])
			if v > 32767 {
				v = 32767
			}
			if v < -32768 {
				v = -32768
			}
			r[i] = int16(v)
		}
	}
	return r
}

// VideoCompositor forwards active speaker's video.
type VideoCompositor struct {
	ConfID string
	parts  map[string]*ParticipantRtpSession
	active string
	run    bool
	mu     sync.Mutex
}

func NewVideoCompositor(id string) *VideoCompositor {
	return &VideoCompositor{ConfID: id, parts: map[string]*ParticipantRtpSession{}}
}
func (v *VideoCompositor) Add(pid string, r *ParticipantRtpSession) {
	v.mu.Lock()
	v.parts[pid] = r
	v.mu.Unlock()
}
func (v *VideoCompositor) Remove(pid string)    { v.mu.Lock(); delete(v.parts, pid); v.mu.Unlock() }
func (v *VideoCompositor) SetActive(pid string) { v.mu.Lock(); v.active = pid; v.mu.Unlock() }
func (v *VideoCompositor) Start()               { v.run = true; go v.fwd() }
func (v *VideoCompositor) Stop()                { v.run = false }
func (v *VideoCompositor) fwd() {
	for v.run {
		v.mu.Lock()
		if len(v.parts) < 2 || v.active == "" {
			v.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			continue
		}
		sp := v.parts[v.active]
		if sp == nil {
			v.mu.Unlock()
			time.Sleep(5 * time.Millisecond)
			continue
		}
		pl, pt := sp.GetLatest()
		if len(pl) > 0 {
			for pid, s := range v.parts {
				if pid != v.active {
					s.SendRTP(pl, pt)
				}
			}
		}
		v.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
}

// MixerSession per conference.
type MixerSession struct {
	ConfID string
	Audio  *AudioMixer
	Video  *VideoCompositor
	// pmu guards Parts (mutated by AddParticipant/RemoveParticipant,
	// read by ListSessions/Destroy). Lock order: MRFP.mu before pmu.
	pmu   sync.Mutex
	Parts map[string]map[string]*ParticipantRtpSession
}

// MRFP controller.
type MRFP struct {
	Host, AdvIP      string
	PortMin, PortMax int
	next             int
	sess             map[string]*MixerSession
	mu               sync.Mutex
}

func New(host string, pmin, pmax int) *MRFP {
	return &MRFP{Host: host, PortMin: pmin, PortMax: pmax, next: pmin, sess: map[string]*MixerSession{}, AdvIP: "127.0.0.1"}
}
func (m *MRFP) alloc() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.next
	if p%2 != 0 {
		p++
	}
	if p >= m.PortMax {
		p = m.PortMin
		if p%2 != 0 {
			p++
		}
	}
	m.next = p + 2
	return p
}
func (m *MRFP) Create(cid string) *MixerSession {
	m.mu.Lock()
	if s, ok := m.sess[cid]; ok {
		m.mu.Unlock()
		return s
	}
	ms := &MixerSession{ConfID: cid, Audio: NewAudioMixer(cid), Video: NewVideoCompositor(cid), Parts: map[string]map[string]*ParticipantRtpSession{}}
	ms.Audio.OnSpkr = ms.Video.SetActive
	ms.Audio.Start()
	ms.Video.Start()
	m.sess[cid] = ms
	m.mu.Unlock()
	return ms
}
func (m *MRFP) Destroy(cid string) {
	m.mu.Lock()
	ms, ok := m.sess[cid]
	delete(m.sess, cid)
	m.mu.Unlock()
	if ok {
		ms.Audio.Stop()
		ms.Video.Stop()
		ms.pmu.Lock()
		parts := ms.Parts
		ms.Parts = map[string]map[string]*ParticipantRtpSession{}
		ms.pmu.Unlock()
		for _, ps := range parts {
			for _, s := range ps {
				if s != nil {
					s.Stop()
				}
			}
		}
	}
}
func (m *MRFP) AddParticipant(cid, pid string, media []string) map[string]interface{} {
	ms := m.Create(cid)
	r := map[string]interface{}{"ip": m.AdvIP, "audio_port": nil, "video_port": nil}
	ap := m.alloc()
	ar := NewParticipantRtp(pid+"_audio", ap, m.Host)
	ar.Start()
	ms.Audio.Add(pid, ar)
	r["audio_port"] = ap
	ps := map[string]*ParticipantRtpSession{"audio": ar}
	for _, mt := range media {
		if mt == "video" {
			vp := m.alloc()
			vr := NewParticipantRtp(pid+"_video", vp, m.Host)
			vr.Start()
			ms.Video.Add(pid, vr)
			r["video_port"] = vp
			ps["video"] = vr
		}
	}
	ms.pmu.Lock()
	ms.Parts[pid] = ps
	ms.pmu.Unlock()
	return r
}
func (m *MRFP) RemoveParticipant(cid, pid string) {
	m.mu.Lock()
	ms := m.sess[cid]
	m.mu.Unlock()
	if ms == nil {
		return
	}
	ms.pmu.Lock()
	ps := ms.Parts[pid]
	delete(ms.Parts, pid)
	empty := len(ms.Parts) == 0
	ms.pmu.Unlock()
	for _, s := range ps {
		if s != nil {
			s.Stop()
		}
	}
	ms.Audio.Remove(pid)
	ms.Video.Remove(pid)
	if empty {
		m.Destroy(cid)
	}
}
func (m *MRFP) ListSessions() map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]interface{}{}
	for cid, ms := range m.sess {
		ms.pmu.Lock()
		pids := []string{}
		for p := range ms.Parts {
			pids = append(pids, p)
		}
		ms.pmu.Unlock()
		out[cid] = map[string]interface{}{"participants": pids, "active_speaker": ms.Audio.Active}
	}
	return out
}
