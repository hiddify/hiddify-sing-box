package livekit

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing-box/transport/call/tunnel/rtc"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	headless "github.com/kulikov0/headless-client"
	"github.com/kulikov0/headless-client/webrtc"
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
)

const (
	TunnelModeDC    = "dc"
	TunnelModeVideo = "video"
)

// TunnelSessionConfig configures a LiveKit-backed call tunnel session shared by
// messenger platforms whose calls run over LiveKit (such as Soroush Plus and Bale).
type TunnelSessionConfig struct {
	ServerURL   string
	RoomToken   string
	Origin      string
	TunnelMode  string
	Obfuscator  *tunnel.TunnelObfuscator
	Logger      logger.ContextLogger
	Dialer      N.Dialer
	DNSRouter   adapter.DNSRouter
	ReadBuf     int
	VP8FPS      int
	VP8Batch    int
	IsJoiner    bool
	Reliable    bool
	ScreenShare bool
}

// TunnelSession runs a LiveKit peer connection pair and exposes the resulting
// DataChannel or VP8 video tunnel as a tunnel.DataTunnel.
type TunnelSession struct {
	cfg TunnelSessionConfig

	lk                 *Client
	sampleTracks       []*webrtc.TrackLocalStaticSample
	sampleTransceivers []*webrtc.RTPTransceiver

	pubReliableDC      *webrtc.DataChannel
	pubReliableDCReady bool
	subReliableDC      *webrtc.DataChannel

	vp8tun    *rtc.MultiTrackTunnel
	kcptun    *rtc.MultiTrackKCPTunnel
	dctun     *rtc.DCTunnel
	dcStarted bool
	mu        sync.Mutex
	tunFired  bool
	done      chan struct{}
	closeOnce sync.Once

	configAcked     chan struct{}
	configAckedOnce sync.Once

	OnConnected   func(tunnel.DataTunnel)
	OnPeerRestart func()
}

// NewTunnelSession constructs a LiveKit TunnelSession ready to be started.
func NewTunnelSession(cfg TunnelSessionConfig) *TunnelSession {
	if cfg.TunnelMode == "" {
		cfg.TunnelMode = TunnelModeDC
	}
	if cfg.VP8FPS <= 0 {
		cfg.VP8FPS = 30
	}
	if cfg.VP8Batch <= 0 {
		cfg.VP8Batch = 2
	}
	if cfg.ReadBuf <= 0 {
		cfg.ReadBuf = common.DCBufSize
	}
	return &TunnelSession{
		cfg:         cfg,
		done:        make(chan struct{}),
		configAcked: make(chan struct{}),
	}
}

// MarkConfigAcked stops VP8 config ping-pong once the peer acknowledges.
func (s *TunnelSession) MarkConfigAcked() {
	s.configAckedOnce.Do(func() {
		close(s.configAcked)
	})
}

// Done closes when the underlying LiveKit signaling loop exits.
func (s *TunnelSession) Done() <-chan struct{} { return s.done }

// Start connects to the LiveKit signaling WebSocket and starts the media/data loops.
func (s *TunnelSession) Start() error {
	var netDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	if s.cfg.Dialer != nil {
		netDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.cfg.Dialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}
	}
	lk, err := NewClient(Config{
		ServerURL:      s.cfg.ServerURL,
		Token:          s.cfg.RoomToken,
		Origin:         s.cfg.Origin,
		UserAgent:      headless.ChromeWindows.UserAgent(),
		Codec:          ProtoCodec{},
		Logger:         s.cfg.Logger,
		NetDialContext: netDialContext,
		DNSRouter:      s.cfg.DNSRouter,
		Dialer:         s.cfg.Dialer,
	})
	if err != nil {
		return err
	}
	s.lk = lk
	s.lk.OnReady = s.onLKReady
	s.lk.OnTrack = s.onRemoteTrack
	s.lk.OnDataChannel = s.onRemoteDataChannel
	s.lk.OnPubConnected = s.startVideoTunnel

	if err := s.lk.Connect(); err != nil {
		return err
	}
	go s.lk.PingLoop()
	go func() {
		if err := s.lk.ReadLoop(); err != nil {
			s.cfg.Logger.Debug(fmt.Sprintf("[lk] read loop ended: %v", err))
		}
		s.stopTunnels()
		s.closeOnce.Do(func() { close(s.done) })
	}()
	return nil
}

// Close closes the LiveKit client and stops active tunnels.
func (s *TunnelSession) Close() {
	if s.lk != nil {
		s.lk.Close()
	}
	s.stopTunnels()
}

func (s *TunnelSession) stopTunnels() {
	s.mu.Lock()
	vp8 := s.vp8tun
	kcptun := s.kcptun
	s.mu.Unlock()
	if kcptun != nil {
		kcptun.Stop()
	}
	if vp8 != nil {
		vp8.Stop()
	}
}

func (s *TunnelSession) onLKReady() {
	pubPC := s.lk.PubPC()
	if pubPC == nil {
		return
	}
	trackCam, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
	)
	if err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] create local cam track: %v", err))
		return
	}
	tracks := []*webrtc.TrackLocalStaticSample{trackCam}
	if s.cfg.ScreenShare {
		trackScreen, err := webrtc.NewTrackLocalStaticSample(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
		)
		if err != nil {
			s.cfg.Logger.Error(fmt.Sprintf("[lk] create local screen track: %v", err))
			return
		}
		tracks = append(tracks, trackScreen)
	}
	transceivers := make([]*webrtc.RTPTransceiver, 0, len(tracks))
	for _, t := range tracks {
		trx, err := pubPC.AddTransceiverFromTrack(t,
			webrtc.RTPTransceiverInit{Direction: webrtc.RTPTransceiverDirectionSendonly})
		if err != nil {
			s.cfg.Logger.Error(fmt.Sprintf("[lk] add transceiver: %v", err))
			return
		}
		transceivers = append(transceivers, trx)
		go rtc.DrainSenderRTCP(trx.Sender())
	}
	s.mu.Lock()
	s.sampleTracks = tracks
	s.sampleTransceivers = transceivers
	s.mu.Unlock()

	ordered := true
	dc, err := pubPC.CreateDataChannel("_reliable", &webrtc.DataChannelInit{
		Ordered: &ordered,
	})
	if err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] create reliable DC: %v", err))
		return
	}
	s.mu.Lock()
	s.pubReliableDC = dc
	s.mu.Unlock()
	dc.OnOpen(func() {
		s.cfg.Logger.Debug("[lk] reliable DC open")
		s.mu.Lock()
		s.pubReliableDCReady = true
		s.mu.Unlock()
		s.maybeStartDCTunnel()
	})
	for i, t := range tracks {
		source := TrackSourceCamera
		if i > 0 {
			source = TrackSourceScreenShare
		}
		if err := s.lk.SendAddTrack(t.ID(), "videochannel", TrackTypeVideo, source, 1280, 720); err != nil {
			s.cfg.Logger.Error(fmt.Sprintf("[lk] send add-track: %v", err))
			return
		}
	}
	offer, err := pubPC.CreateOffer(nil)
	if err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] create offer: %v", err))
		return
	}
	if err := pubPC.SetLocalDescription(offer); err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] set local offer: %v", err))
		return
	}
	if err := s.lk.SendOffer(offer.SDP); err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] send offer: %v", err))
	}
}

func (s *TunnelSession) startVideoTunnel() {
	s.mu.Lock()
	if s.vp8tun != nil || len(s.sampleTracks) == 0 {
		s.mu.Unlock()
		return
	}
	subs := make([]*rtc.VP8DataTunnel, 0, len(s.sampleTracks))
	for _, t := range s.sampleTracks {
		subs = append(subs, rtc.NewVP8DataTunnelWithQueue(t, s.cfg.Obfuscator, s.cfg.Logger, rtc.KCPCarrierQueueDepth))
	}
	s.vp8tun = rtc.NewMultiTrackTunnel(subs)
	s.vp8tun.SetOnPeerRestart(func() {
		if s.OnPeerRestart != nil {
			s.OnPeerRestart()
		}
	})
	s.vp8tun.Start(s.cfg.VP8FPS, s.cfg.VP8Batch)
	tun := s.vp8tun
	s.mu.Unlock()

	var active tunnel.DataTunnel = tun
	if s.cfg.TunnelMode == TunnelModeVideo && s.cfg.Reliable {
		wrapped := rtc.NewMultiTrackKCPTunnel(tun, s.cfg.Logger)
		s.mu.Lock()
		s.kcptun = wrapped
		s.mu.Unlock()
		active = wrapped
	}
	if s.cfg.IsJoiner && s.cfg.TunnelMode == TunnelModeVideo {
		go tunnel.SendVP8ConfigUntilAcked(s.configAcked, nil, s.done, active,
			s.cfg.VP8FPS, s.cfg.VP8Batch, len(subs), s.cfg.Logger, "[lk]")
	}
	if s.cfg.TunnelMode == TunnelModeVideo {
		s.fireOnConnected(active)
	}
}

func (s *TunnelSession) maybeStartDCTunnel() {
	s.mu.Lock()
	pubDC := s.pubReliableDC
	subDC := s.subReliableDC
	pubReady := s.pubReliableDCReady
	s.mu.Unlock()
	if pubDC == nil || subDC == nil || !pubReady || subDC.ReadyState() != webrtc.DataChannelStateOpen {
		// Hiddify: trace why the DC tunnel did not start
		var subState webrtc.DataChannelState
		if subDC != nil {
			subState = subDC.ReadyState()
		}
		s.cfg.Logger.Debug(fmt.Sprintf("[lk] DC tunnel not ready: pubDC=%v subDC=%v pubReady=%v subState=%v", pubDC != nil, subDC != nil, pubReady, subState))
		return
	}
	s.mu.Lock()
	if s.dcStarted {
		s.mu.Unlock()
		return
	}
	s.dcStarted = true
	s.mu.Unlock()

	subRaw, err := subDC.Detach()
	if err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] detach sub DC: %v", err))
		return
	}
	pubRaw, err := pubDC.Detach()
	if err != nil {
		s.cfg.Logger.Error(fmt.Sprintf("[lk] detach pub DC: %v", err))
		return
	}
	readWrapped := NewDataPacketWrapperWithIdentity(subRaw, DataPacketKindReliable, s.lk.Join().ParticipantID)
	writeWrapped := NewDataPacketWrapperWithIdentity(pubRaw, DataPacketKindReliable, s.lk.Join().ParticipantID)
	dctun := rtc.NewChunkedDCTunnelFromRaw(readWrapped, writeWrapped, s.cfg.Obfuscator, s.cfg.ReadBuf, s.cfg.Logger)
	s.mu.Lock()
	s.dctun = dctun
	s.mu.Unlock()
	s.cfg.Logger.Info("[lk] DC tunnel started") // Hiddify: trace
	if s.cfg.TunnelMode == TunnelModeDC {
		s.fireOnConnected(dctun)
	}
}

func (s *TunnelSession) fireOnConnected(tun tunnel.DataTunnel) {
	s.mu.Lock()
	if s.tunFired {
		s.mu.Unlock()
		return
	}
	s.tunFired = true
	s.mu.Unlock()
	if s.OnConnected != nil {
		s.OnConnected(tun)
	}
}

func (s *TunnelSession) onRemoteTrack(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
	if track.Codec().MimeType != webrtc.MimeTypeVP8 {
		go rtc.DrainTrack(track)
		return
	}
	go s.readVP8Track(track)
}

func (s *TunnelSession) readVP8Track(track *webrtc.TrackRemote) {
	var vp8Pkt codecs.VP8Packet
	var pkt rtp.Packet
	var frameBuf []byte
	var lastSeq uint16
	var haveLastSeq bool
	frameValid := false
	buf := make([]byte, common.RTPBufSize)
	for {
		n, _, err := track.Read(buf)
		if err != nil {
			return
		}
		if pkt.Unmarshal(buf[:n]) != nil {
			continue
		}
		if haveLastSeq && pkt.SequenceNumber != lastSeq+1 {
			frameValid = false
			frameBuf = frameBuf[:0]
		}
		lastSeq = pkt.SequenceNumber
		haveLastSeq = true
		vp8Payload, err := vp8Pkt.Unmarshal(pkt.Payload)
		if err != nil {
			frameValid = false
			frameBuf = frameBuf[:0]
			continue
		}
		if vp8Pkt.S == 1 {
			frameBuf = frameBuf[:0]
			frameValid = true
		}
		if !frameValid {
			continue
		}
		frameBuf = append(frameBuf, vp8Payload...)
		if !pkt.Marker {
			continue
		}
		s.mu.Lock()
		tun := s.vp8tun
		s.mu.Unlock()
		if tun != nil {
			tun.HandleFrame(frameBuf)
		}
		frameBuf = frameBuf[:0]
		frameValid = false
	}
}

func (s *TunnelSession) onRemoteDataChannel(dc *webrtc.DataChannel) {
	if dc.Label() != "_reliable" {
		return
	}
	s.mu.Lock()
	s.subReliableDC = dc
	s.mu.Unlock()
	dc.OnOpen(func() {
		s.maybeStartDCTunnel()
	})
	// Hiddify: the channel can already be open when the signal hands it over;
	// OnOpen never fires then and the DC tunnel would never start.
	if dc.ReadyState() == webrtc.DataChannelStateOpen {
		go s.maybeStartDCTunnel()
	}
}
