package blink

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kulikov0/headless-client/webrtc"
	"github.com/kulikov0/headless-client/websocket"
	"github.com/pion/rtp"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

// hBlink plays Blink as the code expects it to be: the account API behind http, and a LiveKit
// server that forwards each member's data and video to the others. It proves that the two sides
// of the tunnel work with each other over such a service, not that Blink is one.
type hBlink struct {
	t      *testing.T
	server *httptest.Server
	http   *http.Client

	access    sync.Mutex
	valid     string // the access token that is accepted
	refresh   string // the refresh token that is accepted, once
	issued    int
	refreshes int
	approved  bool // the login link was opened
	media     *hOutageConn
	mediaAPI  *webrtc.API
	members   []*hMember
	joined    int
	resumed   int
}

// hMember is a participant's side at the server.
type hMember struct {
	id       string
	pc       *webrtc.PeerConnection
	access   sync.Mutex
	socket   *websocket.Conn
	reliable *webrtc.DataChannel
	outgoing []*hForward
	incoming int
	answers  sync.Mutex
}

// hForward is a track to a member. Its packets come from one publisher after another, and are
// numbered on, as LiveKit does: the receiver drops what jumps back as a replay.
type hForward struct {
	access sync.Mutex
	track  *webrtc.TrackLocalStaticRTP
	source *webrtc.TrackRemote
	offset uint16
	last   uint16
}

func (f *hForward) write(source *webrtc.TrackRemote, packet rtp.Packet) {
	f.access.Lock()
	defer f.access.Unlock()
	if f.source != source {
		f.source, f.offset = source, f.last+1-packet.SequenceNumber
	}
	packet.SequenceNumber += f.offset
	f.last = packet.SequenceNumber
	_ = f.track.WriteRTP(&packet)
}

type hRoundTripper func(*http.Request) (*http.Response, error)

func (f hRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func newHBlink(t *testing.T) *hBlink {
	b := &hBlink{t: t, valid: "access-0", refresh: "refresh-0"}
	b.server = httptest.NewServer(http.HandlerFunc(b.serveSignal))
	b.http = &http.Client{Transport: hRoundTripper(b.api)}
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	b.media = &hOutageConn{PacketConn: socket}
	var engine webrtc.SettingEngine
	engine.SetICEUDPMux(webrtc.NewICEUDPMux(nil, b.media))
	engine.SetIncludeLoopbackCandidate(true)
	var codecs webrtc.MediaEngine
	require.NoError(t, codecs.RegisterDefaultCodecs())
	b.mediaAPI = webrtc.NewAPI(webrtc.WithSettingEngine(engine), webrtc.WithMediaEngine(&codecs))
	t.Cleanup(func() {
		b.kickAll()
		b.server.Close()
		_ = socket.Close()
	})
	return b
}

func (b *hBlink) issue() TokenPair {
	b.issued++
	b.valid, b.refresh = fmt.Sprintf("access-%d", b.issued), fmt.Sprintf("refresh-%d", b.issued)
	return TokenPair{Token: b.valid, TokenExpiresAt: time.Now().Add(24 * time.Hour).Unix(), RefreshToken: b.refresh}
}

func (b *hBlink) api(request *http.Request) (*http.Response, error) {
	b.access.Lock()
	defer b.access.Unlock()
	reply := func(status int, value any) (*http.Response, error) {
		content, _ := json.Marshal(value)
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(content)), Request: request}, nil
	}
	var body map[string]any
	if request.Body != nil {
		_ = json.NewDecoder(request.Body).Decode(&body)
	}
	if request.URL.Host != "pin.apiblink.ru" {
		return nil, fmt.Errorf("unexpected host %s", request.URL.Host)
	}
	path := strings.TrimPrefix(request.URL.Path, "/api")
	switch path {
	case "/login/webapp/token/request":
		return reply(200, LoginRequest{TTL: 600, WAT: "login-token"})
	case "/login/webapp/token":
		if request.URL.Query().Get("wat") != "login-token" || !b.approved {
			return reply(404, nil)
		}
		return reply(200, b.issue())
	case "/login/webapp/token/refresh":
		b.refreshes++
		if body["refresh_token"] != b.refresh {
			return reply(401, nil)
		}
		return reply(200, b.issue())
	}
	if request.Header.Get("Authorization") != "Bearer "+b.valid {
		return reply(401, map[string]string{"error": "unauthorized"})
	}
	switch path {
	case "/account/profile":
		return reply(200, map[string]int{"account_id": 7})
	case "/messenger/v2/group-chat/create":
		return reply(200, map[string]any{"data": map[string]int{"chat_id": 4242}})
	case "/messenger/v2/chats/invite/KEY/preview":
		return reply(200, map[string]any{"chat_id": 4242, "already_member": true})
	case "/messenger/v2/chats/invite/OTHER/preview":
		return reply(200, map[string]any{"chat_id": 4243, "already_member": false})
	case "/calls/connect":
		if body["chat_id"] != float64(4242) {
			return reply(403, nil)
		}
		return reply(200, CallConnection{CallID: "c", Token: "room", APIEndpoint: "ws" + strings.TrimPrefix(b.server.URL, "http")})
	}
	return reply(404, nil)
}

func hField(message []byte, number protowire.Number) ([]byte, uint64, bool) {
	for len(message) > 0 {
		num, typ, n := protowire.ConsumeTag(message)
		if n < 0 {
			return nil, 0, false
		}
		message = message[n:]
		if typ == protowire.BytesType {
			value, n := protowire.ConsumeBytes(message)
			if num == number {
				return value, 0, true
			}
			message = message[n:]
		} else {
			value, n := protowire.ConsumeVarint(message)
			if num == number {
				return nil, value, true
			}
			message = message[n:]
		}
	}
	return nil, 0, false
}

func hBytes(number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
}

func (b *hBlink) serveSignal(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if request.URL.Path != "/rtc/v1" || query.Get("access_token") != "room" {
		http.Error(writer, "no", http.StatusForbidden)
		return
	}
	wrapped, err := base64.URLEncoding.DecodeString(query.Get("join_request"))
	if err != nil {
		return
	}
	compressed, _, _ := hField(wrapped, 2)
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return
	}
	join, _ := io.ReadAll(reader)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	socket, err := upgrader.Upgrade(writer, request, nil)
	if err != nil {
		return
	}
	defer socket.Close()

	var member *hMember
	if _, reconnect, _ := hField(join, 7); reconnect == 1 {
		sid, _, _ := hField(join, 9)
		b.access.Lock()
		for _, candidate := range b.members {
			if candidate.id == string(sid) {
				member = candidate
			}
		}
		b.resumed++
		b.access.Unlock()
		if member == nil {
			_ = socket.WriteMessage(websocket.BinaryMessage, hBytes(8, nil))
			return
		}
		member.access.Lock()
		member.socket = socket
		member.access.Unlock()
		_ = member.send(hBytes(19, nil))
	} else {
		if member, err = b.addMember(socket); err != nil {
			return
		}
		participant := hBytes(1, []byte(member.id))
		_ = member.send(hBytes(1, hBytes(2, participant)))
		offer, _, _ := hField(join, 6)
		if member.answer(offer) != nil {
			return
		}
	}
	for {
		_, message, err := socket.ReadMessage()
		if err != nil {
			return
		}
		if offer, _, found := hField(message, 1); found {
			if member.answer(offer) != nil {
				return
			}
		} else if trickle, _, found := hField(message, 3); found {
			text, _, _ := hField(trickle, 1)
			var candidate webrtc.ICECandidateInit
			if json.Unmarshal(text, &candidate) == nil {
				_ = member.pc.AddICECandidate(candidate)
			}
		}
	}
}

func (b *hBlink) addMember(socket *websocket.Conn) (*hMember, error) {
	pc, err := b.mediaAPI.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		return nil, err
	}
	b.access.Lock()
	defer b.access.Unlock()
	b.joined++
	member := &hMember{id: fmt.Sprintf("PA_%d", b.joined), pc: pc, socket: socket}
	for range maxTracks {
		track, err := webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000})
		if err != nil {
			return nil, err
		}
		if _, err = pc.AddTrack(track); err != nil {
			return nil, err
		}
		member.outgoing = append(member.outgoing, &hForward{track: track})
	}
	pc.OnDataChannel(func(channel *webrtc.DataChannel) {
		if channel.Label() != "_reliable" {
			return
		}
		member.access.Lock()
		member.reliable = channel
		member.access.Unlock()
		channel.OnMessage(func(message webrtc.DataChannelMessage) {
			for _, other := range b.others(member) {
				other.access.Lock()
				target := other.reliable
				other.access.Unlock()
				if target != nil {
					_ = target.Send(message.Data)
				}
			}
		})
	})
	pc.OnTrack(func(track *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		member.access.Lock()
		slot := member.incoming % maxTracks
		member.incoming++
		member.access.Unlock()
		for {
			packet, _, err := track.ReadRTP()
			if err != nil {
				return
			}
			for _, other := range b.others(member) {
				other.outgoing[slot].write(track, *packet)
			}
		}
	})
	b.members = append(b.members, member)
	return member, nil
}

func (b *hBlink) others(member *hMember) []*hMember {
	b.access.Lock()
	defer b.access.Unlock()
	var others []*hMember
	for _, other := range b.members {
		if other != member && other.pc.ConnectionState() == webrtc.PeerConnectionStateConnected {
			others = append(others, other)
		}
	}
	return others
}

// kickAll ends the call for everyone, as the service does; cut only drops the signaling.
func (b *hBlink) kickAll() {
	b.access.Lock()
	members := b.members
	b.members = nil
	b.access.Unlock()
	for _, member := range members {
		_ = member.send(hBytes(8, nil))
		_ = member.pc.Close()
	}
	for _, member := range members {
		member.drop()
	}
}

func (b *hBlink) cut() {
	b.access.Lock()
	members := append([]*hMember(nil), b.members...)
	b.access.Unlock()
	for _, member := range members {
		member.drop()
	}
}

// hOutageConn is the server's media socket. While down it loses every packet, as without a network.
type hOutageConn struct {
	net.PacketConn
	down atomic.Bool
}

func (c *hOutageConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.down.Load() {
			return n, addr, err
		}
	}
}

func (c *hOutageConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.down.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (b *hBlink) count(value *int) int {
	b.access.Lock()
	defer b.access.Unlock()
	return *value
}

func (m *hMember) drop() {
	m.access.Lock()
	defer m.access.Unlock()
	_ = m.socket.Close()
}

func (m *hMember) send(message []byte) error {
	m.access.Lock()
	defer m.access.Unlock()
	return m.socket.WriteMessage(websocket.BinaryMessage, message)
}

func (m *hMember) answer(offer []byte) error {
	m.answers.Lock()
	defer m.answers.Unlock()
	_, offerID, _ := hField(offer, 3)
	sdp, _, _ := hField(offer, 2)
	if err := m.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: string(sdp)}); err != nil {
		return err
	}
	answer, err := m.pc.CreateAnswer(nil)
	if err != nil {
		return err
	}
	gathered := webrtc.GatheringCompletePromise(m.pc)
	if err = m.pc.SetLocalDescription(answer); err != nil {
		return err
	}
	<-gathered
	message := append(hBytes(1, []byte("answer")), hBytes(2, []byte(m.pc.LocalDescription().SDP))...)
	message = protowire.AppendVarint(protowire.AppendTag(message, 3, protowire.VarintType), offerID)
	return m.send(hBytes(2, message))
}

func TestH_FakeSpeaksProto(t *testing.T) {
	value, _, found := hField(append(hBytes(1, []byte("a")), hBytes(2, []byte("b"))...), 2)
	require.True(t, found)
	require.Equal(t, "b", string(value))
}
