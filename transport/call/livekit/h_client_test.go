package livekit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/kulikov0/headless-client/webrtc"
	"github.com/kulikov0/headless-client/websocket"
	"github.com/stretchr/testify/require"
)

// hServer is a LiveKit server with a publisher and a subscriber connection, as WB Stream and
// Bitrix24 have. What comes on the publisher's data channel goes back on the subscriber's.
func hServer(t *testing.T) string {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/rtc" || request.URL.Query().Get("access_token") != "token" {
			http.Error(writer, "no", http.StatusForbidden)
			return
		}
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		socket, err := upgrader.Upgrade(writer, request, nil)
		if err != nil {
			return
		}
		defer socket.Close()
		var access sync.Mutex
		send := func(field uint64, message []byte) {
			w := pbWriter{}
			w.message(field, message)
			access.Lock()
			defer access.Unlock()
			_ = socket.WriteMessage(websocket.BinaryMessage, w.buf)
		}
		var settings webrtc.SettingEngine
		// a cookie request, which pion's server makes otherwise, fails the DTLS 1.3 handshake of
		// headless-client: it shuffles its extensions anew for the second hello
		settings.SetDTLSInsecureSkipHelloVerify(true)
		api := webrtc.NewAPI(webrtc.WithSettingEngine(settings))
		publisher, _ := api.NewPeerConnection(webrtc.Configuration{})
		subscriber, _ := api.NewPeerConnection(webrtc.Configuration{})
		defer publisher.Close()
		defer subscriber.Close()
		downlink, _ := subscriber.CreateDataChannel("_reliable", nil)
		publisher.OnDataChannel(func(uplink *webrtc.DataChannel) {
			uplink.OnMessage(func(message webrtc.DataChannelMessage) { _ = downlink.Send(message.Data) })
		})
		join := pbWriter{}
		join.bool(joinFieldSubscriberPrimary, true)
		send(signalRespJoin, join.buf)
		offer, _ := subscriber.CreateOffer(nil)
		gathered := webrtc.GatheringCompletePromise(subscriber)
		_ = subscriber.SetLocalDescription(offer)
		<-gathered
		send(signalRespOffer, encSessionDescription(sessionDescription{Type: "offer", SDP: subscriber.LocalDescription().SDP}))
		pending := map[int][]webrtc.ICECandidateInit{}
		connections := map[int]*webrtc.PeerConnection{TargetPublisher: publisher, TargetSubscriber: subscriber}
		add := func(target int) {
			if connections[target].RemoteDescription() == nil {
				return
			}
			for _, candidate := range pending[target] {
				_ = connections[target].AddICECandidate(candidate)
			}
			pending[target] = nil
		}
		for {
			_, data, err := socket.ReadMessage()
			if err != nil {
				return
			}
			r := pbReader{buf: data}
			field, wire, err := r.tag()
			if err != nil || wire != wireBytes {
				continue
			}
			inner, _ := r.bytes()
			switch field {
			case signalReqOffer:
				description, _ := decSessionDescription(inner)
				_ = publisher.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: description.SDP})
				answer, _ := publisher.CreateAnswer(nil)
				gathered := webrtc.GatheringCompletePromise(publisher)
				_ = publisher.SetLocalDescription(answer)
				<-gathered
				send(signalRespAnswer, encSessionDescription(sessionDescription{Type: "answer", SDP: publisher.LocalDescription().SDP}))
				add(TargetPublisher)
			case signalReqAnswer:
				description, _ := decSessionDescription(inner)
				_ = subscriber.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: description.SDP})
				add(TargetSubscriber)
			case signalReqTrickle:
				trickle, _ := decTrickle(inner)
				var candidate webrtc.ICECandidateInit
				if json.Unmarshal([]byte(trickle.CandidateInit), &candidate) == nil {
					pending[trickle.Target] = append(pending[trickle.Target], candidate)
					add(trickle.Target)
				}
			}
		}
	}))
	t.Cleanup(server.Close)
	return "ws" + strings.TrimPrefix(server.URL, "http")
}

// WB Stream and Bitrix24 stay with the two peer connections they had; one is for Blink only.
func TestH_TwoPeerConnections(t *testing.T) {
	client, err := NewClient(Config{ServerURL: hServer(t), Token: "token", Codec: ProtoCodec{}, Logger: logger.NOP(), Dialer: N.SystemDialer})
	require.NoError(t, err)
	received := make(chan []byte, 1)
	client.OnReady = func() {
		uplink, err := client.PubPC().CreateDataChannel("_reliable", nil)
		if err != nil {
			t.Error(err)
			return
		}
		uplink.OnOpen(func() {
			raw, err := uplink.Detach()
			if err == nil {
				wrapped := NewDataPacketWrapper(raw, DataPacketKindReliable)
				for range 100 { // the other channel may not be open yet
					_, _ = wrapped.Write([]byte("ping"))
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
		if err = client.Negotiate(); err != nil {
			t.Error(err)
		}
	}
	client.OnDataChannel = func(channel *webrtc.DataChannel) {
		channel.OnOpen(func() {
			raw, err := channel.Detach()
			if err != nil {
				t.Error(err)
				return
			}
			buffer := make([]byte, 100)
			n, err := NewDataPacketWrapper(raw, DataPacketKindReliable).Read(buffer)
			if err == nil {
				received <- buffer[:n]
			}
		})
	}
	require.NoError(t, client.Connect())
	ended := make(chan error, 1)
	go func() { ended <- client.ReadLoop() }()
	select {
	case data := <-received:
		require.Equal(t, "ping", string(data))
	case <-time.After(20 * time.Second):
		t.Fatal("nothing came back")
	}
	client.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the read loop goes on after Close")
	}
}

// The count of sections to receive comes from the server.
func TestH_MediaSectionsAreBounded(t *testing.T) {
	client, err := NewClient(Config{Codec: ProtoCodec{}, Logger: logger.NOP(), SinglePeerConnection: true})
	require.NoError(t, err)
	_, err = client.buildSinglePeerConnection()
	require.NoError(t, err)
	defer client.Close()
	client.addMediaSections(1<<40, -1)
	require.Len(t, client.publisher.GetTransceivers(), initialAudioSections+initialVideoSections+maxMediaSections)
}
