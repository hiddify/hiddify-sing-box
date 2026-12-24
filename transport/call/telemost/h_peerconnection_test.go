package telemost

import (
	"testing"
	"time"

	"github.com/kulikov0/headless-client/webrtc"
	"github.com/pion/rtp"
	"github.com/stretchr/testify/require"
)

// Two of the peer connections of the call tunnel connect (ICE, DTLS with the browser's handshake)
// and carry both a data channel (SCTP) and a video track (SRTP): the build takes the pion modules
// under them in newer versions than the WebRTC fork was made with.
func TestH_PeerConnectionLoopback(t *testing.T) {
	offerer, err := NewPeerConnection(webrtc.Configuration{}, nil, nil)
	require.NoError(t, err)
	defer offerer.Close()
	answerer, err := NewPeerConnection(webrtc.Configuration{}, nil, nil)
	require.NoError(t, err)
	defer answerer.Close()

	track, err := webrtc.NewTrackLocalStaticRTP(webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8})
	require.NoError(t, err)
	_, err = offerer.AddTrack(track)
	require.NoError(t, err)
	channel, err := offerer.CreateDataChannel("h", nil)
	require.NoError(t, err)
	channel.OnOpen(func() { _ = channel.Send(make([]byte, 40000)) })
	echoed, played := make(chan int, 1), make(chan []byte, 1)
	channel.OnMessage(func(message webrtc.DataChannelMessage) { echoed <- len(message.Data) })
	answerer.OnDataChannel(func(remote *webrtc.DataChannel) {
		remote.OnMessage(func(message webrtc.DataChannelMessage) { _ = remote.Send(message.Data) })
	})
	answerer.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		packet, _, err := remote.ReadRTP()
		if err == nil {
			played <- packet.Payload
		}
	})

	offer, err := offerer.CreateOffer(nil)
	require.NoError(t, err)
	gathered := webrtc.GatheringCompletePromise(offerer)
	require.NoError(t, offerer.SetLocalDescription(offer))
	<-gathered
	require.NoError(t, answerer.SetRemoteDescription(*offerer.LocalDescription()))
	answer, err := answerer.CreateAnswer(nil)
	require.NoError(t, err)
	gathered = webrtc.GatheringCompletePromise(answerer)
	require.NoError(t, answerer.SetLocalDescription(answer))
	<-gathered
	require.NoError(t, offerer.SetRemoteDescription(*answerer.LocalDescription()))

	select {
	case size := <-echoed:
		require.Equal(t, 40000, size)
	case <-time.After(20 * time.Second):
		t.Fatal("the data channel carried nothing")
	}
	packet := &rtp.Packet{Header: rtp.Header{Version: 2}, Payload: []byte{0x90, 0x90, 1, 2, 3}}
	deadline := time.After(10 * time.Second)
	for {
		packet.SequenceNumber++
		err = track.WriteRTP(packet)
		require.NoError(t, err)
		select {
		case payload := <-played:
			require.Equal(t, packet.Payload, payload)
			return
		case <-deadline:
			t.Fatal("the track carried nothing")
		case <-time.After(20 * time.Millisecond):
		}
	}
}
