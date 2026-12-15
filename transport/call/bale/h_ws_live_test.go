package bale

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

// A live probe of the meet WebSocket: guest token, handshake, link details and
// join. Run with BALE_LIVE=<join_link> go test -tags with_call -run TestLiveMeetWS .
func TestLiveMeetWS(t *testing.T) {
	link := os.Getenv("BALE_LIVE")
	if link == "" {
		t.Skip("BALE_LIVE not set; skipping live meet test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	token, err := FetchMeetToken(ctx, nil, "")
	require.NoError(t, err)
	t.Logf("guest token: %d bytes", len(token))

	meet, err := dialMeet(ctx, token, nil, logger.NOP(), "")
	require.NoError(t, err)
	defer meet.Close()
	t.Log("handshake ok")

	code := ParseMeetSession(link)
	require.NotEmpty(t, code, "no session code in BALE_LIVE")

	gc, err := GetCallLinkDetails(ctx, meet, code)
	require.NoError(t, err)
	t.Logf("GetCallLinkDetails: id=%d room=%q url=%q link=%q public=%v", gc.ID, gc.Room, gc.URL, gc.Link, gc.IsPublic)

	if gc.URL == "" || gc.Token == "" {
		gc, err = JoinGroupCall(ctx, meet, gc.ID, "Probe")
		require.NoError(t, err)
		t.Logf("JoinGroupCall: id=%d url=%q token=%d bytes", gc.ID, gc.URL, len(gc.Token))
	}
	require.NotEmpty(t, gc.URL, "no LiveKit url")
	require.NotEmpty(t, gc.Token, "no LiveKit token")

	if os.Getenv("BALE_LIVE_CREATE") != "" {
		session := os.Getenv("BALE_SESSION")
		var meet2 *wsMeet
		var err2 error
		if session != "" {
			// an authenticated creator: the Bale JWT rides along as request metadata
			token2, terr := FetchMeetToken(ctx, nil, "")
			require.NoError(t, terr)
			sess, perr := ParseSession(session)
			require.NoError(t, perr)
			meet2, err2 = dialMeet(ctx, token2, nil, logger.NOP(), sess.JWT)
			require.NoError(t, err2)
			defer meet2.Close()
		} else {
			meet2 = meet
		}
		newGC, err := GenerateCallLink(ctx, meet2, "Hiddify")
		if err != nil {
			t.Logf("GenerateCallLink failed: %v", err)
		} else {
			t.Logf("GenerateCallLink: id=%d link=%q livekit_url=%q token=%d bytes", newGC.ID, newGC.Link, newGC.URL, len(newGC.Token))
		}
	}
}
