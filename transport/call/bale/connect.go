package bale

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/livekit"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// newMeet gets a meet token and connects the meet WebSocket. A Bale session is
// optional: guests get a token from https://meet.bale.ai/token with no login,
// and when a session exists its JWT rides along as request metadata.
func newMeet(ctx context.Context, sessionStr, cookieStr string, dialer N.Dialer, log logger.ContextLogger) (*wsMeet, error) {
	jwt := ""
	if strings.TrimSpace(sessionStr) != "" {
		if sess, err := ParseSession(sessionStr); err == nil {
			jwt = sess.JWT
		}
	} else if cookieStr != "" {
		if v := commonCookieValue(cookieStr, "bale_session"); v != "" {
			if sess, err := ParseSession(v); err == nil {
				jwt = sess.JWT
			}
		} else if v := commonCookieValue(cookieStr, "token_bale"); v != "" {
			jwt = v
		}
	}
	meetToken, err := FetchMeetToken(ctx, dialer, "")
	if err != nil {
		return nil, err
	}
	return dialMeet(ctx, meetToken, dialer, log, jwt)
}

func commonCookieValue(cookieHeader, name string) string {
	for _, part := range strings.Split(cookieHeader, ";") {
		part = strings.TrimSpace(part)
		if got, val, ok := strings.Cut(part, "="); ok && strings.TrimSpace(got) == name {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// ConnectCreator authenticates on Bale, creates or resolves a public call link,
// joins its LiveKit room, and forwards incoming peer tunnels to accept.
func ConnectCreator(
	ctx context.Context,
	sessionStr, cookieStr, joinLink, mode string,
	readBuf int,
	dialer N.Dialer,
	dnsRouter adapter.DNSRouter,
	accept tunnel.AcceptHandlers,
	log logger.ContextLogger,
) (func(), string, error) {
	if mode == "" {
		mode = TunnelModeDC
	}
	if mode != TunnelModeDC && mode != TunnelModeVideo {
		return nil, "", fmt.Errorf("bale: unknown mode %s, use dc or video", mode)
	}
	if readBuf <= 0 {
		readBuf = 32768
	}

	meet, err := newMeet(ctx, sessionStr, cookieStr, dialer, log)
	if err != nil {
		return nil, "", err
	}
	sessionCode := ParseMeetSession(joinLink)
	var gc *GroupCallInfo
	if sessionCode == "" {
		gc, err = GenerateCallLink(ctx, meet, "Hiddify")
		if err != nil {
			meet.Close()
			return nil, "", err
		}
		if gc.Link != "" {
			sessionCode = ParseMeetSession(gc.Link)
		}
	} else {
		gc, err = GetCallLinkDetails(ctx, meet, sessionCode)
		if err != nil {
			meet.Close()
			return nil, "", err
		}
	}
	if gc.URL == "" || gc.Token == "" {
		gc, err = JoinGroupCall(ctx, meet, gc.ID, "Creator")
		if err != nil {
			meet.Close()
			return nil, "", err
		}
	}
	if gc.URL == "" || gc.Token == "" {
		meet.Close()
		return nil, "", fmt.Errorf("bale: call %d returned no LiveKit url/token", gc.ID)
	}

	linkOut := gc.Link
	if linkOut == "" {
		linkOut = MeetLink(sessionCode)
	}
	secretSrc := sessionCode
	if secretSrc == "" {
		secretSrc = fmt.Sprintf("%d", gc.ID)
	}
	obf, err := tunnel.NewTunnelObfuscator(tunnel.DeriveSecretFromJoinLink(secretSrc))
	if err != nil {
		meet.Close()
		return nil, "", fmt.Errorf("bale: obfuscator init: %w", err)
	}

	var relay atomic.Pointer[tunnel.RelayBridge]
	startLK := func(url, token string) (*livekit.TunnelSession, <-chan tunnel.DataTunnel) {
		tunCh := make(chan tunnel.DataTunnel, 1)
		lk := livekit.NewTunnelSession(livekit.TunnelSessionConfig{
			ServerURL:  url,
			RoomToken:  token,
			Origin:     Origin,
			TunnelMode: mode,
			Obfuscator: obf,
			Logger:     log,
			Dialer:     dialer,
			DNSRouter:  dnsRouter,
			ReadBuf:    readBuf,
		})
		lk.OnConnected = func(tun tunnel.DataTunnel) {
			select {
			case tunCh <- tun:
			default:
			}
		}
		lk.OnPeerRestart = func() {
			if active := relay.Load(); active != nil {
				active.Reset()
			}
		}
		return lk, tunCh
	}

	lkSess, tunCh := startLK(gc.URL, gc.Token)
	if err := lkSess.Start(); err != nil {
		_ = LeaveGroupCall(context.Background(), meet, gc.ID, true)
		meet.Close()
		return nil, "", fmt.Errorf("bale: livekit start: %w", err)
	}

	sessionCtx, cancel := context.WithCancel(context.Background())
	go creatorLoop(sessionCtx, &relay, accept, meet, gc.ID, lkSess, tunCh, startLK, log)

	leave := func() {
		cancel()
		leaveCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = LeaveGroupCall(leaveCtx, meet, gc.ID, true)
		meet.Close()
	}
	return leave, linkOut, nil
}

// ConnectJoiner joins a Bale call link as a guest (no Bale account needed) and
// connects over LiveKit.
func ConnectJoiner(
	ctx context.Context,
	sessionStr, cookieStr, joinLink, mode string,
	readBuf int,
	dialer N.Dialer,
	dnsRouter adapter.DNSRouter,
	log logger.ContextLogger,
) (*tunnel.RelayBridge, func(), error) {
	if mode == "" {
		mode = TunnelModeDC
	}
	if mode != TunnelModeDC && mode != TunnelModeVideo {
		return nil, nil, fmt.Errorf("bale: unknown mode %s, use dc or video", mode)
	}
	sessionCode := ParseMeetSession(joinLink)
	if sessionCode == "" {
		return nil, nil, fmt.Errorf("bale: join_link has no session code")
	}
	if readBuf <= 0 {
		readBuf = 32768
	}

	meet, err := newMeet(ctx, sessionStr, cookieStr, dialer, log)
	if err != nil {
		return nil, nil, err
	}
	gc, err := GetCallLinkDetails(ctx, meet, sessionCode)
	if err != nil {
		meet.Close()
		return nil, nil, err
	}
	if gc.URL == "" || gc.Token == "" {
		gc, err = JoinGroupCall(ctx, meet, gc.ID, "Joiner")
		if err != nil {
			meet.Close()
			return nil, nil, err
		}
	}
	if gc.URL == "" || gc.Token == "" {
		meet.Close()
		return nil, nil, fmt.Errorf("bale: call %d returned no LiveKit url/token", gc.ID)
	}

	obf, err := tunnel.NewTunnelObfuscator(tunnel.DeriveSecretFromJoinLink(sessionCode))
	if err != nil {
		meet.Close()
		return nil, nil, fmt.Errorf("bale: obfuscator init: %w", err)
	}

	lk := livekit.NewTunnelSession(livekit.TunnelSessionConfig{
		ServerURL:  gc.URL,
		RoomToken:  gc.Token,
		Origin:     Origin,
		TunnelMode: mode,
		Obfuscator: obf,
		Logger:     log,
		Dialer:     dialer,
		DNSRouter:  dnsRouter,
		ReadBuf:    readBuf,
		IsJoiner:   true,
	})
	tunCh := make(chan tunnel.DataTunnel, 1)
	lk.OnConnected = func(tun tunnel.DataTunnel) {
		select {
		case tunCh <- tun:
		default:
		}
	}
	if err := lk.Start(); err != nil {
		lk.Close()
		meet.Close()
		return nil, nil, fmt.Errorf("bale: livekit start: %w", err)
	}

	leave := func() {
		lk.Close()
		leaveCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = LeaveGroupCall(leaveCtx, meet, gc.ID, false)
		meet.Close()
	}

	select {
	case tun := <-tunCh:
		rb := tunnel.NewJoinerBridge(tun, log)
		rb.SetOnConfigAck(lk.MarkConfigAcked)
		rb.MarkReady()
		return rb, leave, nil
	case <-lk.Done():
		leave()
		return nil, nil, fmt.Errorf("bale: livekit session ended before tunnel came up")
	case <-ctx.Done():
		leave()
		return nil, nil, ctx.Err()
	}
}

func creatorLoop(
	ctx context.Context,
	relay *atomic.Pointer[tunnel.RelayBridge],
	accept tunnel.AcceptHandlers,
	meet *wsMeet,
	callID int64,
	current *livekit.TunnelSession,
	tunCh <-chan tunnel.DataTunnel,
	startLK func(url, token string) (*livekit.TunnelSession, <-chan tunnel.DataTunnel),
	log logger.ContextLogger,
) {
	defer func() {
		current.Close()
		if active := relay.Load(); active != nil {
			active.Close()
		}
	}()
	for {
		select {
		case tun := <-tunCh:
			if active := relay.Load(); active != nil {
				active.SwapTunnel(tun)
				log.Info("bale: creator tunnel reconnected")
			} else {
				rb := tunnel.NewCreatorBridge(tun, accept, log)
				rb.MarkReady()
				relay.Store(rb)
			}
			select {
			case <-current.Done():
			case <-ctx.Done():
				return
			}
		case <-current.Done():
		case <-ctx.Done():
			return
		}
		current.Close()
		log.Debug("bale: livekit session ended, rejoining")
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			rejoinCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			gc, err := JoinGroupCall(rejoinCtx, meet, callID, "Creator")
			cancel()
			if err != nil || gc.URL == "" || gc.Token == "" {
				log.Warn(fmt.Sprintf("bale: rejoin call failed: %v, retrying", err))
				continue
			}
			nextSess, nextTunCh := startLK(gc.URL, gc.Token)
			if err := nextSess.Start(); err != nil {
				nextSess.Close()
				log.Warn(fmt.Sprintf("bale: rejoin livekit start failed: %v, retrying", err))
				continue
			}
			current, tunCh = nextSess, nextTunCh
			break
		}
	}
}
