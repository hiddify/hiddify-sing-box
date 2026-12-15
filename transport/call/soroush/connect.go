package soroush

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/livekit"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// ConnectCreator authenticates on Soroush Plus, creates or resolves a conference call,
// joins its LiveKit room, and routes incoming peer tunnels to accept.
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
		return nil, "", fmt.Errorf("soroush: unknown mode %s, use dc or video", mode)
	}
	sessData, err := ResolveSession(sessionStr, cookieStr)
	if err != nil {
		return nil, "", err
	}
	if readBuf <= 0 {
		readBuf = 32768
	}

	mt, err := dialMTProto(ctx, sessData.DCID, sessData.AuthKey, sessData.Salt, dialer, log)
	if err != nil {
		return nil, "", err
	}

	slug := ParseMeetSlug(joinLink)
	if slug == "" {
		slug, err = CreateConference(ctx, mt, "Hiddify")
		if err != nil {
			mt.Close()
			return nil, "", err
		}
	}
	conf, err := ResolveConference(ctx, mt, slug)
	if err != nil {
		mt.Close()
		return nil, "", err
	}
	creds, err := JoinConference(ctx, mt, conf)
	if err != nil {
		mt.Close()
		return nil, "", err
	}

	obf, err := tunnel.NewTunnelObfuscator(tunnel.DeriveSecretFromJoinLink(slug))
	if err != nil {
		mt.Close()
		return nil, "", fmt.Errorf("soroush: obfuscator init: %w", err)
	}

	var relay atomic.Pointer[tunnel.RelayBridge]
	startLK := func(lkCreds *LiveKitCredentials) (*livekit.TunnelSession, <-chan tunnel.DataTunnel) {
		tunCh := make(chan tunnel.DataTunnel, 1)
		lk := livekit.NewTunnelSession(livekit.TunnelSessionConfig{
			ServerURL:  lkCreds.ServerURL,
			RoomToken:  lkCreds.Token,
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

	lkSess, tunCh := startLK(creds)
	if err := lkSess.Start(); err != nil {
		_ = LeaveConference(context.Background(), mt, conf.ID, conf.AccessHash)
		mt.Close()
		return nil, "", fmt.Errorf("soroush: livekit start: %w", err)
	}

	sessionCtx, cancel := context.WithCancel(context.Background())
	go creatorLoop(sessionCtx, &relay, accept, mt, conf, sessData, mode, readBuf, dialer, dnsRouter, obf, lkSess, tunCh, startLK, log)

	leave := func() {
		cancel()
		leaveCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = LeaveConference(leaveCtx, mt, conf.ID, conf.AccessHash)
		mt.Close()
	}
	return leave, MeetLink(slug), nil
}

// ConnectJoiner authenticates on Soroush Plus, resolves and joins the conference call,
// and returns the LiveKit-backed RelayBridge for outbound traffic.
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
		return nil, nil, fmt.Errorf("soroush: unknown mode %s, use dc or video", mode)
	}
	slug := ParseMeetSlug(joinLink)
	if slug == "" {
		return nil, nil, fmt.Errorf("soroush: join_link has no conference slug")
	}
	sessData, err := ResolveSession(sessionStr, cookieStr)
	if err != nil {
		return nil, nil, err
	}
	if readBuf <= 0 {
		readBuf = 32768
	}

	mt, err := dialMTProto(ctx, sessData.DCID, sessData.AuthKey, sessData.Salt, dialer, log)
	if err != nil {
		return nil, nil, err
	}
	conf, err := ResolveConference(ctx, mt, slug)
	if err != nil {
		mt.Close()
		return nil, nil, err
	}
	creds, err := JoinConference(ctx, mt, conf)
	if err != nil {
		mt.Close()
		return nil, nil, err
	}

	obf, err := tunnel.NewTunnelObfuscator(tunnel.DeriveSecretFromJoinLink(slug))
	if err != nil {
		mt.Close()
		return nil, nil, fmt.Errorf("soroush: obfuscator init: %w", err)
	}

	lk := livekit.NewTunnelSession(livekit.TunnelSessionConfig{
		ServerURL:  creds.ServerURL,
		RoomToken:  creds.Token,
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
		mt.Close()
		return nil, nil, fmt.Errorf("soroush: livekit start: %w", err)
	}

	leave := func() {
		lk.Close()
		leaveCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = LeaveConference(leaveCtx, mt, conf.ID, conf.AccessHash)
		mt.Close()
	}

	select {
	case tun := <-tunCh:
		rb := tunnel.NewJoinerBridge(tun, log)
		rb.SetOnConfigAck(lk.MarkConfigAcked)
		rb.MarkReady()
		return rb, leave, nil
	case <-lk.Done():
		leave()
		return nil, nil, fmt.Errorf("soroush: livekit session ended before tunnel came up")
	case <-ctx.Done():
		leave()
		return nil, nil, ctx.Err()
	}
}

func creatorLoop(
	ctx context.Context,
	relay *atomic.Pointer[tunnel.RelayBridge],
	accept tunnel.AcceptHandlers,
	mt *mtConn,
	conf *ConferenceInfo,
	sessData *SessionData,
	mode string,
	readBuf int,
	dialer N.Dialer,
	dnsRouter adapter.DNSRouter,
	obf *tunnel.TunnelObfuscator,
	current *livekit.TunnelSession,
	tunCh <-chan tunnel.DataTunnel,
	startLK func(*LiveKitCredentials) (*livekit.TunnelSession, <-chan tunnel.DataTunnel),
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
				log.Info("soroush: creator tunnel reconnected")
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
		log.Debug("soroush: livekit session ended, rejoining")
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			rejoinCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			creds, err := JoinConference(rejoinCtx, mt, conf)
			cancel()
			if err != nil {
				log.Warn(fmt.Sprintf("soroush: rejoin conference failed: %v, retrying", err))
				// Re-dial MTProto if connection died
				dialCtx, dCancel := context.WithTimeout(ctx, 20*time.Second)
				nextMT, dErr := dialMTProto(dialCtx, sessData.DCID, sessData.AuthKey, sessData.Salt, dialer, log)
				dCancel()
				if dErr == nil {
					mt.Close()
					mt = nextMT
				}
				continue
			}
			nextSess, nextTunCh := startLK(creds)
			if err := nextSess.Start(); err != nil {
				nextSess.Close()
				log.Warn(fmt.Sprintf("soroush: rejoin livekit start failed: %v, retrying", err))
				continue
			}
			current, tunCh = nextSess, nextTunCh
			break
		}
	}
}
