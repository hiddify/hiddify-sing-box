package telemost

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// ConnectCreator joins the conference (or makes one) and returns once the session runs: the
// function that ends it, and the link the other side joins with. Connections of the peers that
// join, now or after a reconnect, go to accept.
//
// Hiddify: it waited 60 s for a first peer and failed without one, and the inbound tried again:
// a server nobody had joined yet made a new conference every two minutes.
func ConnectCreator(ctx context.Context, cookieStr, joinLink string, readBuf int, dialer N.Dialer, dnsRouter adapter.DNSRouter, accept tunnel.AcceptHandlers, logger logger.ContextLogger) (func(), string, error) {
	config := FetchConfig(ctx, dialer, logger)
	var err error
	var connInfo *ConnInfo
	if joinLink != "" {
		connInfo, err = joinExistingConference(ctx, dialer, cookieStr, joinLink, config, logger)
	} else {
		connInfo, err = CreateAndJoinCall(ctx, dialer, cookieStr, config, logger)
	}
	if err != nil {
		return nil, "", err
	}
	if readBuf <= 0 {
		readBuf = 32768
	}
	bridgeCtx, cancel := context.WithCancel(context.Background()) // the session outlives the dial
	bridge := &Bridge{
		ctx:       bridgeCtx,
		cancel:    cancel,
		connInfo:  connInfo,
		config:    config,
		cookieStr: cookieStr,
		peers:     make(map[string]string),
		seenPids:  make(map[string]bool),
		readBuf:   readBuf,
		dialer:    dialer,
		accept:    accept,
		dnsRouter: dnsRouter,
		logger:    logger,
	}
	go bridge.Run()
	return bridge.Close, connInfo.ConferenceURI, nil
}

// ConnectJoiner joins the conference and returns the bridge to dial through, and the function
// that leaves the conference.
func ConnectJoiner(ctx context.Context, joinLink, displayName string, readBuf int, dialer N.Dialer, dnsRouter adapter.DNSRouter, logger logger.ContextLogger) (*tunnel.RelayBridge, func(), error) {
	if displayName == "" {
		displayName = "Joiner"
	}
	if readBuf <= 0 {
		readBuf = 32768
	}
	joiner := NewTelemostJoiner(
		logger,
		dialer,
		dnsRouter,
		nil,
		common.AddTunnelTracks,
		common.ReadTrack,
	)
	params := fmt.Sprintf(`{"joinLink":%q,"displayName":%q}`, joinLink, displayName)
	return tunnel.RunJoiner(ctx, joiner, params, func(onConnected func(tunnel.DataTunnel)) { joiner.OnConnected = onConnected }, logger)
}

func CreateConferenceForTest(dialer N.Dialer, cookieStr string) (string, error) {
	nop := logger.NOP()
	config := FetchConfig(context.Background(), dialer, nop)
	connInfo, err := CreateAndJoinCall(context.Background(), dialer, cookieStr, config, nop)
	if err != nil {
		return "", err
	}
	return connInfo.ConferenceURI, nil
}
