package bitrix

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// ConnectJoiner joins the call and returns the bridge to dial through, and the function that
// leaves the call. maxQueued bounds the data channel's send queue, 0 is the default.
func ConnectJoiner(ctx context.Context, joinLink, displayName, mode string, readBuf int, maxQueued uint64, dialer N.Dialer, dnsRouter adapter.DNSRouter, logger logger.ContextLogger) (*tunnel.RelayBridge, func(), error) {
	if displayName == "" {
		displayName = "Joiner"
	}
	if mode == "" {
		mode = TunnelModeVideo
	}
	if readBuf <= 0 {
		readBuf = 32768
	}
	params := struct {
		JoinLink    string `json:"joinLink"`
		DisplayName string `json:"displayName"`
		TunnelMode  string `json:"tunnelMode"`
	}{
		JoinLink:    joinLink,
		DisplayName: displayName,
		TunnelMode:  mode,
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, nil, fmt.Errorf("bitrix: encode params: %w", err)
	}
	joiner := NewBitrixJoiner(logger, nil, dialer)
	joiner.dnsRouter = dnsRouter
	joiner.maximumBufferedAmount = maxQueued
	return tunnel.RunJoiner(ctx, joiner, string(paramsJSON), func(onConnected func(tunnel.DataTunnel)) { joiner.OnConnected = onConnected }, logger)
}
