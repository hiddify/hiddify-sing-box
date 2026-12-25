package v2raygrpc

import (
	"context"
	"maps"
	"slices"
)

// clientRound is the life of the client's connection until the next Close.
//
// Close ends a dial under way by cancelling the round it dials in. It must not end the client:
// VLESS, VMess and Trojan close their transport on every network change and dial through it
// again on the new network. When Close cancelled the client's own context, every dial after it
// failed within milliseconds ("failed to write client preface: use of closed network
// connection"), and the proxy stayed dead until the core restarted (hiddify-app#2890).
type clientRound struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func newClientRound(parent context.Context) *clientRound {
	ctx, cancel := context.WithCancel(parent)
	return &clientRound{ctx: ctx, cancel: cancel}
}

// currentRound is the round a dial runs in, started anew by the first dial after Close. Only a dial
// starts a round, so a closed client keeps no context registered with its parent.
func (c *Client) currentRound() *clientRound {
	c.roundAccess.Lock()
	defer c.roundAccess.Unlock()
	if c.round == nil {
		c.round = newClientRound(c.ctx)
	}
	return c.round
}

// endRound cancels the current round and takes the connections away. It does not wait for a dial
// under way, which holds connAccess for as long as it dials: Close runs on every network change and
// must not hang on a server that does not answer. The dial finds its round cancelled when it comes
// to store its connection, and drops it.
func (c *Client) endRound() []*hConn {
	c.roundAccess.Lock()
	defer c.roundAccess.Unlock()
	if c.round != nil {
		c.round.cancel()
		c.round = nil
	}
	conns := slices.Collect(maps.Keys(c.hRetired))
	c.hRetired = nil
	if conn := c.conn.Swap(nil); conn != nil {
		conns = append(conns, conn)
	}
	return conns
}
