package blink

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing-box/transport/call/tunnel"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	reliableSuffix = "+kcp"

	defaultVP8FPS   = 24
	defaultVP8Batch = 30

	rejoinInitialDelay = 3 * time.Second
	rejoinMaxDelay     = time.Minute
)

type Config struct {
	JoinLink        string
	CookieString    string
	CredentialsPath string // see common.CredentialsFile
	Mode            string
	ReadBuffer      int
	MaxQueued       uint64 // what may wait on the data channel, 0 is the default
	Dialer          N.Dialer
	DNSRouter       adapter.DNSRouter
	Logger          logger.ContextLogger

	httpClient  *http.Client  // a test's
	rejoinDelay time.Duration // a test's, rejoinInitialDelay when 0
}

// CheckMode refuses a mode Blink does not have.
func CheckMode(mode string) error {
	switch mode {
	case "", TunnelModeDC, TunnelModeVideo, TunnelModeVideo + reliableSuffix:
		return nil
	}
	return fmt.Errorf("call: unknown blink mode %s, use dc, video or video+kcp", mode)
}

// ConnectCreator joins the call of the chat (or of a new one) and returns once the session runs:
// the function that ends it, and the link the other side joins with. Connections of the peers that
// join, now or after a reconnect, go to accept.
func ConnectCreator(ctx context.Context, config Config, accept tunnel.AcceptHandlers) (func(), string, error) {
	c, err := newCall(ctx, config, true)
	if err != nil {
		return nil, "", err
	}
	var (
		access sync.Mutex
		bridge *tunnel.RelayBridge
	)
	c.onConnected = func(session *Session, tun tunnel.DataTunnel) {
		access.Lock()
		defer access.Unlock()
		if c.ctx.Err() != nil { // closed while the peer connected
			return
		}
		adapt := func(_, _, trackCount int) { session.AdaptTrackCount(trackCount) }
		if bridge != nil {
			bridge.SetOnPeerConfig(adapt)
			bridge.SwapTunnel(tun)
			return
		}
		bridge = tunnel.NewCreatorBridge(tun, accept, config.Logger)
		bridge.SetOnPeerConfig(adapt)
		bridge.MarkReady()
	}
	c.onPeerRestart = func() {
		access.Lock()
		active := bridge
		access.Unlock()
		if active != nil {
			active.Reset()
		}
	}
	session, err := c.join()
	if err != nil {
		c.cancel()
		return nil, "", err
	}
	go c.run(session)
	return func() {
		c.cancel()
		access.Lock()
		active := bridge
		access.Unlock()
		if active != nil {
			active.Close()
		}
	}, JoinLink(c.chatID), nil
}

// ConnectJoiner joins the call and returns the bridge to dial through, and the function that
// leaves the call.
func ConnectJoiner(ctx context.Context, config Config) (*tunnel.RelayBridge, func(), error) {
	if config.Mode == "" {
		config.Mode = TunnelModeVideo // the creator finds out what the joiner uses
	}
	c, err := newCall(ctx, config, false)
	if err != nil {
		return nil, nil, err
	}
	return tunnel.RunJoiner(ctx, c, "", func(onConnected func(tunnel.DataTunnel)) {
		c.onConnected = func(_ *Session, tun tunnel.DataTunnel) { onConnected(tun) }
	}, config.Logger)
}

// call is one side's part in a call, over the sessions it takes.
type call struct {
	ctx      context.Context // ends the call
	cancel   context.CancelFunc
	config   Config
	account  *credentials
	chatID   int64
	mode     string
	reliable bool
	creator  bool

	onConnected   func(*Session, tunnel.DataTunnel)
	onPeerRestart func()

	access  sync.Mutex
	current *Session
}

func newCall(ctx context.Context, config Config, creator bool) (*call, error) {
	if err := CheckMode(config.Mode); err != nil {
		return nil, err
	}
	client := config.httpClient
	if client == nil {
		client = common.HttpClient(config.Dialer)
		client.Timeout = time.Minute
	}
	account, err := newCredentials(ctx, config.CredentialsPath, config.CookieString, client, config.Logger)
	if err != nil {
		return nil, err
	}
	var chatID int64
	if creator && config.JoinLink == "" {
		chatID, err = account.createChat(randomChatName())
	} else {
		chatID, err = account.resolveChatID(config.JoinLink)
	}
	if err != nil {
		return nil, err
	}
	if config.rejoinDelay == 0 {
		config.rejoinDelay = rejoinInitialDelay
	}
	mode, reliable := strings.CutSuffix(config.Mode, reliableSuffix)
	// the call outlives the connect; the values of ctx stay, as the file manager is one
	callCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	account.ctx = callCtx
	return &call{
		ctx: callCtx, cancel: cancel, config: config, account: account, chatID: chatID,
		mode: mode, reliable: reliable, creator: creator,
	}, nil
}

// join takes one session of the call.
func (c *call) join() (*Session, error) {
	connection, err := c.account.connectCall(c.chatID)
	if err != nil {
		return nil, err
	}
	// one for each session: the peer sees by it that this side joined anew
	obfuscator, err := tunnel.NewTunnelObfuscator(tunnel.DeriveSecretFromJoinLink(strconv.FormatInt(c.chatID, 10)))
	if err != nil {
		return nil, err
	}
	session := NewSession(SessionConfig{
		RoomToken:             connection.Token,
		ServerURL:             connection.APIEndpoint,
		TunnelMode:            c.mode,
		Obfuscator:            obfuscator,
		Logger:                c.config.Logger,
		Dialer:                c.config.Dialer,
		DNSRouter:             c.config.DNSRouter,
		ReadBuf:               c.config.ReadBuffer,
		MaximumBufferedAmount: c.config.MaxQueued,
		VP8FPS:                defaultVP8FPS,
		VP8Batch:              defaultVP8Batch,
		IsJoiner:              !c.creator,
		Reliable:              c.reliable,
	})
	session.OnPeerRestart = c.onPeerRestart
	session.OnConnected = func(tun tunnel.DataTunnel) { c.onConnected(session, tun) }
	c.access.Lock()
	c.current = session
	c.access.Unlock()
	if err = session.Start(); err != nil {
		session.Close()
		return nil, fmt.Errorf("blink: session start: %w", err)
	}
	return session, nil
}

// run keeps the call joined from session on, until ctx ends.
func (c *call) run(session *Session) {
	for {
		started := time.Now()
		select {
		case <-session.Done():
		case <-c.ctx.Done():
		}
		session.Close()
		attempt := 0
		if time.Since(started) < rejoinMaxDelay {
			attempt = 1 // it was dropped at once: do not join again and again at full speed
		}
		for {
			delay := common.BackoffWithJitter(attempt, c.config.rejoinDelay, rejoinMaxDelay)
			attempt++
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(delay):
			}
			next, err := c.join()
			if err == nil {
				c.config.Logger.Info("call[blink]: joined the call again")
				session = next
				break
			}
			c.config.Logger.Warn("call[blink]: joining again: ", err)
		}
	}
}

// RunWithParams joins the call and returns when it is closed, or when the first join failed.
func (c *call) RunWithParams(string) {
	session, err := c.join()
	if err != nil {
		if c.ctx.Err() == nil {
			c.config.Logger.Error("call[blink]: ", err)
		}
		return
	}
	c.run(session)
}

func (c *call) MarkConfigAcked() {
	c.access.Lock()
	session := c.current
	c.access.Unlock()
	if session != nil {
		session.MarkConfigAcked()
	}
}

func (c *call) Close() { c.cancel() }
