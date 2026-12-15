package bale

// The Bale meet web app (https://meet.bale.ai) does not call the Meet service over
// gRPC-Web: it fetches a meet token (guests included) from https://meet.bale.ai/token
// and runs every bale.meet.v1.Meet call over a WebSocket, wss://meet.bale.ai/ws?token=…,
// in the mkproto framing reversed from the web app:
//
//	client → server envelope: request(1), ping(2), handshakeRequest(3)
//	  request   {serviceName(1) method(2) payload(3) metadata(4) index(5)}
//	  ping      {ID(1)}
//	  handshake {mkprotoVersion(1) apiVersion(2)}
//	server → client envelope: response(1), update(2), terminateSession(3), pong(4),
//	          handshakeResponse(5)
//	  response  {error(1){code(1) message(2)} payload(2) index(3)}

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	headless "github.com/kulikov0/headless-client"
	headlessws "github.com/kulikov0/headless-client/websocket"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	// MeetTokenURL issues a meet token (as plain text); guests get one with no login.
	MeetTokenURL = "https://meet.bale.ai/token"
	// MeetWSEndpoint is the meet WebSocket RPC endpoint; the token goes in the query.
	MeetWSEndpoint = "wss://meet.bale.ai/ws"
	// MeetOrigin is the meet web app origin the token endpoint and ws expect.
	MeetOrigin = "https://meet.bale.ai"
	// mkproto versions the web app negotiates in the handshake.
	mkprotoVersion = 1
	apiVersion     = 1
)

// FetchMeetToken gets a fresh meet token, refreshing an old one when given.
// The web app POSTs the old token as the body to refresh, and falls back to a
// plain GET when that fails.
func FetchMeetToken(ctx context.Context, dialer N.Dialer, oldToken string) (string, error) {
	hc := common.HttpClient(dialer)
	if oldToken != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, MeetTokenURL, strings.NewReader(oldToken))
		if err == nil {
			req.Header.Set("User-Agent", common.UserAgent)
			req.Header.Set("Origin", MeetOrigin)
			req.Header.Set("Referer", MeetOrigin+"/")
			if resp, err := hc.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && len(body) > 0 {
					return string(body), nil
				}
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, MeetTokenURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", common.UserAgent)
	req.Header.Set("Origin", MeetOrigin)
	req.Header.Set("Referer", MeetOrigin+"/")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("bale: fetch meet token: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return "", fmt.Errorf("bale: fetch meet token read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bale: fetch meet token http %s: %s", resp.Status, common.BodySnippet(body))
	}
	token := strings.TrimSpace(string(body))
	if token == "" {
		return "", fmt.Errorf("bale: fetch meet token: empty response")
	}
	return token, nil
}

// wsResponse is one matched reply to a request index.
type wsResponse struct {
	payload []byte
	err     *GRPCError
}

// wsMeet is the WebSocket RPC client for bale.meet.v1.Meet.
type wsMeet struct {
	access       sync.Mutex
	conn         *headlessws.Conn
	nextIndex    int64
	pending      map[int64]chan wsResponse
	token        string
	authMetadata []byte // encoded Metadata{items:[{key,value:{stringValue}}]}, nil for guests
	dialer       N.Dialer
	log          logger.ContextLogger

	closed    chan struct{}
	closeOnce sync.Once
	writeMu   sync.Mutex
}

// dialMeet connects and runs the mkproto handshake. The token comes from
// FetchMeetToken and needs no Bale account; jwt, when set, rides along as
// request metadata like the logged-in web client.
func dialMeet(ctx context.Context, token string, dialer N.Dialer, log logger.ContextLogger, jwt string) (*wsMeet, error) {
	if log == nil {
		log = logger.NOP()
	}
	var netDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	if dialer != nil {
		netDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}
	}
	wsDialer := headless.ChromeWindows.WebSocketDialer(headless.TLSOptions{DialContext: netDialContext})
	wsDialer.HandshakeTimeout = 20 * time.Second
	if netDialContext != nil {
		wsDialer.NetDialContext = netDialContext
	}
	headers := http.Header{}
	headers.Set("User-Agent", headless.ChromeWindows.UserAgent())
	headers.Set("Origin", MeetOrigin)

	endpoint := MeetWSEndpoint + "?token=" + url.QueryEscape(token)
	conn, resp, err := wsDialer.DialContext(ctx, endpoint, headers)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, fmt.Errorf("bale: ws dial (status=%d): %w", status, err)
	}

	c := &wsMeet{
		conn:    conn,
		pending: make(map[int64]chan wsResponse),
		token:   token,
		dialer:  dialer,
		log:     log,
		closed:  make(chan struct{}),
	}
	if jwt != "" {
		value := appendString(nil, 1, jwt)              // MetadataValue{stringValue(1)}
		item := appendString(nil, 1, "authorization") // MetadataItem{key(1), value(2)}
		item = appendBytes(item, 2, value)
		c.authMetadata = appendBytes(nil, 1, item) // Metadata{items(1)}
	}
	// Hiddify: the meet web client sends requests right away; the mkproto
	// handshake frame gets no answer on this endpoint, so nothing waits for it.
	go c.readLoop()
	go c.pingLoop()
	return c, nil
}

func (c *wsMeet) write(msg []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return c.conn.WriteMessage(headlessws.BinaryMessage, msg)
}

func (c *wsMeet) handshake(ctx context.Context) error {
	hsr := appendVarint(nil, 1, uint64(mkprotoVersion)) // handshakeRequest: mkprotoVersion(1) apiVersion(2)
	hsr = appendVarint(hsr, 2, uint64(apiVersion))
	env := appendBytes(nil, 3, hsr)
	if err := c.write(env); err != nil {
		return fmt.Errorf("bale: ws handshake send: %w", err)
	}
	// The first server frames should be the handshake response; read until it shows up.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("bale: ws handshake timed out")
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		msgType, data, err := c.conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("bale: ws handshake read: %w", err)
		}
		c.log.Debug(fmt.Sprintf("bale: ws frame type=%d len=%d hex=%x", msgType, len(data), data[:min(len(data), 120)]))
		if msgType != headlessws.BinaryMessage {
			continue
		}
		_ = c.conn.SetReadDeadline(time.Time{})
		done, err := c.handleFrame(data)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// handleFrame dispatches one server envelope; it reports whether a handshake
// response was seen (only the handshake path consumes frames synchronously).
func (c *wsMeet) handleFrame(data []byte) (handshakeSeen bool, err error) {
	rest := data
	handshakeSeen = false
	for len(rest) > 0 {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return handshakeSeen, protowire.ParseError(n)
		}
		rest = rest[n:]
		switch {
		case num == 1 && typ == protowire.BytesType: // response
			raw, vn := protowire.ConsumeBytes(rest)
			if vn < 0 {
				return handshakeSeen, protowire.ParseError(vn)
			}
			rest = rest[vn:]
			c.dispatchResponse(raw)
		case num == 4 && typ == protowire.BytesType: // pong
			_, vn := protowire.ConsumeBytes(rest)
			if vn < 0 {
				return handshakeSeen, protowire.ParseError(vn)
			}
			rest = rest[vn:]
		case typ == protowire.BytesType && (num == 2 || num == 3 || num == 5): // update, terminateSession, handshakeResponse
			_, vn := protowire.ConsumeBytes(rest)
			if vn < 0 {
				return handshakeSeen, protowire.ParseError(vn)
			}
			rest = rest[vn:]
			if num == 5 {
				handshakeSeen = true
			}
			if num == 3 {
				c.log.Warn("bale: meet ws terminated the session")
				c.Close()
			}
		default:
			vn := protowire.ConsumeFieldValue(num, typ, rest)
			if vn < 0 {
				return handshakeSeen, protowire.ParseError(vn)
			}
			rest = rest[vn:]
		}
	}
	return handshakeSeen, nil
}

func (c *wsMeet) dispatchResponse(raw []byte) {
	var (
		errRaw  []byte
		payload []byte
		index   int64
	)
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return
		}
		raw = raw[n:]
		switch {
		case num == 1 && typ == protowire.BytesType: // error status
			v, vn := protowire.ConsumeBytes(raw)
			if vn < 0 {
				return
			}
			errRaw = v
			raw = raw[vn:]
		case num == 2 && typ == protowire.BytesType: // response payload
			v, vn := protowire.ConsumeBytes(raw)
			if vn < 0 {
				return
			}
			payload = v
			raw = raw[vn:]
		case num == 3 && typ == protowire.VarintType: // index
			v, vn := protowire.ConsumeVarint(raw)
			if vn < 0 {
				return
			}
			index = int64(v)
			raw = raw[vn:]
		default:
			vn := protowire.ConsumeFieldValue(num, typ, raw)
			if vn < 0 {
				return
			}
			raw = raw[vn:]
		}
	}
	c.access.Lock()
	ch := c.pending[index]
	delete(c.pending, index)
	c.access.Unlock()
	if ch == nil {
		return
	}
	if len(errRaw) > 0 {
		code, message := decodeStatus(errRaw)
		ch <- wsResponse{err: &GRPCError{Code: code, Message: message}}
	} else {
		ch <- wsResponse{payload: payload}
	}
}

func decodeStatus(raw []byte) (int, string) {
	var code int
	var message string
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			break
		}
		raw = raw[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, vn := protowire.ConsumeVarint(raw)
			if vn < 0 {
				return code, message
			}
			code = int(int32(v))
			raw = raw[vn:]
		case num == 2 && typ == protowire.BytesType:
			v, vn := protowire.ConsumeString(raw)
			if vn < 0 {
				return code, message
			}
			message = v
			raw = raw[vn:]
		default:
			vn := protowire.ConsumeFieldValue(num, typ, raw)
			if vn < 0 {
				return code, message
			}
			raw = raw[vn:]
		}
	}
	return code, message
}

func (c *wsMeet) readLoop() {
	for {
		msgType, data, err := c.conn.ReadMessage()
		if err != nil {
			c.closePending(fmt.Errorf("bale: meet ws closed: %w", err))
			return
		}
		if msgType != headlessws.BinaryMessage {
			continue
		}
		if _, err := c.handleFrame(data); err != nil {
			c.log.Debug(err.Error())
		}
		select {
		case <-c.closed:
			return
		default:
		}
	}
}

func (c *wsMeet) pingLoop() {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	var pingID int64
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
		}
		pingID++
		ping := appendVarint(nil, 1, uint64(pingID)) // ping: ID(1)
		env := appendBytes(nil, 2, ping)
		if err := c.write(env); err != nil {
			return
		}
	}
}

func (c *wsMeet) closePending(cause error) {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.access.Lock()
		pending := c.pending
		c.pending = make(map[int64]chan wsResponse)
		c.access.Unlock()
		for _, ch := range pending {
			ch <- wsResponse{err: &GRPCError{Code: 14, Message: cause.Error()}}
		}
		common.CloseWS(c.conn)
	})
}

// Close ends the meet session.
func (c *wsMeet) Close() {
	c.closePending(fmt.Errorf("bale: meet session closed"))
}

// Token returns the meet token in use.
func (c *wsMeet) Token() string { return c.token }

func (c *wsMeet) unary(ctx context.Context, method string, payload []byte) ([]byte, error) {
	c.access.Lock()
	c.nextIndex++
	index := c.nextIndex
	ch := make(chan wsResponse, 1)
	c.pending[index] = ch
	c.access.Unlock()

	req := appendString(nil, 1, meetService)
	req = appendString(req, 2, method)
	req = appendBytes(req, 3, payload)
	if c.authMetadata != nil {
		req = appendBytes(req, 4, c.authMetadata)
	}
	req = appendVarint(req, 5, uint64(index))
	env := appendBytes(nil, 1, req)
	if err := c.write(env); err != nil {
		c.access.Lock()
		delete(c.pending, index)
		c.access.Unlock()
		return nil, fmt.Errorf("bale: %s/%s send: %w", meetService, method, err)
	}
	select {
	case resp := <-ch:
		if resp.err != nil {
			return nil, resp.err
		}
		return resp.payload, nil
	case <-c.closed:
		return nil, fmt.Errorf("bale: %s/%s: meet session closed", meetService, method)
	case <-ctx.Done():
		c.access.Lock()
		delete(c.pending, index)
		c.access.Unlock()
		return nil, ctx.Err()
	}
}
