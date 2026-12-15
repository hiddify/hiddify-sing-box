package soroush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	headless "github.com/kulikov0/headless-client"
	"github.com/kulikov0/headless-client/websocket"
)

// RPCError is a Telegram/Soroush MTProto RPC error returned by the server.
type RPCError struct {
	Code    int32
	Message string
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("mtproto rpc error %d: %s", e.Code, e.Message)
}

type mtConn struct {
	ws        *websocket.Conn
	writeMu   sync.Mutex
	encStream cipher.Stream
	decStream cipher.Stream
	readBuf   bytes.Buffer

	dcID      int
	authKey   []byte
	authKeyID uint64
	salt      int64
	sessionID int64
	seqNo     int32
	lastMsgID int64

	inited bool

	pendingMu sync.Mutex
	pending   map[int64]chan rpcResp
	closed    chan struct{}
	closeOnce sync.Once
	logger    logger.ContextLogger
}

type rpcResp struct {
	data []byte
	err  error
}

func dialMTProto(ctx context.Context, dcID int, authKey []byte, salt int64, dialer N.Dialer, log logger.ContextLogger) (*mtConn, error) {
	if dcID <= 0 {
		dcID = DefaultDC
	}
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
	wsDialer.Subprotocols = []string{"binary"}
	if netDialContext != nil {
		wsDialer.NetDialContext = netDialContext
	}

	headers := http.Header{}
	headers.Set("User-Agent", headless.ChromeWindows.UserAgent())
	headers.Set("Origin", Origin)

	endpoint := WSEndpointForDC(dcID)
	ws, resp, err := wsDialer.DialContext(ctx, endpoint, headers)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, fmt.Errorf("soroush: ws dial %s (status=%d): %w", endpoint, status, err)
	}

	var sidBuf [8]byte
	_, _ = rand.Read(sidBuf[:])
	c := &mtConn{
		ws:        ws,
		dcID:      dcID,
		salt:      salt,
		sessionID: int64(binary.LittleEndian.Uint64(sidBuf[:])),
		pending:   make(map[int64]chan rpcResp),
		closed:    make(chan struct{}),
		logger:    log,
	}

	if err := c.initObfuscated2(); err != nil {
		common.CloseWS(ws)
		return nil, err
	}

	if len(authKey) == 0 {
		ak, s, err := generateAuthKey(c)
		if err != nil {
			common.CloseWS(ws)
			return nil, fmt.Errorf("soroush: key exchange: %w", err)
		}
		authKey = ak
		c.salt = s
	}
	c.setAuthKey(authKey)
	go c.readLoop()
	return c, nil
}

func (c *mtConn) setAuthKey(ak []byte) {
	c.authKey = make([]byte, len(ak))
	copy(c.authKey, ak)
	h := sha1.Sum(c.authKey)
	c.authKeyID = binary.LittleEndian.Uint64(h[12:20])
}

func (c *mtConn) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		common.CloseWS(c.ws)
		c.pendingMu.Lock()
		for id, ch := range c.pending {
			select {
			case ch <- rpcResp{err: fmt.Errorf("soroush: connection closed")}:
			default:
			}
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
	})
}

func (c *mtConn) initObfuscated2() error {
	var hdr [64]byte
	for {
		if _, err := rand.Read(hdr[:]); err != nil {
			return err
		}
		if hdr[0] == 0xef {
			continue
		}
		if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] == 0 {
			continue
		}
		p4 := string(hdr[0:4])
		p3 := string(hdr[0:3])
		if p4 == "PVrG" || p4 == "POST" || p4 == "HTTP" || p3 == "GET" ||
			(hdr[0] == 0xee && hdr[1] == 0xee && hdr[2] == 0xee && hdr[3] == 0xee) {
			continue
		}
		break
	}
	// Abridged obfuscation tag: 0xefefefef
	hdr[56], hdr[57], hdr[58], hdr[59] = 0xef, 0xef, 0xef, 0xef

	encBlk, err := aes.NewCipher(hdr[8:40])
	if err != nil {
		return err
	}
	encStream := cipher.NewCTR(encBlk, hdr[40:56])

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = hdr[55-i]
	}
	decBlk, err := aes.NewCipher(rev[0:32])
	if err != nil {
		return err
	}
	decStream := cipher.NewCTR(decBlk, rev[32:48])

	var encHdr [64]byte
	encStream.XORKeyStream(encHdr[:], hdr[:])
	copy(hdr[56:64], encHdr[56:64])

	c.encStream = encStream
	c.decStream = decStream

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return c.ws.WriteMessage(websocket.BinaryMessage, hdr[:])
}

func (c *mtConn) writePacket(payload []byte) error {
	if len(payload)%4 != 0 {
		return fmt.Errorf("mtproto: unaligned packet len %d", len(payload))
	}
	words := len(payload) >> 2
	var frame []byte
	if words < 127 {
		frame = make([]byte, 1+len(payload))
		frame[0] = byte(words)
		copy(frame[1:], payload)
	} else {
		frame = make([]byte, 4+len(payload))
		frame[0] = 0x7f
		frame[1] = byte(words)
		frame[2] = byte(words >> 8)
		frame[3] = byte(words >> 16)
		copy(frame[4:], payload)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	enc := make([]byte, len(frame))
	c.encStream.XORKeyStream(enc, frame)
	_ = c.ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
	return c.ws.WriteMessage(websocket.BinaryMessage, enc)
}

func (c *mtConn) readExact(n int) ([]byte, error) {
	for c.readBuf.Len() < n {
		_, data, err := c.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		if len(data) == 0 {
			continue
		}
		dec := make([]byte, len(data))
		c.decStream.XORKeyStream(dec, data)
		c.readBuf.Write(dec)
	}
	out := make([]byte, n)
	_, _ = io.ReadFull(&c.readBuf, out)
	return out, nil
}

func (c *mtConn) readPacket() ([]byte, error) {
	b, err := c.readExact(1)
	if err != nil {
		return nil, err
	}
	words := int(b[0])
	if words >= 127 {
		ext, err := c.readExact(3)
		if err != nil {
			return nil, err
		}
		words = int(ext[0]) | int(ext[1])<<8 | int(ext[2])<<16
	}
	if words <= 0 || words > 4*1024*1024 {
		return nil, fmt.Errorf("mtproto: invalid packet word length %d", words)
	}
	return c.readExact(words << 2)
}

func (c *mtConn) nextMsgID() int64 {
	now := time.Now().UnixNano()
	msgID := ((now / 1e9) << 32) | ((now % 1e9) << 2)
	msgID &= ^int64(3)
	if msgID <= c.lastMsgID {
		msgID = c.lastMsgID + 4
	}
	c.lastMsgID = msgID
	return msgID
}

func (c *mtConn) sendPlain(payload []byte) ([]byte, error) {
	var pkt tlWriter
	pkt.writeUint64(0) // auth_key_id = 0
	pkt.writeInt64(c.nextMsgID())
	pkt.writeInt32(int32(len(payload)))
	pkt.writeRaw(payload)
	if err := c.writePacket(pkt.bytes()); err != nil {
		return nil, err
	}
	res, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	if len(res) < 20 {
		return nil, fmt.Errorf("mtproto: plain response too short (%d)", len(res))
	}
	msgLen := int(binary.LittleEndian.Uint32(res[16:20]))
	if 20+msgLen > len(res) {
		return nil, fmt.Errorf("mtproto: truncated plain response")
	}
	return res[20 : 20+msgLen], nil
}

func (c *mtConn) sendEncrypted(payload []byte, contentRelated bool) (int64, error) {
	c.writeMu.Lock()
	seq := c.seqNo
	if contentRelated {
		c.seqNo += 2
		seq = c.seqNo - 1
	}
	msgID := c.nextMsgID()
	salt := c.salt
	sid := c.sessionID
	c.writeMu.Unlock()

	var inner tlWriter
	inner.writeInt64(salt)
	inner.writeInt64(sid)
	inner.writeInt64(msgID)
	inner.writeInt32(seq)
	inner.writeInt32(int32(len(payload)))
	inner.writeRaw(payload)

	rawLen := inner.buf.Len()
	padLen := 12 + ((16 - ((rawLen + 12) % 16)) % 16)
	pad := make([]byte, padLen)
	_, _ = rand.Read(pad)
	inner.writeRaw(pad)
	plaintext := inner.bytes()

	msgKey := mtproto2MsgKey(c.authKey, plaintext, true)
	key, iv := mtproto2KDF(c.authKey, msgKey, true)
	ciphertext, err := aesIGEEncrypt(key, iv, plaintext)
	if err != nil {
		return 0, err
	}

	var pkt tlWriter
	pkt.writeUint64(c.authKeyID)
	pkt.writeRaw(msgKey)
	pkt.writeRaw(ciphertext)
	if err := c.writePacket(pkt.bytes()); err != nil {
		return 0, err
	}
	return msgID, nil
}

// invoke sends an RPC query (wrapping the first query with invokeWithLayer+initConnection)
// and waits for its response, retrying once on bad_server_salt.
func (c *mtConn) invoke(ctx context.Context, query []byte) ([]byte, error) {
	payload := query
	c.writeMu.Lock()
	needInit := !c.inited
	if needInit {
		c.inited = true
	}
	c.writeMu.Unlock()
	if needInit {
		payload = wrapInitConnection(query)
	}

	for attempt := 0; attempt < 3; attempt++ {
		ch := make(chan rpcResp, 1)
		msgID, err := c.sendEncrypted(payload, true)
		if err != nil {
			return nil, err
		}
		c.pendingMu.Lock()
		c.pending[msgID] = ch
		c.pendingMu.Unlock()

		select {
		case resp := <-ch:
			if resp.err != nil {
				if strings.Contains(resp.err.Error(), "bad_server_salt") && attempt < 2 {
					continue
				}
				return nil, resp.err
			}
			return resp.data, nil
		case <-ctx.Done():
			c.pendingMu.Lock()
			delete(c.pending, msgID)
			c.pendingMu.Unlock()
			return nil, ctx.Err()
		case <-c.closed:
			return nil, fmt.Errorf("soroush: connection closed")
		}
	}
	return nil, fmt.Errorf("soroush: failed after bad_server_salt retries")
}

func wrapInitConnection(query []byte) []byte {
	var w tlWriter
	w.writeUint32(tlInvokeWithLayer)
	w.writeInt32(MTLayer)
	w.writeUint32(tlInitConnection)
	w.writeInt32(0) // flags
	w.writeInt32(APIID)
	w.writeString("Chrome")
	w.writeString("Windows 10")
	w.writeString(AppVersion)
	w.writeString("en")
	w.writeString("")
	w.writeString("en")
	w.writeRaw(query)
	return w.bytes()
}

func (c *mtConn) readLoop() {
	defer c.Close()
	for {
		pkt, err := c.readPacket()
		if err != nil {
			return
		}
		if len(pkt) == 4 {
			code := int32(binary.LittleEndian.Uint32(pkt))
			c.logger.Debug(fmt.Sprintf("soroush: server transport error %d", code))
			return
		}
		if len(pkt) < 24 {
			continue
		}
		keyID := binary.LittleEndian.Uint64(pkt[0:8])
		if keyID != c.authKeyID {
			continue
		}
		msgKey := pkt[8:24]
		key, iv := mtproto2KDF(c.authKey, msgKey, false)
		plain, err := aesIGEDecrypt(key, iv, pkt[24:])
		if err != nil || len(plain) < 32 {
			continue
		}
		// Verify msgKey
		expectedMsgKey := mtproto2MsgKey(c.authKey, plain, false)
		if !bytes.Equal(msgKey, expectedMsgKey) {
			continue
		}
		msgID := int64(binary.LittleEndian.Uint64(plain[16:24]))
		msgLen := int(binary.LittleEndian.Uint32(plain[28:32]))
		if 32+msgLen > len(plain) {
			continue
		}
		body := plain[32 : 32+msgLen]
		c.handleMessage(msgID, body)
	}
}

func (c *mtConn) handleMessage(msgID int64, body []byte) {
	if len(body) < 4 {
		return
	}
	ctor := binary.LittleEndian.Uint32(body[0:4])
	switch ctor {
	case tlGzipPacked:
		rd := newTLReader(body[4:])
		gz, err := rd.readBytes()
		if err != nil {
			return
		}
		unpacked, err := gunzip(gz)
		if err != nil {
			return
		}
		c.handleMessage(msgID, unpacked)
	case tlMsgContainer:
		rd := newTLReader(body[4:])
		count, err := rd.readInt32()
		if err != nil {
			return
		}
		var acks []int64
		for i := int32(0); i < count; i++ {
			innerID, err := rd.readInt64()
			if err != nil {
				break
			}
			innerSeq, err := rd.readInt32()
			if err != nil {
				break
			}
			innerLen, err := rd.readInt32()
			if err != nil {
				break
			}
			innerBody, err := rd.readRaw(int(innerLen))
			if err != nil {
				break
			}
			if innerSeq&1 != 0 {
				acks = append(acks, innerID)
			}
			c.handleMessage(innerID, innerBody)
		}
		if len(acks) > 0 {
			go c.sendAck(acks)
		}
	case tlRPCResult:
		if len(body) < 12 {
			return
		}
		reqMsgID := int64(binary.LittleEndian.Uint64(body[4:12]))
		resBody := body[12:]
		if len(resBody) >= 4 && binary.LittleEndian.Uint32(resBody[0:4]) == tlGzipPacked {
			rd := newTLReader(resBody[4:])
			if gz, err := rd.readBytes(); err == nil {
				if unpacked, err := gunzip(gz); err == nil {
					resBody = unpacked
				}
			}
		}
		var out rpcResp
		if len(resBody) >= 4 && binary.LittleEndian.Uint32(resBody[0:4]) == tlRPCError {
			out.err = parseRPCError(resBody[4:])
		} else {
			out.data = make([]byte, len(resBody))
			copy(out.data, resBody)
		}
		c.deliver(reqMsgID, out)
		go c.sendAck([]int64{msgID})
	case tlBadServerSalt:
		if len(body) < 28 {
			return
		}
		badMsgID := int64(binary.LittleEndian.Uint64(body[4:12]))
		newSalt := int64(binary.LittleEndian.Uint64(body[20:28]))
		c.writeMu.Lock()
		c.salt = newSalt
		c.writeMu.Unlock()
		c.deliver(badMsgID, rpcResp{err: fmt.Errorf("bad_server_salt")})
	case tlBadMsgNotification:
		if len(body) < 20 {
			return
		}
		badMsgID := int64(binary.LittleEndian.Uint64(body[4:12]))
		errCode := int32(binary.LittleEndian.Uint32(body[16:20]))
		c.deliver(badMsgID, rpcResp{err: fmt.Errorf("mtproto bad_msg_notification: code=%d", errCode)})
	case tlNewSessionCreated:
		if len(body) >= 28 {
			newSalt := int64(binary.LittleEndian.Uint64(body[20:28]))
			c.writeMu.Lock()
			c.salt = newSalt
			c.writeMu.Unlock()
		}
		go c.sendAck([]int64{msgID})
	}
}

func (c *mtConn) deliver(reqMsgID int64, resp rpcResp) {
	c.pendingMu.Lock()
	ch := c.pending[reqMsgID]
	delete(c.pending, reqMsgID)
	c.pendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (c *mtConn) sendAck(msgIDs []int64) {
	var w tlWriter
	w.writeUint32(tlMsgsAck)
	w.writeUint32(tlVector)
	w.writeInt32(int32(len(msgIDs)))
	for _, id := range msgIDs {
		w.writeInt64(id)
	}
	_, _ = c.sendEncrypted(w.bytes(), false)
}

func parseRPCError(b []byte) error {
	rd := newTLReader(b)
	code, err := rd.readInt32()
	if err != nil {
		return fmt.Errorf("mtproto rpc_error: malformed")
	}
	msg, err := rd.readString()
	if err != nil {
		return &RPCError{Code: code}
	}
	return &RPCError{Code: code, Message: msg}
}
