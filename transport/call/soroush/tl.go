package soroush

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
)

// MTProto & Soroush Plus TL constructor IDs (layer 190).
const (
	tlVector              uint32 = 0x1cb5c415
	tlBoolTrue            uint32 = 0x997275b5
	tlBoolFalse           uint32 = 0xbc799737
	tlGzipPacked          uint32 = 0x3072cfa1
	tlMsgContainer        uint32 = 0x73f1f8dc
	tlMsgsAck             uint32 = 0x62d6b459
	tlRPCResult           uint32 = 0xf35c6d01
	tlRPCError            uint32 = 0x2144ca19
	tlNewSessionCreated   uint32 = 0x9ec20908
	tlBadMsgNotification  uint32 = 0xa7eff811
	tlBadServerSalt       uint32 = 0xedab447b
	tlMsgDetailedInfo     uint32 = 0x276d3ec6
	tlMsgNewDetailedInfo  uint32 = 0x809db6df
	tlPong                uint32 = 0x347773c5
	tlPing                uint32 = 0x7abe77ec
	tlDestroySession      uint32 = 0xe7512126
	tlReqPQMulti          uint32 = 0xbe7e8ef1
	tlResPQ               uint32 = 0x05162463
	tlPQInnerData         uint32 = 0x83c95aec
	tlReqDHParams         uint32 = 0xd712e4be
	tlServerDHParamsOK    uint32 = 0xd0e8075c
	tlServerDHParamsFail  uint32 = 0x79cb045d
	tlServerDHInnerData   uint32 = 0xb5890dba
	tlClientDHInnerData   uint32 = 0x6643b654
	tlSetClientDHParams   uint32 = 0xf5045f1f
	tlDHGenOK             uint32 = 0x3bcbf734
	tlDHGenRetry          uint32 = 0x46dc1fb9
	tlDHGenFail           uint32 = 0xa69dae02

	tlInvokeWithLayer     uint32 = 0xda9b0d0d
	tlInitConnection      uint32 = 0xc1cd5ea9
	tlHelpGetConfig       uint32 = 0xc4f9186b
	tlCodeSettings        uint32 = 0xad253d78
	tlAuthSendCode        uint32 = 0xa677244f
	tlAuthSignUp          uint32 = 0x80eee427
	tlAuthSignIn          uint32 = 0x8d52a951
	tlAuthSentCode        uint32 = 0x5e002502
	tlAuthSentCodeSuccess uint32 = 0x2390fe44
	tlAuthAuthorization   uint32 = 0x2ea2c0d4

	tlUpdates                     uint32 = 0x74ae4240
	tlUpdatesCombined             uint32 = 0x725b04c3
	tlUpdateShort                 uint32 = 0x78d4dec1
	tlConferenceCreated           uint32 = 0x4c403063
	tlConferenceCall              uint32 = 0xf36441d5
	tlConferenceConferenceCall    uint32 = 0x278e3ae9
	tlInputConferenceCall         uint32 = 0xb2264016
	tlUpdateConferenceCallConn    uint32 = 0x9addabd6
	tlUpdateConferenceCall        uint32 = 0xa7ff4ab2
	tlConferenceCreate            uint32 = 0x350ba3bd
	tlConferenceResolve           uint32 = 0x3af930b4
	tlConferenceGet               uint32 = 0x78ba8198
	tlConferenceJoin              uint32 = 0x2b04c211
	tlConferenceLeave             uint32 = 0xe5f83a5e
	tlConferenceDiscard           uint32 = 0x51620842
)

type tlWriter struct {
	buf bytes.Buffer
}

func (w *tlWriter) bytes() []byte { return w.buf.Bytes() }

func (w *tlWriter) writeUint32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.buf.Write(b[:])
}

func (w *tlWriter) writeInt32(v int32) { w.writeUint32(uint32(v)) }

func (w *tlWriter) writeUint64(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.buf.Write(b[:])
}

func (w *tlWriter) writeInt64(v int64) { w.writeUint64(uint64(v)) }

func (w *tlWriter) writeRaw(b []byte) { w.buf.Write(b) }

func (w *tlWriter) writeBytes(b []byte) {
	n := len(b)
	var headerLen int
	if n < 254 {
		w.buf.WriteByte(byte(n))
		headerLen = 1
	} else {
		w.buf.WriteByte(254)
		w.buf.WriteByte(byte(n))
		w.buf.WriteByte(byte(n >> 8))
		w.buf.WriteByte(byte(n >> 16))
		headerLen = 4
	}
	w.buf.Write(b)
	total := headerLen + n
	if rem := total % 4; rem != 0 {
		w.buf.Write(make([]byte, 4-rem))
	}
}

func (w *tlWriter) writeString(s string) { w.writeBytes([]byte(s)) }

type tlReader struct {
	b   []byte
	pos int
}

func newTLReader(b []byte) *tlReader { return &tlReader{b: b} }

func (r *tlReader) remaining() int { return len(r.b) - r.pos }

func (r *tlReader) readRaw(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.b) {
		return nil, fmt.Errorf("tl: short read (%d bytes requested, %d remaining)", n, r.remaining())
	}
	out := r.b[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *tlReader) readUint32() (uint32, error) {
	b, err := r.readRaw(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *tlReader) readInt32() (int32, error) {
	v, err := r.readUint32()
	return int32(v), err
}

func (r *tlReader) readUint64() (uint64, error) {
	b, err := r.readRaw(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *tlReader) readInt64() (int64, error) {
	v, err := r.readUint64()
	return int64(v), err
}

func (r *tlReader) readBytes() ([]byte, error) {
	first, err := r.readRaw(1)
	if err != nil {
		return nil, err
	}
	var length int
	var headerLen int
	if first[0] < 254 {
		length = int(first[0])
		headerLen = 1
	} else {
		ext, err := r.readRaw(3)
		if err != nil {
			return nil, err
		}
		length = int(ext[0]) | int(ext[1])<<8 | int(ext[2])<<16
		headerLen = 4
	}
	data, err := r.readRaw(length)
	if err != nil {
		return nil, err
	}
	total := headerLen + length
	if rem := total % 4; rem != 0 {
		if _, err := r.readRaw(4 - rem); err != nil {
			return nil, err
		}
	}
	out := make([]byte, len(data))
	copy(out, data)
	return out, nil
}

func (r *tlReader) readString() (string, error) {
	b, err := r.readBytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *tlReader) readBool() (bool, error) {
	id, err := r.readUint32()
	if err != nil {
		return false, err
	}
	switch id {
	case tlBoolTrue:
		return true, nil
	case tlBoolFalse:
		return false, nil
	default:
		return false, fmt.Errorf("tl: expected Bool, got 0x%08x", id)
	}
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}
