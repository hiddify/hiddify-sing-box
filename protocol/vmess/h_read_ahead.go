package vmess

import (
	"net"

	"github.com/sagernet/sing-box/hiddify/readahead"
	"github.com/sagernet/sing-vmess"
)

// hReadAhead is the connection the client reads its chunks from: straight over TCP, a socket read
// ahead 64 KB at a time (see package readahead), instead of two system calls a chunk.
func hReadAhead(conn net.Conn, err error) net.Conn {
	if err != nil || conn == nil {
		return conn
	}
	return readahead.New(conn)
}

// A chunk of VMess has at most 2^14 bytes of data, with a tag and padding, and its length before it, which may be
// encrypted too.
const (
	hChunkRoom = 1<<14 + vmess.CipherOverhead + vmess.MaxPaddingSize
	hChunkWire = 2 + vmess.CipherOverhead + hChunkRoom
)

// hBatch gives a connection read ahead a reader that hands on the chunks already read in one buffer, so they reach
// the application in one write, as the one of Shadowsocks.
func hBatch(conn net.Conn, ahead net.Conn) net.Conn {
	return readahead.BatchWhole(conn, ahead, hChunkWire, hChunkRoom)
}
