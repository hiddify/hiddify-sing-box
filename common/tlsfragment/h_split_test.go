package tf_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"

	tf "github.com/sagernet/sing-box/common/tlsfragment"

	"github.com/stretchr/testify/require"
)

// hRecordConn keeps what is written to it, and fails the read that would wait for a server.
type hRecordConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *hRecordConn) Write(b []byte) (int, error) { return c.written.Write(b) }
func (c *hRecordConn) Read([]byte) (int, error)    { return 0, net.ErrClosed }

// The record fragment cuts the server name inside its first label, so no record carries the name
// whole. The cut fell before the label one time in its length ("api", "dns": one in three), and
// the name went out in one record.
func TestH_TLSRecordFragmentAlwaysCutsTheName(t *testing.T) {
	const name = "api.cloudflareclient.com"
	for range 200 {
		conn := &hRecordConn{}
		tls.Client(hNewRecordConn(conn), &tls.Config{ServerName: name}).Handshake()
		records := conn.written.Bytes()
		var count int
		for len(records) >= 5 {
			length := int(binary.BigEndian.Uint16(records[3:]))
			require.GreaterOrEqual(t, len(records), 5+length)
			require.NotContains(t, string(records[5:5+length]), name, "a record carries the whole server name")
			records = records[5+length:]
			count++
		}
		require.Greater(t, count, 1)
	}
}

func hNewRecordConn(conn net.Conn) net.Conn {
	fragmentConn, err := tf.NewConn(conn, context.Background(), "record", 0)
	if err != nil {
		panic(err)
	}
	return fragmentConn
}
