package v2raygrpc

import (
	"context"
	"net"
	"reflect"

	"github.com/sagernet/sing-box/hiddify/h2window"
	internal_credentials "github.com/sagernet/sing-box/transport/v2raygrpc/credentials"
	E "github.com/sagernet/sing/common/exceptions"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/encoding/protowire"
)

// Where memory is short (iOS), gRPC's receive windows follow what is read, as hiddify/h2window
// does it. Left alone, grpc-go sizes them by the speed of the link, up to 16 MB for each stream,
// read or not: twenty slow downloads at 100 ms of round trip took 267 MB.
//
// grpc-go itself keeps its settings, so that a connection opens and is measured (PING) with the
// same frames as everywhere else. It tells the server what was read only a quarter of a window at
// a time, so the connection reports every message itself.

// hMaxMessage is the largest message taken, as the smallest window has to hold it: Xray and
// sing-box send up to 72 KB in one.
const hMaxMessage = 128 << 10

func hMemoryOptions() []grpc.DialOption {
	if !h2window.Enabled {
		return nil
	}
	// a message that does not fit fails with an error, and does not hang
	return []grpc.DialOption{grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(hMaxMessage))}
}

// hCredentials puts the window controller on the connection, inside TLS, and leaves it where the
// streams find it: in the peer of their context.
type hCredentials struct {
	credentials.TransportCredentials
}

type hAuthInfo struct {
	credentials.AuthInfo
	credentials.CommonAuthInfo
	window *h2window.Conn
}

func hWithMemory(inner credentials.TransportCredentials) credentials.TransportCredentials {
	if !h2window.Enabled {
		return inner
	}
	return hCredentials{inner}
}

func (c hCredentials) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, rawConn)
	if err != nil {
		return nil, nil, err
	}
	common := credentials.CommonAuthInfo{SecurityLevel: credentials.NoSecurity}
	if withCommon, ok := info.(interface {
		GetCommonAuthInfo() credentials.CommonAuthInfo
	}); ok {
		common = withCommon.GetCommonAuthInfo()
	}
	window := h2window.NewReportedConn(conn)
	// grpc-go sets the keepalive's TCP timeout through the socket
	return internal_credentials.WrapSyscallConn(conn, window), hAuthInfo{info, common, window}, nil
}

func (c hCredentials) Clone() credentials.TransportCredentials {
	return hCredentials{c.TransportCredentials.Clone()}
}

// hReader reports what is read of a stream.
type hReader struct {
	stream grpc.ClientStream
	window *h2window.Conn
	id     uint32
}

// newHReader is nil where grpc-go's windows stay its own. It fails on a grpc-go whose streams are
// built otherwise: unreported, a stream would stop after its first window.
func newHReader(stream grpc.ClientStream) (*hReader, error) {
	if !h2window.Enabled {
		return nil, nil
	}
	if hStreamID(stream) == 0 {
		return nil, E.New("no HTTP/2 stream ID in this version of grpc-go")
	}
	return &hReader{stream: stream}, nil
}

// received is called after each message, as only then grpc-go is done retrying the stream under
// another ID, or on another connection.
func (r *hReader) received(hunk *Hunk) {
	if r == nil {
		return
	}
	if r.window == nil {
		from, _ := peer.FromContext(r.stream.Context())
		if from == nil {
			return
		}
		info, ok := from.AuthInfo.(hAuthInfo)
		if !ok {
			return
		}
		r.window, r.id = info.window, hStreamID(r.stream)
	}
	size := 5 // of gRPC's own header
	if len(hunk.Data) > 0 {
		size += 1 + protowire.SizeBytes(len(hunk.Data))
	}
	r.window.Consumed(r.id, size)
}

// hStreamID is the HTTP/2 stream ID of a client stream, 0 when it is not found. grpc-go has no
// other way to it.
func hStreamID(stream grpc.ClientStream) uint32 {
	value := hDeref(reflect.ValueOf(stream))
	for value.Kind() == reflect.Struct { // out of the wrappers, which embed the stream
		inner := value.FieldByName("ClientStream")
		if inner.Kind() != reflect.Interface {
			break
		}
		value = hDeref(inner)
	}
	for _, name := range []string{"attempt", "transportStream", "id"} {
		if value.Kind() != reflect.Struct {
			return 0
		}
		value = hDeref(value.FieldByName(name))
	}
	if value.Kind() != reflect.Uint32 {
		return 0
	}
	return uint32(value.Uint())
}

func hDeref(value reflect.Value) reflect.Value {
	for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		value = value.Elem()
	}
	return value
}
