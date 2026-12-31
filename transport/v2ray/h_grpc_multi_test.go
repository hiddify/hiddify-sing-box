//go:build with_grpc

package v2ray

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

// hMultiHunkCodec is the MultiHunk message of Xray, "repeated bytes data = 1".
type hMultiHunkCodec struct{}

func (hMultiHunkCodec) Name() string { return "proto" }

func (hMultiHunkCodec) Marshal(message any) (content []byte, err error) {
	for _, piece := range message.([][]byte) {
		content = protowire.AppendTag(content, 1, protowire.BytesType)
		content = protowire.AppendBytes(content, piece)
	}
	return content, nil
}

func (hMultiHunkCodec) Unmarshal(content []byte, message any) error {
	pieces := message.(*[][]byte)
	for len(content) > 0 {
		_, _, n := protowire.ConsumeTag(content)
		if n < 0 {
			return protowire.ParseError(n)
		}
		piece, m := protowire.ConsumeBytes(content[n:])
		if m < 0 {
			return protowire.ParseError(m)
		}
		*pieces = append(*pieces, bytes.Clone(piece))
		content = content[n+m:]
	}
	return nil
}

// A client in Xray's multi mode, whose messages hold any number of pieces, against both servers.
func TestH_GRPCMultiMode(t *testing.T) {
	for _, lite := range []bool{false, true} {
		for serviceName, method := range map[string]string{
			"Tun Service":        "/Tun%20Service/TunMulti",
			"/my/path/one|a two": "/my/path/a%20two",
		} {
			name := "grpc"
			if lite {
				name = "grpc-lite"
			}
			t.Run(name+serviceName, func(t *testing.T) {
				server, err := NewGRPCServer(context.Background(), logger.NOP(), option.V2RayGRPCOptions{ServiceName: serviceName, ForceLite: lite}, nil, &hEchoHandler{})
				require.NoError(t, err)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				go server.Serve(listener)
				defer server.Close()
				client, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.ForceCodec(hMultiHunkCodec{})))
				require.NoError(t, err)
				defer client.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				stream, err := client.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, method)
				require.NoError(t, err)
				big := bytes.Repeat([]byte("hiddify!"), 1024)
				var sent, received []byte
				for _, message := range [][][]byte{{[]byte("one")}, {[]byte("two"), {}, []byte("three")}, {}, {big, big, []byte("end"), big}} {
					require.NoError(t, stream.SendMsg(message))
					sent = append(sent, bytes.Join(message, nil)...)
				}
				for len(received) < len(sent) {
					var message [][]byte
					require.NoError(t, stream.RecvMsg(&message))
					received = append(received, bytes.Join(message, nil)...)
				}
				require.Equal(t, sent, received)
			})
		}
	}
}
