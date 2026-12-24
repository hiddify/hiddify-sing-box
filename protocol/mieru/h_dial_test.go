package mieru

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	"github.com/stretchr/testify/require"
)

// hRefusingClient fails like the mieru client does when the server refuses the destination.
type hRefusingClient struct {
	mieruclient.Client
	conn net.Conn
}

func (c *hRefusingClient) DialContext(ctx context.Context, addr net.Addr) (net.Conn, error) {
	return c.conn, errors.New("refused")
}

func TestH_RefusedConnectionIsClosed(t *testing.T) {
	destination := M.ParseSocksaddr("192.0.2.1:80")
	for name, dial := range map[string]func(o *Outbound) error{
		"tcp": func(o *Outbound) error {
			_, err := o.DialContext(context.Background(), N.NetworkTCP, destination)
			return err
		},
		"udp": func(o *Outbound) error {
			_, err := o.DialContext(context.Background(), N.NetworkUDP, destination)
			return err
		},
		"packet": func(o *Outbound) error {
			_, err := o.ListenPacket(context.Background(), destination)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			session, peer := net.Pipe()
			defer peer.Close()
			o := &Outbound{logger: log.NewNOPFactory().Logger(), client: &hRefusingClient{conn: session}}
			require.Error(t, dial(o))
			session.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_, err := session.Write([]byte("x"))
			require.ErrorIs(t, err, io.ErrClosedPipe)
		})
	}
}
