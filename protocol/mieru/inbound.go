package mieru

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mieruconstant "github.com/enfein/mieru/v3/apis/constant"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

const (
	// A failed Accept is retried after a short pause that grows up to
	// acceptErrorBackoffMax, so a permanently failing listener costs a few
	// calls per second instead of a whole core.
	acceptErrorBackoffInitial = 100 * time.Millisecond
	acceptErrorBackoffMax     = 5 * time.Second
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.MieruInboundOptions](registry, C.TypeMieru, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	ctx       context.Context
	router    adapter.ConnectionRouterEx
	logger    log.ContextLogger
	listener  *listener.Listener
	server    sessionServer //H: see h_server.go
	userNames []string
	hUsers    *inbound.Users    //H
	hSecrets  map[string]string //H: name to password, of every user since the start

	mu sync.Mutex
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruInboundOptions) (adapter.Inbound, error) {
	config, userNames, err := buildMieruServerConfig(ctx, options)
	if err != nil {
		return nil, fmt.Errorf("failed to build mieru server config: %w", err)
	}

	s, err := newServer(config) //H
	if err != nil {             //H
		return nil, fmt.Errorf("failed to store mieru server config: %w", err)
	}

	inboundInstance := &Inbound{
		Adapter:   inbound.NewAdapter(C.TypeMieru, tag),
		ctx:       ctx,
		router:    uot.NewRouter(router, logger),
		logger:    logger,
		server:    s,
		userNames: userNames,
	}
	inboundInstance.hInitUsers(options.Users) //H
	inboundInstance.listener = listener.New(listener.Options{
		Context: ctx,
		Logger:  logger,
		Network: options.Network.Build(),
		Listen:  options.ListenOptions,
	})

	return inboundInstance, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(h.Close) // H: closed with the box
	}
	if stage != adapter.StartStateStart {
		return nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if err := h.server.Start(); err != nil {
		return fmt.Errorf("failed to start mieru server: %w", err)
	}

	h.logger.Info("mieru server is started")
	go h.acceptLoop()
	return nil
}

func (h *Inbound) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.server.IsRunning() {
		return h.server.Stop()
	}
	return nil
}

func (h *Inbound) acceptLoop() {
	backoff := acceptErrorBackoffInitial
	for {
		conn, err := h.server.Accept() //H
		if err != nil {
			if !h.server.IsRunning() {
				return
			}
			h.logger.Debug("failed to accept mieru connection: ", err)
			// A listener that stopped working keeps failing on every call. //H
			// Retrying without a delay turns that into a tight loop that pins //H
			// a CPU core, so wait before asking again and give up entirely //H
			// once the inbound is gone. //H
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-h.ctx.Done():
				timer.Stop()
				return
			}
			backoff = min(backoff*2, acceptErrorBackoffMax)
			continue
		}
		backoff = acceptErrorBackoffInitial
		go h.handleSession(conn) //H
	}
}

func (h *Inbound) handleConnection(conn net.Conn, request *mierumodel.Request) {
	ctx := log.ContextWithNewID(h.ctx)

	// Send fake SOCKS5 response back to proxy client.
	resp := &mierumodel.Response{
		Reply: mieruconstant.Socks5ReplySuccess,
		BindAddr: mierumodel.AddrSpec{
			IP:   net.IPv4zero,
			Port: 0,
		},
	}
	if err := resp.WriteToSocks5(conn); err != nil {
		conn.Close()
		h.logger.DebugContext(ctx, "failed to write mieru response: ", err)
		return
	}

	// Build metadata.
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	//nolint:staticcheck
	metadata.InboundOptions = h.listener.ListenOptions().InboundOptions

	// Parse source address.
	if remoteAddr := conn.RemoteAddr(); remoteAddr != nil {
		metadata.Source = M.SocksaddrFromNet(remoteAddr)
	}

	// Parse destination from request.
	if request.DstAddr.FQDN != "" {
		metadata.Destination = M.Socksaddr{
			Fqdn: request.DstAddr.FQDN,
			Port: uint16(request.DstAddr.Port),
		}
	} else if request.DstAddr.IP != nil {
		addr, _ := netip.AddrFromSlice(request.DstAddr.IP)
		metadata.Destination = M.Socksaddr{
			Addr: addr.Unmap(),
			Port: uint16(request.DstAddr.Port),
		}
	}

	// Get username from connection.
	if userCtx, ok := conn.(mierucommon.UserContext); ok {
		metadata.User = userCtx.UserName()
	}

	onClose, loaded := h.hUsers.EnterName(metadata.User, conn) //H
	if !loaded {                                               //H
		conn.Close() //H
		return       //H
	} //H

	// Handle request.
	switch request.Command {
	case mieruconstant.Socks5ConnectCmd:
		h.logger.InfoContext(ctx, "inbound TCP connection from ", metadata.Source, " to ", metadata.Destination)
		if metadata.User != "" {
			h.logger.InfoContext(ctx, "[", metadata.User, "] inbound TCP connection")
		}
		h.router.RouteConnectionEx(ctx, conn, metadata, onClose) //H
	case mieruconstant.Socks5UDPAssociateCmd:
		h.logger.InfoContext(ctx, "inbound UDP connection from ", metadata.Source, " to ", metadata.Destination)
		if metadata.User != "" {
			h.logger.InfoContext(ctx, "[", metadata.User, "] inbound UDP connection")
		}
		h.handleUDP(ctx, conn, metadata, onClose) //H
	default:
		onClose(nil) //H
		conn.Close()
		h.logger.WarnContext(ctx, "unsupported mieru command: ", request.Command)
	}
}

func (h *Inbound) handleUDP(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) { //H
	pc := mierucommon.NewPacketOverStreamTunnel(conn)
	packetConn := &mieruPacketConn{
		PacketConn:  pc,
		destination: metadata.Destination,
	}
	h.router.RoutePacketConnectionEx(ctx, packetConn, metadata, onClose) //H
}

// mieruPacketConn wraps mieru's PacketConn to implement N.PacketConn
type mieruPacketConn struct {
	net.PacketConn
	destination M.Socksaddr
}

var _ N.PacketConn = (*mieruPacketConn)(nil)

// ReadPacket parses the SOCKS5 UDP header and returns the destination address.
func (c *mieruPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	n, _, err := c.PacketConn.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	if buffer.Len() < 3 {
		return M.Socksaddr{}, io.ErrShortBuffer
	}

	// Skip RSV (2 bytes) and FRAG (1 byte).
	buffer.Advance(3)

	var addr mierumodel.AddrSpec
	if err := addr.ReadFromSocks5(buffer); err != nil {
		return M.Socksaddr{}, err
	}
	if addr.FQDN != "" {
		destination = M.Socksaddr{
			Fqdn: addr.FQDN,
			Port: uint16(addr.Port),
		}
	} else if addr.IP != nil {
		netAddr, _ := netip.AddrFromSlice(addr.IP)
		destination = M.Socksaddr{
			Addr: netAddr.Unmap(),
			Port: uint16(addr.Port),
		}
	}
	return destination, nil
}

// WritePacket writes the SOCKS5 UDP header and the payload.
func (c *mieruPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	header := buf.NewSize(3 + M.MaxSocksaddrLength)
	defer header.Release()

	// RSV (2 bytes) + FRAG (1 byte)
	common.Must(header.WriteZeroN(3))

	var addr mierumodel.AddrSpec
	if destination.IsFqdn() {
		addr.FQDN = destination.Fqdn
	} else {
		addr.IP = destination.Addr.AsSlice()
	}
	addr.Port = int(destination.Port)
	if err := addr.WriteToSocks5(header); err != nil {
		return err
	}

	packet := buf.NewSize(header.Len() + buffer.Len())
	defer packet.Release()
	common.Must1(packet.Write(header.Bytes()))
	common.Must1(packet.Write(buffer.Bytes()))
	_, err := c.PacketConn.WriteTo(packet.Bytes(), nil)
	return err
}

func buildMieruServerConfig(_ context.Context, options option.MieruInboundOptions) (*mieruserver.ServerConfig, []string, error) {
	if err := validateMieruInboundOptions(options); err != nil {
		return nil, nil, fmt.Errorf("failed to validate mieru options: %w", err)
	}

	portBindings := []*mierupb.PortBinding{}

	for _, pr := range options.PortBindings {
		intport := int32(pr.Port)
		portBindings = append(portBindings, &mierupb.PortBinding{
			PortRange: &pr.PortRange,
			Port:      &intport,
			Protocol:  getTransportProtocol(pr.Protocol),
		})
	}

	var users []*mierupb.User
	var userNames []string
	for _, user := range options.Users {
		users = append(users, &mierupb.User{
			Name:     proto.String(user.Name),
			Password: proto.String(user.Password),
		})
		userNames = append(userNames, user.Name)
	}

	config := &mieruserver.ServerConfig{ //H
		Config: &mierupb.ServerConfig{
			PortBindings: portBindings,
			Users:        users,
		},
	} //H
	if err := hSetServerFragment(config, options.TCPFragment); err != nil { //H
		return nil, nil, err //H
	} //H
	hSetServerListener(config, options.ListenOptions) //H
	return config, userNames, nil                     //H
}

func validateMieruInboundOptions(options option.MieruInboundOptions) error {
	if options.ListenPort == 0 && len(options.PortBindings) == 0 {
		return fmt.Errorf("either server_port or transport must be set")
	}
	if options.ListenPort != 0 && (len(options.PortBindings) != 1 || options.PortBindings[0].Port != options.ListenPort) {
		return fmt.Errorf("Transport of Server Port is not defined!")
	}
	if len(options.Users) == 0 {
		return E.New("users is empty")
	}
	for _, user := range options.Users {
		if user.Name == "" {
			return E.New("username is empty")
		}
		if user.Password == "" {
			return E.New("password is empty")
		}
	}

	return validateMieruTransport(options.PortBindings)
}
