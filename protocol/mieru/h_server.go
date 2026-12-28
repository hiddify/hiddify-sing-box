package mieru

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlcommon"
	mieruutil "github.com/enfein/mieru/v3/pkg/common"
	"github.com/enfein/mieru/v3/pkg/protocol"
)

// requestTimeout is how long a session may take to say where it wants to go, as in mieru's server.
const requestTimeout = 10 * time.Second

// sessionServer is a mieru server that hands out the sessions as they are opened.
type sessionServer interface {
	Start() error
	Stop() error
	IsRunning() bool
	Accept() (net.Conn, error)
}

// hServer is mieru's own server (apis/server) without its Accept, which also waits for the request of the
// session it took: called one after another, a session that says nothing kept every other user waiting.
type hServer struct {
	access  sync.Mutex
	config  *mieruserver.ServerConfig
	mux     *protocol.Mux
	running atomic.Bool
}

func newServer(config *mieruserver.ServerConfig) (*hServer, error) {
	if err := mieruserver.NewServer().Store(config); err != nil { // it checks the config, and turns mieru's log off
		return nil, err
	}
	return &hServer{config: config}, nil
}

func (s *hServer) Start() error {
	s.access.Lock()
	defer s.access.Unlock()
	config := s.config.Config
	idleTimeout, err := appctlcommon.ParseServerTCPIdleTimeout(config.GetAdvancedSettings().GetTcpIdleTimeout())
	if err != nil {
		return err
	}
	trafficPattern, err := trafficpattern.NewConfig(config.TrafficPattern)
	if err != nil {
		return err
	}
	mtu := mieruutil.DefaultMTU
	if config.GetMtu() != 0 {
		mtu = int(config.GetMtu())
	}
	endpoints, err := appctlcommon.AddrPortToUnderlayProperties(config.GetListenIPAddress(), config.GetPortBindings(), mtu)
	if err != nil {
		return err
	}
	mux := protocol.NewMux(false)
	if s.config.StreamListenerFactory != nil {
		mux.SetStreamListenerFactory(s.config.StreamListenerFactory)
	}
	if s.config.PacketListenerFactory != nil {
		mux.SetPacketListenerFactory(s.config.PacketListenerFactory)
	}
	mux.SetTrafficPattern(trafficPattern).
		SetServerUsers(appctlcommon.UserListToMap(config.GetUsers())).
		SetServerTCPIdleTimeout(idleTimeout).
		SetEndpoints(endpoints)
	if err = mux.Start(); err != nil {
		return err
	}
	s.mux = mux
	s.running.Store(true)
	return nil
}

func (s *hServer) Stop() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.running.Store(false)
	if s.mux != nil {
		return s.mux.Close()
	}
	return nil
}

func (s *hServer) IsRunning() bool {
	return s.running.Load()
}

func (s *hServer) Accept() (net.Conn, error) {
	return s.mux.Accept()
}

// handleSession reads where a session wants to go and routes it.
func (h *Inbound) handleSession(conn net.Conn) {
	request := &mierumodel.Request{}
	_ = conn.SetReadDeadline(time.Now().Add(requestTimeout))
	err := request.ReadFromSocks5(conn)
	if err != nil {
		conn.Close()
		h.logger.Debug("failed to read mieru request: ", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	h.handleConnection(conn, request)
}
