package masque

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly" //H
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption" //H
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// detourSettle is the least time between two moves of the tunnel when a group detour moves by
// itself (a URL test, a balancer). //H
const detourSettle = 30 * time.Second //H

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MASQUEOutboundOptions](registry, C.TypeMASQUE, NewOutbound)
}

// Outbound is a MASQUE tunnel to Cloudflare WARP with a device enrolled elsewhere: the one in the
// config (device), or the one the warp endpoint registered (NewWARPOutbound). It never registers
// a device itself; the warp endpoint does, with mode masque. A self-hosted MASQUE server is
// reached with masque-client.
type Outbound struct {
	outbound.Adapter
	ctx          context.Context
	dnsRouter    adapter.DNSRouter
	logger       logger.ContextLogger
	options      option.MASQUEOutboundOptions
	tunnel       *masque.Tunnel
	startHandler func()
	scanner      *masqueScanner //H

	warpConfig   *Config     // the device of the warp endpoint, which registered it
	peer         M.Socksaddr // the endpoint of the warp endpoint's server and server_port
	profileKey   string
	scanStatus   warpscan.Status
	done         chan struct{}
	tracker      adapter.StatusTracker
	doneOnce     sync.Once
	tunnelAccess sync.Mutex //H: currentTunnel reads it while the tunnel is set up or closed

	onRejected func(err error) //H: told when Cloudflare refuses the device; see SetOnRejected

	await chan struct{}

	ownerFollowsDetour bool //H: see followDetour

	setupError adapter.LastError //H: why the device or the tunnel could not be set up; see StatusError
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions) (adapter.Outbound, error) {
	if options.Device == nil { //H: it does not register WARP devices
		return nil, errNoDevice //H
	} //H
	return newWARPOutbound(ctx, logger, tag, options, nil, M.Socksaddr{}, "")
}

// NewWARPOutbound creates a MASQUE tunnel to WARP for the warp endpoint, with the device it
// registered and the endpoint it chose (unset for the profile's). profileKey names the scanner
// scores.
func NewWARPOutbound(ctx context.Context, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions, config *Config, peer M.Socksaddr, profileKey string) (*Outbound, error) {
	if config == nil {
		return nil, E.New("missing WARP MASQUE config")
	}
	if options.StallTimeout == 0 { //H: Cloudflare's servers reach the public resolvers it asks, a user's own may not
		options.StallTimeout = badoption.Duration(masque.DefaultStallTimeout) //H
	} //H
	outbound, err := newWARPOutbound(ctx, logger, tag, options, config, peer, profileKey) //H
	if err == nil {                                                                       //H
		outbound.ownerFollowsDetour = true // H: the warp endpoint moves the tunnel itself
	} //H
	return outbound, err //H
}

func newWARPOutbound(ctx context.Context, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions, config *Config, peer M.Socksaddr, profileKey string) (*Outbound, error) {
	if _, err := tunnelMode(options); err != nil { // a wrong vhttp fails the config, not the start
		return nil, err
	}
	if err := validateConnectOptions(options); err != nil { //H: server names, opener, data check
		return nil, err //H
	} //H
	if options.HandshakeDetour == tag { //H: the handoff cannot go through the tunnel itself
		return nil, E.New("masque: handshake_detour cannot be the tunnel itself (", tag, ")") //H
	} //H
	if err := validateNoisePresets(options.Scanner); err != nil { //H
		return nil, err //H
	} //H
	if err := options.Scanner.Check(); err != nil { //H: a negative probe_interval, probe_jitter or enough
		return nil, err //H
	} //H
	if profileKey == "" {
		profileKey = options.UniqueIdentifier //H: unique_identifier, so renaming the outbound keeps the device
	}
	if profileKey == "" {
		profileKey = tag
	}
	if config == nil && options.Device != nil { //H: an enrolled device, without the API
		var err error                                               //H
		if config, err = deviceConfig(options.Device); err != nil { //H
			return nil, err //H
		} //H
	} //H
	outbound := &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeMASQUE, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		ctx:        ctx,
		dnsRouter:  service.FromContext[adapter.DNSRouter](ctx),
		logger:     logger,
		options:    options,
		warpConfig: config,
		peer:       peer,
		profileKey: profileKey,
		done:       make(chan struct{}),
		await:      make(chan struct{}),
	}
	outbound.startHandler = func() {
		defer close(outbound.await)
		if err := outbound.startTunnel(outbound.warpConfig); err != nil {
			logger.ErrorContext(ctx, err)
			outbound.setupError.Set(err) //H
		}
		if outbound.isClosed() { // closed while the tunnel was set up
			outbound.closeTunnel()
		}
	}
	return outbound, nil
}

// warpTLS is the TLS of a tunnel to WARP with the device in appConfig: its MASQUE key as a client
// certificate, and the endpoint's key pinned.
func warpTLS(ctx context.Context, logger logger.ContextLogger, options option.MASQUEOutboundOptions, appConfig *Config) (tls.Config, error) {
	privKey, err := appConfig.GetEcPrivateKey()
	if err != nil {
		return nil, E.New("failed to get private key: ", err)
	}
	peerPubKey, err := appConfig.GetEcEndpointPublicKey()
	if err != nil {
		return nil, E.New("failed to get public key: ", err)
	}
	cert, err := masque.GenerateCert(privKey, &privKey.PublicKey)
	if err != nil {
		return nil, E.New("failed to generate cert: ", err)
	}
	options.MASQUEOutboundTLSOptions = tcpMaskFingerprint(ctx, logger, options) //H
	serverName := options.ServerName                                            //H
	if serverName == "" {
		serverName = defaultServerName
	}
	tlsConfig, err := tls.NewMASQUEClient(ctx, logger, serverName, cert, privKey, peerPubKey, options.MASQUEOutboundTLSOptions, options.DomainResolver) //H
	if err != nil {
		return nil, E.New("failed to prepare TLS config: ", err)
	}
	if options.MASQUEOutboundTLSOptions.DisableSNI { //H: no server name in the ClientHello; the pinned key still verifies
		tlsConfig.SetServerName("") //H
	} //H
	return tlsConfig, nil
}

// startTunnel starts the tunnel to WARP with the device in appConfig.
func (w *Outbound) startTunnel(appConfig *Config) error {
	ctx, logger, options := w.ctx, w.logger, w.options
	mode, err := tunnelMode(options)
	if err != nil {
		return err
	}
	opener, err := tunnelOpener(options) //H
	if err != nil {                      //H
		return err //H
	} //H
	dataCheck, err := dataCheckOptions(options) //H
	if err != nil {                             //H
		return err //H
	} //H
	handoff := tunnelHandoff(ctx, logger, options) //H: handshake_detour
	tlsConfig, err := warpTLS(ctx, logger, options, appConfig)
	if err != nil {
		return err
	}
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	udpKeepalivePeriod := 30 * time.Second
	if options.UDPKeepalivePeriod != 0 {
		udpKeepalivePeriod = time.Duration(options.UDPKeepalivePeriod)
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   false,
		ResolverOnDetour: true,
	})
	if err != nil {
		return err
	}
	addresses, err := appConfig.Addresses()
	if err != nil {
		return err
	}
	var scanner *masqueScanner
	var scan func(ctx context.Context, http2 bool) (net.Addr, error)
	if options.Scanner != nil && options.Scanner.Enabled && !hasPeer(w.peer) { //H: look for endpoints that answer
		scanner, err = newMASQUEScanner(ctx, logger, w.profileKey, options, outboundDialer, tlsConfig, &w.scanStatus)
		if err != nil {
			logger.WarnContext(ctx, "WARP scanner: ", err)
			scanner = nil
		} else {
			scanner.noises.setLabels(serverNameLabels(options)) //H: before the first scan
			scanner.noises.setOpener(opener)                    //H: the probes send what the tunnel sends
			scan = func(ctx context.Context, http2 bool) (net.Addr, error) { return w.startScan(ctx, scanner, http2) }
		}
	}
	peer := w.peer
	if peer.IsFqdn() { // the warp endpoint's server is a domain
		addresses, err := w.dnsRouter.Lookup(ctx, peer.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return E.Cause(err, "resolve WARP server ", peer.Fqdn)
		}
		peer = M.SocksaddrFrom(addresses[0], peer.Port)
	}
	endpoint, h2Endpoint, mode, err := selectEndpoints(ctx, logger, appConfig, mode, options.UseIPv6, peer, scan)
	if err != nil {
		return E.New("failed to select endpoint: ", err)
	}
	tunnel, err := masque.NewTunnel(ctx, logger, masque.TunnelOptions{
		Dialer:               outboundDialer,
		Address:              addresses,
		Endpoint:             endpoint,
		TLSConfig:            tlsConfig,
		UseHTTP2:             mode == masque.ModeHTTP2,
		Mode:                 mode,
		H2Endpoint:           h2Endpoint,
		UDPTimeout:           udpTimeout,
		UDPKeepalivePeriod:   udpKeepalivePeriod,
		UDPInitialPacketSize: options.UDPInitialPacketSize,
		MTU:                  options.MTU,
		ReconnectDelay:       options.ReconnectDelay.Build(),
		RefusedRetries:       options.RefusedRetries,      //H
		Opener:               opener,                      //H
		DataCheck:            dataCheck,                   //H
		StallTimeout:         stallTimeout(options),       //H
		Handoff:              handoff,                     //H
		DisableConnectionID:  options.DisableConnectionID, //H
	})
	if err != nil {
		if scanner != nil { //H
			scanner.Close() //H
		} //H
		return err
	}
	if !hasPeer(peer) { //H: a server of the user's own is the only one
		tunnel.SetFlowServers(flowServers(options.Scanner)) //H
	} //H
	if scanner != nil { //H: scores and failover
		tunnel.SetFailover(scanner.OnConnected, scanner.NextEndpoint)
		_, lineCuts := scanner.store.LineCuts()           //H: on another network the first flow that passes takes it back
		tunnel.SetFlowsCut(lineCuts, scanner.setLineCuts) //H
		tunnel.SetTLSConfigFor(scanner.noises.TLSConfig)  //H: the server name the scanner found
		w.tunnelAccess.Lock()                             //H
		w.scanner = scanner
		w.tunnelAccess.Unlock() //H
	} else if rotation := newServerNameRotation(ctx, logger, newMASQUENoises(outboundDialer, tlsConfig), options); rotation.needed() { //H: server_names or a wildcard, without the scanner
		tunnel.SetTLSConfigFor(rotation.noises.TLSConfig) //H
		tunnel.SetFailover(nil, rotation.NextEndpoint)    //H: the next name after failed connects
	} //H
	if w.onRejected != nil { //H
		tunnel.SetOnRejected(w.onRejected) //H
	} //H
	w.tunnelAccess.Lock()   //H
	w.tunnel = tunnel       //H
	w.tunnelAccess.Unlock() //H
	if err = tunnel.Start(false); err != nil {
		return err
	}
	// the tunnel connects, and reconnects, by itself
	if err = tunnel.Start(true); err != nil {
		return err
	}
	w.followDetour()
	return nil
}

// followDetour reconnects the tunnel when a group detour moves to another member: the tunnel
// keeps its connection on the member it was opened through.
func (w *Outbound) followDetour() {
	if w.options.Detour.Tag == "" || w.ownerFollowsDetour { //H
		return
	}
	outboundManager := service.FromContext[adapter.OutboundManager](w.ctx)
	if outboundManager == nil {
		return
	}
	detour, loaded := outboundManager.Outbound(w.options.Detour.Tag)
	if !loaded {
		return
	}
	network := N.NetworkUDP
	if mode, _ := tunnelMode(w.options); mode == masque.ModeHTTP2 {
		network = N.NetworkTCP
	}
	// H: a move a group made by itself waits a little: another may follow soon
	monitoring.FollowDetourSettled(w.ctx, w.done, detour, network, detourSettle, func() bool { return !adapter.IsReady(w) }, func(change monitoring.DetourChange) { //H
		w.logger.InfoContext(w.ctx, "detour moved from ", change.From, " to ", change.To, ", reconnecting") //H
		if tunnel := w.currentTunnel(); tunnel != nil {                                                     //H
			tunnel.ResetConnection() //H
		} //H
	})
}

func (w *Outbound) isClosed() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// Status is ready while the tunnel has a connection to the server, not once it is set up;
// searching while the scanner looks for an endpoint; reconnecting after it was ready; failed
// when the tunnel could not be set up. //H
func (w *Outbound) Status() adapter.Status {
	select {
	case <-w.await:
	default:
		if w.scanStatus.IsScanning() {
			return adapter.StatusSearching
		}
		return adapter.StatusConnecting
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return adapter.StatusFailed
	}
	if !tunnel.IsConnected() && w.scanStatus.IsScanning() {
		return adapter.StatusSearching
	}
	return w.tracker.Status(tunnel.IsConnected())
}

// DisplayType names the tunnel and the scanner status. //H
func (w *Outbound) DisplayType() string {
	return C.DisplayWARPMASQUE + w.scanStatus.String()
}

// ScanStatus is the status of the scanner, for the warp endpoint's display type. //H
func (w *Outbound) ScanStatus() *warpscan.Status {
	return &w.scanStatus
}

func (w *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(w.Close) // H: closed with the box
	}
	if stage != adapter.StartStatePostStart {
		return nil
	}
	go w.startHandler()
	return nil
}

func (w *Outbound) Close() error {
	w.doneOnce.Do(func() { close(w.done) }) // ends a registration in progress

	if scanner := w.currentScanner(); scanner != nil { //H: its searches end with it
		scanner.Close() //H
	} //H
	select {
	case <-w.await:
		return w.closeTunnel()
	default:
		return nil // not started, or the start handler closes the tunnel once set up
	}
}

func (w *Outbound) closeTunnel() error {
	w.tunnelAccess.Lock()   //H
	tunnel := w.tunnel      //H
	w.tunnel = nil          //H
	w.tunnelAccess.Unlock() //H
	if tunnel == nil {
		return nil
	}
	return tunnel.Close()
}

// currentTunnel is the tunnel in use, nil before it is set up and after it is closed. //H
func (w *Outbound) currentTunnel() *masque.Tunnel {
	w.tunnelAccess.Lock()
	defer w.tunnelAccess.Unlock()
	return w.tunnel
}

func (w *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	tunnel, err := w.initializedTunnel(ctx) //H
	if err != nil {
		return nil, err
	}
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, tunnel, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return tunnel.DialContext(ctx, network, destination)
}

func (w *Outbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	tunnel, err := w.initializedTunnel(ctx) //H
	if err != nil {
		return nil, netip.Addr{}, err
	}
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsDomain() {
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, tunnel, destination, destinationAddresses) //H
		if err != nil {                                                                                       //H
			return nil, netip.Addr{}, err //H
		}
		return iponly.NewPacketConn(w.logger, packetConn), destinationAddress, nil //H
	}
	packetConn, err := tunnel.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	// the tunnel's netstack takes IP destinations only: a packet to a domain (Chrome's QUIC to a
	// FakeIP-mapped name) panicked in gonet.UDPConn.WriteTo and took the core down (#2569) //H
	if destination.IsIP() {
		return iponly.NewPacketConn(w.logger, packetConn), destination.Addr, nil //H
	}
	return iponly.NewPacketConn(w.logger, packetConn), netip.Addr{}, nil //H
}

func (w *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Outbound) initializedTunnel(ctx context.Context) (*masque.Tunnel, error) { //H: the tunnel, once set up
	select {
	case <-w.await:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return nil, E.New("tunnel not initialized")
	}
	return tunnel, nil
}

// InterfaceUpdated reconnects the tunnel on the new network, after naming it for the scores. //H
func (w *Outbound) InterfaceUpdated(ctx context.Context) {
	select {
	case <-w.await:
	default:
		return
	}
	tunnel := w.currentTunnel() //H
	if tunnel == nil {
		return
	}
	scanner := w.currentScanner() //H
	if scanner != nil {           //H
		scanner.forgetNetwork() //H: whatever needs the name meanwhile waits for the new one
	} //H
	// before the network is named: by then the tunnel may have connected over the new network, and
	// that connection would be the one dropped
	tunnel.ResetConnection()
	if scanner != nil { //H
		go scanner.DetectNetwork() //H
	} //H
}

// hasPeer reports whether the warp endpoint fixed the server, its port, or both.
func hasPeer(peer M.Socksaddr) bool {
	return peer.IsValid() || peer.Port != 0
}
