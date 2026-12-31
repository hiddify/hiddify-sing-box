package warp

import (
	"context"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/cloudflare"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/portroam" //H
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterWARPEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WARPEndpointOptions](registry, C.TypeWARP, NewWARPEndpoint)
}

type WARPEndpoint struct {
	endpoint.Adapter
	endpoint     adapter.Outbound // H: the inner WireGuard or AWG endpoint, or the MASQUE outbound
	startHandler func()
	testNow      func()                // H: asks monitoring for a test (h_test_connected.go)
	testAgain    func(since time.Time) // H: the same once it connected again, for what failed since
	scope        *adapter.Scope        // H: the inner endpoint is started as a child of it, so it closes with WARP

	mtx sync.Mutex

	// H: failover (h_failover.go)
	ctx       context.Context
	router    adapter.Router
	logger    log.ContextLogger
	tag       string
	uniqueID  string
	options   option.WARPEndpointOptions
	failover  *warpFailover
	done      chan struct{}
	closeOnce sync.Once

	replaceAccess sync.Mutex      // H: one replacement of the inner endpoint at a time
	peerAddr      string          // H: the peer of the inner endpoint, guarded by mtx
	peerPort      uint16          // H
	scanStatus    warpscan.Status // H: the WireGuard scanner, for the display type
	scanStatusOf  func() *warpscan.Status
	failed        atomic.Bool           // H: see Status
	failError     adapter.LastError     // H: why it failed; see StatusError
	attemptError  adapter.LastError     // H: why the last attempt of retry failed; see notReady
	tracker       adapter.StatusTracker // H
	registering   atomic.Bool           // H: a device is being registered
	failedModes   sync.Map              // H: auto mode: the tunnels that did not connect

	ratedNetwork atomic.Pointer[warpscan.NetworkInfo] // H: the network the tunnels are rated on, see h_tunnel_rating.go

	coloOnce sync.Once            // H: see colos in h_colo.go
	coloKept *edgescan.ColoFilter // H

	waitingDetour atomic.Pointer[string] // H: the detour a start waits for, see h_detour_wait.go

	mode          string                          // H: the tunnel, see h_mode.go
	active        atomic.Value                    // H: in auto mode, the tunnel chosen
	selecting     atomic.Bool                     // H: auto mode races the tunnels
	raceNext      atomic.Bool                     // H: auto mode races at the next start, without the last tunnel (see h_last_way.go)
	profiles      *warpProfiles                   // H: the devices, see h_profiles.go
	profile       *warpProfile                    // H: the device in use, guarded by mtx
	recreated     sync.Map                        // H: kinds registered anew for profile.recreate
	sessionAccess sync.Mutex                      // H
	current       *warpSession                    // H: the current start
	candidate     bool                            // H: a new tunnel next to the one in use, see h_switch.go
	discarded     atomic.Bool                     // H: the candidate is not used
	linkRefused   atomic.Bool                     // H: Cloudflare refused masque.device, see h_link_device.go
	starting      atomic.Bool                     // H: a start is on its way to the tunnel, see Status
	unconfirmed   atomic.Bool                     // H: no data came through the tunnel yet, see h_data_check.go
	fruitless     atomic.Int32                    // H: how often auto mode started over in a row
	raceWake      chan struct{}                   // H: ends waitRaceAgain, see wakeRace
	cutUnnamed    atomic.Bool                     // H: the line was seen to cut before the network had its name
	withoutData   withoutData                     // H: see h_data_check.go
	roamer        atomic.Pointer[portroam.Roamer] // H: of the inner endpoint, nil when it stays on one port, see h_roam.go
	registerWith  hRegister                       // H: tests: instead of the WARP API

	peerPlan  *peerPlan                                         // H: how the profile's peer is reached, see h_peer_plan.go; guarded by mtx
	nat64Last atomic.Pointer[netip.Prefix]                      // H: the NAT64 the last tunnel connected through, see h_nat64.go
	nat64Dial func(ctx context.Context, a netip.AddrPort) error // H: tests: instead of the NAT64 probe through the detour

	rejectCheckAt    atomic.Int64                              // H: unix nanoseconds of the last check of a refused device, see h_device_rejected.go
	checkProfileWith func(profile *warpProfile) (string, bool) // H: tests: instead of profileProblem
}

func NewWARPEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WARPEndpointOptions) (adapter.Endpoint, error) {
	var dependencies []string
	if options.Detour.Tag != "" {
		dependencies = append(dependencies, options.Detour.Tag)
	}
	if options.Profile.Detour != "" {
		dependencies = append(dependencies, options.Profile.Detour)
	}
	uniqueId := options.UniqueIdentifier
	if uniqueId == "" {
		uniqueId = tag
	}
	mode, err := warpMode(&options) //H: wg, awg, masque or auto
	if err != nil {                 //H
		return nil, err //H
	} //H
	if err := validateMASQUEDevice(&options); err != nil { //H: a link device that cannot work fails the config
		return nil, err //H
	} //H
	if err := options.Noise.FakePacket.Validate(); err != nil { //H: a bad template fails the config, not the handshake
		return nil, E.Cause(err, "warp") //H
	} //H
	if err := checkPeerOptions(ctx, logger, mode, &options); err != nil { //H: peer_outside_ranges, nat64, persistent_keepalive_interval
		return nil, err //H
	} //H
	if options.Scanner != nil { //H
		for _, name := range options.Scanner.NoisePresets { //H
			if !warpscan.IsNoisePreset(name) { //H: WireGuard's or MASQUE's
				return nil, E.New("warp: unknown noise preset: ", name) //H
			} //H
		} //H
	} //H
	options.WARPConfig = inlineWARPProfile(ctx, logger, mode, &options) //H: an incomplete profile is not used, see h_validate.go
	warpEndpoint := &WARPEndpoint{
		Adapter:  endpoint.NewAdapter(C.TypeWARP, tag, []string{N.NetworkTCP, N.NetworkUDP}, dependencies),
		ctx:      ctx,                                    //H
		router:   router,                                 //H
		logger:   logger,                                 //H
		tag:      tag,                                    //H
		uniqueID: uniqueId,                               //H
		options:  options,                                //H
		done:     make(chan struct{}),                    //H
		mode:     mode,                                   //H
		raceWake: make(chan struct{}, 1),                 //H
		profiles: newWARPProfiles(ctx, logger, uniqueId), //H: read at start, once the cache file is open
	}
	// Do not hold mtx across registration/scan/handshake: Final/dns may dial this
	// endpoint while it starts (extra security), and a held lock deadlocks or stalls
	// urltest. IsReady/Dial see nil until connect installs the inner endpoint.
	warpEndpoint.startHandler = warpEndpoint.start        //H: see h_mode.go
	warpEndpoint.testNow = warpEndpoint.askForTest        //H: see h_test_connected.go
	warpEndpoint.testAgain = warpEndpoint.askForTestAgain //H
	return warpEndpoint, nil
}

// GetWarpProfile registers or reads the device of profile; self is the tag of the endpoint that
// asks, which is not a way to the WARP API (withWARPAPI). //H
func GetWarpProfile(ctx context.Context, self string, profile *option.WARPProfile) (*cloudflare.CloudflareProfile, error) {
	var result *cloudflare.CloudflareProfile
	err := withWARPAPI(ctx, self, profile, func(dialer N.Dialer) error { //H: the same order for every tunnel
		cf, err := GetWarpProfileDialer(ctx, dialer, profile)
		result = cf
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func GetWarpProfileDialer(ctx context.Context, dialer N.Dialer, profile *option.WARPProfile) (*cloudflare.CloudflareProfile, error) {
	api := cloudflare.NewCloudflareApiDetour(ctx, dialer)
	if profile.AuthToken != "" && profile.ID != "" {
		return api.GetProfileWithKey(ctx, profile.AuthToken, profile.ID, profile.PrivateKey) //H: GetProfile has no private key, so the endpoint could not start

	} else {
		return api.CreateProfileLicense(ctx, profile.PrivateKey, profile.License)
	}
}

// retry runs attempt until it succeeds, with a backoff between failures, and reports false when
// the endpoint closes first. //H
func (w *WARPEndpoint) retry(done <-chan struct{}, what string, attempt func() error) bool {
	backoff := retryMin
	for {
		err := attempt()
		if err == nil {
			w.attemptError.Set(nil)
			return true
		}
		err = E.Cause(err, what)
		w.attemptError.Set(err) //H: dials say it while there is no tunnel
		w.logger.ErrorContext(w.ctx, err)
		select {
		case <-w.ctx.Done():
			return false
		case <-done:
			return false
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, retryMax)
	}
}

// The registration of a device is retried with a backoff between these. //H
const (
	retryMin = time.Second
	retryMax = 30 * time.Second
)

// Status is registering while a device is registered; ready only while the peer answers, not
// once the endpoint exists; searching while the scanner looks for an endpoint, and while a start
// is on its way to the tunnel (it chooses the tunnel, reads its device, connects), as it is all
// one search for a way in; reconnecting after it was ready; failed when the config cannot work.
// Over MASQUE, once registered, it is the tunnel's status. Keep top and the lazy endpoint leave
// it alone while it searches (adapter.IsWarming). //H
func (w *WARPEndpoint) Status() adapter.Status {
	status := w.status()
	if status == adapter.StatusConnecting && w.starting.Load() {
		return adapter.StatusSearching
	}
	return status
}

func (w *WARPEndpoint) status() adapter.Status { //H
	if w.failed.Load() {
		return adapter.StatusFailed
	}
	if w.registering.Load() {
		return adapter.StatusRegistering
	}
	if w.selecting.Load() {
		return adapter.StatusSearching // auto mode races the tunnels
	}
	inner := w.currentEndpoint()
	if w.activeMode() == modeMASQUE {
		if inner == nil {
			return adapter.StatusConnecting
		}
		if status := inner.Status(); status != adapter.StatusReady || !w.unconfirmed.Load() {
			return status
		}
		return adapter.StatusConnecting
	}
	if w.scanStatus.IsScanning() {
		return adapter.StatusSearching
	}
	if inner == nil {
		return adapter.StatusConnecting
	}
	return w.tracker.Status(handshakeFresh(inner) && !w.unconfirmed.Load())
}

// fail logs err, after which the endpoint shows as failed: it cannot work as configured. //H
func (w *WARPEndpoint) fail(err error) {
	w.logger.ErrorContext(w.ctx, err)
	w.failError.Set(err) //H
	w.failed.Store(true)
}
func (w *WARPEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		w.scope = scope
		go func() { //H: the box closes the scope, not the endpoint; stop the background work with it
			select {
			case <-scope.Context().Done():
				w.closeOnce.Do(func() { close(w.done) })
				w.endSession()
				w.profiles.release()
			case <-w.done:
			}
		}()
	}
	if stage != adapter.StartStatePostStart {
		return nil
	}
	w.starting.Store(true) //H: searching from now on, not once the goroutine runs
	go w.startHandler()
	go w.testWhenConnected() //H
	return nil
}

func (w *WARPEndpoint) Close() error {
	w.closeOnce.Do(func() { close(w.done) })              //H: stops the failover checks
	w.endSession()                                        //H
	w.profiles.release()                                  //H: its devices go back to the pool
	if w.scope != nil && w.scope.Context().Err() != nil { //H: the closing scope closes the inner endpoint
		return nil //H
	} //H
	w.mtx.Lock()        //H
	inner := w.endpoint //H
	w.mtx.Unlock()      //H
	return adapter.CloseLate(w.scope, inner)
}

func (w *WARPEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	inner := w.currentEndpoint() //H: the failover replaces it
	if inner == nil {
		return nil, w.notReady() //H: why there is no tunnel, not just that there is none
	}
	return inner.DialContext(ctx, network, destination)
}

func (w *WARPEndpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	inner := w.currentEndpoint() //H
	if inner == nil {
		return nil, w.notReady() //H: why there is no tunnel, not just that there is none
	}
	return inner.ListenPacket(ctx, destination)
}

// currentEndpoint returns the inner endpoint, waiting for the first start to finish. //H
func (w *WARPEndpoint) currentEndpoint() adapter.Outbound {
	w.mtx.Lock()
	defer w.mtx.Unlock()
	return w.endpoint
}

// DisplayType names the tunnel WARP uses and the scanner status. //H
func (w *WARPEndpoint) DisplayType() string {
	name := C.DisplayWARPWireGuard
	status := &w.scanStatus
	switch w.activeMode() {
	case "": // auto mode, before it chose
		return C.DisplayWARPAuto
	case modeMASQUE:
		name = C.DisplayWARPMASQUE
		w.mtx.Lock()
		statusOf := w.scanStatusOf
		w.mtx.Unlock()
		status = nil
		if statusOf != nil {
			status = statusOf()
		}
	case modeAWG:
		name = C.DisplayWARPAWG
	}
	return name + status.String()
}

// warpPeerEndpoint picks the address and port of the WARP peer: the configured server and
// server_port when set, otherwise the profile's endpoint host and one of its ports, or the
// port in the host when the profile lists none. //H
func warpPeerEndpoint(config *C.WARPConfig, server option.ServerOptions) (string, uint16, error) {
	if len(config.Peers) == 0 {
		return "", 0, E.New("WARP config has no peers")
	}
	endpoint := config.Peers[0].Endpoint
	address, portString, hasPort := strings.Cut(endpoint.Host, ":")
	var port uint16
	if len(endpoint.Ports) > 0 {
		port = uint16(endpoint.Ports[rand.Intn(len(endpoint.Ports))])
	} else if hasPort {
		parsed, err := strconv.ParseUint(portString, 10, 16)
		if err == nil {
			port = uint16(parsed)
		}
	}
	if server.Server != "" {
		address = server.Server
	} else if !M.ParseAddr(address).IsValid() { //H: the profile's host is a domain
		// use the profile's own address: a domain peer resolves to IPv4 and IPv6, and WireGuard
		// sends to both over one UDP association, which a detour without IPv6 then closes
		if profileAddress := warpProfileAddress(endpoint.V4, endpoint.V6); profileAddress != "" { //H
			address = profileAddress //H
		} //H
	}
	if server.ServerPort != 0 {
		port = server.ServerPort
	}
	if address == "" || port == 0 {
		return "", 0, E.New("WARP config has no peer address or port")
	}
	return address, port, nil
}

// warpInterfaceAddresses returns the tunnel addresses of a WARP config; a missing family is
// skipped, but at least one is required. //H
func warpInterfaceAddresses(config *C.WARPConfig) (badoption.Listable[netip.Prefix], error) {
	var addresses badoption.Listable[netip.Prefix]
	for _, address := range []struct {
		value string
		bits  string
	}{{config.Interface.Addresses.V4, "/32"}, {config.Interface.Addresses.V6, "/128"}} {
		if address.value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(address.value + address.bits)
		if err != nil {
			return nil, E.Cause(err, "parse WARP interface address")
		}
		addresses = append(addresses, prefix)
	}
	if len(addresses) == 0 {
		return nil, E.New("WARP config has no interface address")
	}
	return addresses, nil
}

// warpProfileAddress returns the IP of the profile's IPv4 endpoint, or of its IPv6 one when there
// is no IPv4 one. The endpoints are written as "ip:port" or "[ip]:port". //H
func warpProfileAddress(v4 string, v6 string) string {
	for _, candidate := range []string{v4, v6} {
		if candidate == "" {
			continue
		}
		if addrPort := M.ParseSocksaddr(candidate); addrPort.Addr.IsValid() {
			return addrPort.Addr.String()
		}
	}
	return ""
}
