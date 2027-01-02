package box_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

const (
	hCheckKey  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	hCheckHex  = "0101010101010101010101010101010101010101010101010101010101010101"
	hCheckUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
	hCheckTo   = `"server": "127.0.0.1", "server_port": 4`
	hCheckTLS  = `"tls": {"enabled": true, "server_name": "example.com", "insecure": true}`
)

// hCheckOutbounds is a config of each outbound type, and of what an outbound may start with it.
var hCheckOutbounds = map[string][]string{
	C.TypeDirect:          {`{}`, `{"mend": {"enabled": true, "password": "p"}}`},
	C.TypeBridge:          {`{"interface": "lo"}`},
	C.TypeBlock:           {`{}`},
	C.TypeSelector:        {`{"outbounds": ["direct"]}`},
	C.TypeURLTest:         {`{"outbounds": ["direct"]}`},
	C.TypeBalancer:        {`{"outbounds": ["direct"], "strategy": "round-robin"}`},
	C.TypeFallback:        {`{"outbounds": ["direct"]}`},
	C.TypeSOCKS:           {`{` + hCheckTo + `}`},
	C.TypeHTTP:            {`{` + hCheckTo + `}`},
	C.TypeShadowsocks:     {`{` + hCheckTo + `, "method": "aes-128-gcm", "password": "p", "multiplex": {"enabled": true}}`},
	C.TypeSnell:           {`{` + hCheckTo + `, "psk": "0123456789abcdef", "version": 4}`},
	C.TypeVMess:           {`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "packet_encoding": "xudp", "multiplex": {"enabled": true}}`},
	C.TypeTrojan:          {`{` + hCheckTo + `, "password": "p", ` + hCheckTLS + `, "transport": {"type": "grpc"}}`},
	C.TypeNaive:           {`{` + hCheckTo + `, "username": "u", "password": "p", ` + hCheckTLS + `}`},
	C.TypeTor:             {`{}`},
	C.TypeSSH:             {`{` + hCheckTo + `, "user": "u", "password": "p"}`},
	C.TypeShadowTLS:       {`{` + hCheckTo + `, "version": 3, "password": "p", ` + hCheckTLS + `}`},
	C.TypeAnyTLS:          {`{` + hCheckTo + `, "password": "p", ` + hCheckTLS + `}`},
	C.TypeMieru:           {`{"server": "127.0.0.1", "portBindings": [{"protocol": "TCP", "port": 4}], "username": "u", "password": "p"}`},
	C.TypePsiphon:         {`{"data_directory": "DIR"}`},
	C.TypeDNSTT:           {`{"pubkey": "` + hCheckHex + `", "domain": "t.example.com", "resolvers": ["127.0.0.1:4"], "smart_pool": {"enabled": true}}`},
	C.TypeMasterDNS:       {`{"key": "` + hCheckHex + `", "domains": ["t.example.com"], "resolvers": ["127.0.0.1:4"], "smart_pool": {"enabled": true}}`},
	C.TypeSoar:            {`{"public_key": "` + hCheckHex + `", "domain": "t.example.com", "resolvers": ["127.0.0.1:4"], "smart_pool": {"enabled": true}}`},
	C.TypeGooseRelay:      {`{"script_keys": ["k"], "tunnel_key": "` + hCheckHex + `"}`},
	C.TypeXray:            {`{"xconfig": {"outbounds": [{"protocol": "freedom"}]}}`},
	C.TypeSudoku:          {`{` + hCheckTo + `, "key": "k", "multiplex": "on"}`},
	C.TypeCall:            {`{"platform": "telemost", "join_link": "https://example.com/j/1"}`},
	C.TypeShadowQUIC:      {`{` + hCheckTo + `, "username": "u", "password": "p", "server_name": "example.com", "alpn": ["h3"]}`},
	C.TypeTrustTunnel:     {`{` + hCheckTo + `, "username": "u", "password": "p", "health_check": true, ` + hCheckTLS + `}`, `{` + hCheckTo + `, "username": "u", "password": "p", "quic": true, "health_check": true, ` + hCheckTLS + `}`},
	C.TypeHysteria:        {`{` + hCheckTo + `, "up_mbps": 10, "down_mbps": 10, "auth_str": "p", ` + hCheckTLS + `}`},
	C.TypeHysteria2:       {`{` + hCheckTo + `, "password": "p", ` + hCheckTLS + `}`},
	C.TypeTUIC:            {`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", ` + hCheckTLS + `}`},
	C.TypeJuicity:         {`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "password": "p", ` + hCheckTLS + `}`},
	C.TypeTailcat:         {`{"server_public_key": "` + hCheckKey + `", "server_disco_key": "` + hCheckKey + `"}`},
	C.TypeLegacyWireGuard: {`{` + hCheckTo + `, "local_address": ["10.0.0.2/32"], "private_key": "` + hCheckKey + `", "peer_public_key": "` + hCheckKey + `"}`},
	C.TypeBond: {
		`{"outbounds": [{"outbound": {"type": "mieru", "server": "127.0.0.1", "portBindings": [{"protocol": "TCP", "port": 4}], "username": "u", "password": "p"}, "download_ratio": 50, "upload_ratio": 50, "count": 2}]}`,
	},
	C.TypeVLESS: {
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `"}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "ws"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "http"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "httpupgrade"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "xhttp"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "mkcp"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "xdrive", "service": "local", "remote_folder": "DIR"}}`,
		`{` + hCheckTo + `, "uuid": "` + hCheckUUID + `", "transport": {"type": "quic"}, ` + hCheckTLS + `}`,
	},
}

// hCheckEndpoints is the same of the endpoints that make a tunnel.
var hCheckEndpoints = map[string][]string{
	C.TypeWireGuard:    {`{"address": ["10.0.0.2/32"], "private_key": "` + hCheckKey + `", "peers": [{"address": "127.0.0.1", "port": 4, "public_key": "` + hCheckKey + `", "allowed_ips": ["0.0.0.0/0"]}]}`},
	C.TypeAwg:          {`{"address": ["10.0.0.2/32"], "private_key": "` + hCheckKey + `", "peers": [{"address": "127.0.0.1", "port": 4, "public_key": "` + hCheckKey + `", "allowed_ips": ["0.0.0.0/0"]}]}`},
	C.TypeWARP:         {`{}`, `{"mode": "auto"}`, `{"mode": "masque"}`},
	C.TypeMASQUEClient: {`{` + hCheckTo + `, ` + hCheckTLS + `}`},
	C.TypeOpenConnect:  {`{"server": "https://127.0.0.1:4", "username": "u", "password": "p"}`},
	C.TypeSSTPClient:   {`{` + hCheckTo + `, "username": "u", "password": "p", ` + hCheckTLS + `}`},
	C.TypePPPoEClient:  {`{"interface": "lo", "username": "u", "password": "p"}`},
	C.TypeTunnelClient: {`{"uuid": "` + hCheckUUID + `", "key": "` + hCheckUUID + `", "outbound": {"type": "mieru", "server": "127.0.0.1", "portBindings": [{"protocol": "TCP", "port": 4}], "username": "u", "password": "p"}}`},
}

// A box that is made to check a config, and never started, leaves nothing running when it is closed: hiddify-core
// checks every profile it reads and every config before a hot reload. Whatever an outbound starts when it is created
// has to end with its Close, also when a hold loaded it for a lazy one.
func TestH_CheckedConfigLeavesNothing(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	hCheckOutbounds[C.TypeMASQUE] = []string{`{"device": {"private_key": "` + base64.StdEncoding.EncodeToString(der) + `", "ipv4": "172.16.0.2", "endpoint_v4": "127.0.0.1:4"}}`}
	check := func(kind string, types []string, configs map[string][]string) {
		for _, componentType := range types {
			for i, config := range configs[componentType] {
				t.Run(kind+"/"+componentType+"/"+strconv.Itoa(i), func(t *testing.T) {
					hCheckLeavesNothing(t, kind, componentType, config)
				})
			}
		}
	}
	types := include.OutboundRegistry().OptionTypes()
	for _, outboundType := range types {
		switch outboundType {
		case C.TypeHInvalidConfig, C.TypeHLazy: // made by the box itself
		case C.TypeShadowsocksR, C.TypeWireGuard: // removed
		default:
			require.NotEmpty(t, hCheckOutbounds[outboundType], "%s: a new outbound type needs a config here", outboundType)
		}
	}
	check("outbounds", types, hCheckOutbounds)
	check("endpoints", slices.Sorted(maps.Keys(hCheckEndpoints)), hCheckEndpoints)
}

func hCheckLeavesNothing(t *testing.T, kind string, componentType string, config string) {
	component := map[string]any{"type": componentType, "tag": "checked"}
	config = strings.ReplaceAll(config, "DIR", filepath.ToSlash(t.TempDir()))
	require.NoError(t, json.Unmarshal([]byte(config), &component))
	content, err := json.Marshal(component)
	require.NoError(t, err)
	extra := `,` + string(content) + `]`
	if kind == "endpoints" {
		extra = `], "endpoints": [` + string(content) + `]`
	}
	config = `{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct"}` + extra + `}`
	before := runtime.NumGoroutine()
	for range 4 {
		ctx, cancel := context.WithCancel(include.Context(context.Background()))
		instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config)})
		if err != nil && strings.Contains(err.Error(), "included in this build") {
			cancel()
			t.Skip(err)
		}
		if componentType == C.TypeXray { // not implemented yet: it fails, and leaves nothing either
			require.Error(t, err)
			cancel()
			continue
		}
		require.NoError(t, err)
		require.NoError(t, instance.Close())
		require.NoError(t, instance.Close(), "closed twice")
		cancel()
	}
	if hGoroutinesBackTo(before) {
		return
	}
	var stacks bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&stacks, 1)
	t.Fatalf("%d goroutines before, %d after 4 checks:\n%s", before, runtime.NumGoroutine(), stacks.String())
}

func hGoroutinesBackTo(before int) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if runtime.NumGoroutine() <= before {
			return true
		}
	}
	return false
}

// The same for what a hold loaded before the start, and for a box that could not be created.
func TestH_CheckedConfigLeavesNothingHeld(t *testing.T) {
	const mieru = `"server": "127.0.0.1", "portBindings": [{"protocol": "TCP", "port": 4}], "username": "u", "password": "p"`
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, `{
		"log": {"disabled": true},
		"outbounds": [{"type": "mieru", "tag": "held", "lazy": true, `+mieru+`}]
	}`)})
	require.NoError(t, err)
	_, _, err = hOutbound(t, instance, "held").(adapter.HeldLazy).Hold()
	require.NoError(t, err)
	require.Greater(t, runtime.NumGoroutine(), before, "nothing was started: the test tests nothing")
	require.NoError(t, instance.Close())
	require.True(t, hGoroutinesBackTo(before), "a held lazy outbound stays")

	_, err = box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, `{
		"log": {"disabled": true},
		"outbounds": [{"type": "mieru", "tag": "a", `+mieru+`}],
		"route": {"final": "missing"}
	}`)})
	require.Error(t, err)
	require.True(t, hGoroutinesBackTo(before), "a box that could not be created leaves its outbounds")
}
