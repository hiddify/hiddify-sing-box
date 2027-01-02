package constant

const (
	TypeTun                = "tun"
	TypeRedirect           = "redirect"
	TypeTProxy             = "tproxy"
	TypeDirect             = "direct"
	TypeBridge             = "bridge"
	TypeBlock              = "block"
	TypeDNS                = "dns"
	TypeSOCKS              = "socks"
	TypeHTTP               = "http"
	TypeMixed              = "mixed"
	TypeShadowsocks        = "shadowsocks"
	TypeSnell              = "snell"
	TypeVMess              = "vmess"
	TypeTrojan             = "trojan"
	TypeNaive              = "naive"
	TypeWireGuard          = "wireguard"
	TypeLegacyWireGuard    = "wireguard_legacy" //H
	TypeHysteria           = "hysteria"
	TypeTor                = "tor"
	TypeSSH                = "ssh"
	TypeShadowTLS          = "shadowtls"
	TypeAnyTLS             = "anytls"
	TypeShadowsocksR       = "shadowsocksr"
	TypeVLESS              = "vless"
	TypeTUIC               = "tuic"
	TypeHysteria2          = "hysteria2"
	TypeIKEv2Client        = "ikev2-client"
	TypeIKEv2Server        = "ikev2-server"
	TypeSSTPClient         = "sstp-client"
	TypeSSTPServer         = "sstp-server"
	TypePPPoEClient        = "pppoe-client" //H
	TypeOpenConnect        = "openconnect"
	TypeOpenVPNClient      = "openvpn-client"
	TypeOpenVPNServer      = "openvpn-server"
	TypeMASQUEClient       = "masque-client"
	TypeMASQUEServer       = "masque-server"
	TypeTailscale          = "tailscale"
	TypeTailcat            = "tailcat"
	TypeNetBird            = "netbird"
	TypeCloudflared        = "cloudflared"
	TypeDERP               = "derp"
	TypeResolved           = "resolved"
	TypeSSMAPI             = "ssm-api"
	TypeDHCPServer         = "dhcp-server" //H
	TypeAPI                = "api"
	TypeCCM                = "ccm"
	TypeOCM                = "ocm"
	TypeOOMKiller          = "oom-killer"
	TypeUSBIPServer        = "usbip-server"
	TypeUSBIPClient        = "usbip-client"
	TypeHysteriaRealm      = "hysteria-realm"
	TypeACME               = "acme"
	TypeCloudflareOriginCA = "cloudflare-origin-ca"
	TypeWARP               = "warp"
	TypeMieru              = "mieru"
	TypeMASQUE             = "masque"
	TypePsiphon            = "psiphon"
	TypeTunnelClient       = "tunnel_client"
	TypeTunnelServer       = "tunnel_server"

	TypeHInvalidConfig = "hinvalid"   //H
	TypeHLazy          = "hlazy"      //H: the outbound that stands for a lazy one, see option.HLazyOptions
	TypeXray           = "xray"       //H
	TypeCustom         = "custom"     //H
	TypeAwg            = "awg"        //H
	TypeBalancer       = "balancer"   //H
	TypeFallback       = "fallback"   //H
	TypeSudoku         = "sudoku"     //H
	TypeShadowQUIC     = "shadowquic" //H
	TypeJuicity        = "juicity"    //H
	TypeBond           = "bond"       //H
	TypeCall           = "call"       //H
	TypeDNSTT          = "dnstt"      //H
	TypeGooseRelay     = "gooserelay" //H
	TypeMasterDNS      = "masterdns"  //H
	TypeSoar           = "soar"       //H
	TypeTrustTunnel    = "trusttunnel"
)

const (
	TypeSelector = "selector"
	TypeURLTest  = "urltest"
)

// Display names of a warp endpoint, and of a masque outbound to WARP, by tunnel. //H
const (
	DisplayWARPWireGuard = "WARP · WG"
	DisplayWARPAWG       = "WARP · AWG"
	DisplayWARPMASQUE    = "WARP · MASQUE"
	DisplayWARPAuto      = "WARP · Auto" // auto mode, before it chose a tunnel
)

func ProxyDisplayName(proxyType string) string {
	switch proxyType {
	case TypeTun:
		return "TUN"
	case TypeRedirect:
		return "Redirect"
	case TypeTProxy:
		return "TProxy"
	case TypeDirect:
		return "Direct"
	case TypeBridge:
		return "Bridge"
	case TypeBlock:
		return "Block"
	case TypeDNS:
		return "DNS"
	case TypeSOCKS:
		return "SOCKS"
	case TypeHTTP:
		return "HTTP"
	case TypeMixed:
		return "Mixed"
	case TypeShadowsocks:
		return "Shadowsocks"
	case TypeSnell:
		return "Snell"
	case TypeVMess:
		return "VMess"
	case TypeTrojan:
		return "Trojan"
	case TypeNaive:
		return "Naive"
	case TypeWireGuard:
		return "WireGuard"
	case TypeHysteria:
		return "Hysteria"
	case TypeTor:
		return "Tor"
	case TypeSSH:
		return "SSH"
	case TypeShadowTLS:
		return "ShadowTLS"
	case TypeShadowsocksR:
		return "ShadowsocksR"
	case TypeVLESS:
		return "VLESS"
	case TypeTUIC:
		return "TUIC"
	case TypeHysteria2:
		return "Hysteria2"
	case TypeAnyTLS:
		return "AnyTLS"
	case TypeIKEv2Client:
		return VPNIKEv2 + " Client"
	case TypeIKEv2Server:
		return VPNIKEv2 + " Server"
	case TypeSSTPClient:
		return VPNSSTP + " Client"
	case TypeSSTPServer:
		return VPNSSTP + " Server"
	case TypePPPoEClient: //H
		return VPNPPPoE + " Client" //H
	case TypeOpenConnect:
		return VPNOpenConnect
	case TypeOpenVPNClient:
		return VPNOpenVPN + " Client"
	case TypeOpenVPNServer:
		return VPNOpenVPN + " Server"
	case TypeMASQUEClient:
		return "MASQUE Client"
	case TypeMASQUEServer:
		return "MASQUE Server"
	case TypeTailscale:
		return "Tailscale"
	case TypeTailcat:
		return "Tailcat"
	case TypeNetBird:
		return "NetBird"
	case TypeCloudflared:
		return "Cloudflared"
	case TypeWARP:
		return "WARP"
	case TypeMieru:
		return "Mieru"
	case TypeMASQUE:
		return "MASQUE"
	case TypePsiphon:
		return "Psiphon"
	case TypeHInvalidConfig:
		return "Invalid"
	case TypeXray:
		return "xray"
	case TypeCustom:
		return "custom"
	case TypeTunnelClient:
		return "Tunnel Client"
	case TypeTunnelServer:
		return "Tunnel Server"
	case TypeAwg:
		return "Awg"
	case TypeBalancer:
		return "Balancer"
	case TypeFallback: //H
		return "Fallback" //H
	case TypeJuicity: //H
		return "Juicity" //H
	case TypeSudoku: //H
		return "Sudoku" //H
	case TypeShadowQUIC: //H
		return "ShadowQUIC" //H
	case TypeBond: //H
		return "Bond" //H
	case TypeCall: //H
		return "Call" //H
	case TypeDNSTT:
		return "DNSTT"
	case TypeGooseRelay:
		return "GooseRelay"
	case TypeMasterDNS: //H
		return "MasterDNS" //H
	case TypeSoar: //H
		return "Soar" //H
	case TypeTrustTunnel:
		return "TrustTunnel"
	case TypeSelector:
		return "Selector"
	case TypeURLTest:
		return "URLTest"
	default:
		return "Unknown"
	}
}

const DefaultBrowserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"

const URLTestModeFailover = "failover" //H: keep the selected member until it fails
