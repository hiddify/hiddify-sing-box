package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// Server names of a MASQUE tunnel, besides server_name: server_names are searched as MASQUE
// noises (see h_noise.go), under the noise key serverNameNoisePrefix+name, so they are rated per
// network and the one that got through is kept in the last way as the presets are. A name
// "*.domain" is sent as <label>-<4 hex digits>.domain with a new label for each connect and each
// probe, so a filter that learns one name of the domain does not catch the next.

// serverNameNoisePrefix starts the noise key of a server_names entry; a preset name has no colon.
const serverNameNoisePrefix = "sni:"

// defaultServerNameLabels are the label prefixes of a wildcard server name when
// server_name_labels is empty, as Aether's.
var defaultServerNameLabels = []string{"cdn", "edge", "api", "static", "img", "assets"}

// wildcardSuffixLen is what a wildcard adds after its label: "-" and 4 hex digits.
const wildcardSuffixLen = 5

// parseServerName checks a server name of server_name or server_names, and returns it in lower
// case without a trailing dot. "*.domain" is a wildcard.
func parseServerName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	domain, _ := strings.CutPrefix(name, "*.")
	if _, err := netip.ParseAddr(strings.Trim(domain, "[]")); err == nil {
		return "", E.New("masque: server name ", raw, " is an IP address; give a domain")
	}
	if !isDomainName(domain) {
		return "", E.New("masque: server name ", raw, " is no domain name")
	}
	return name, nil
}

// isDomainName reports a host name of labels of letters, digits, underscores and inner hyphens.
func isDomainName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

func isLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// serverNameLabels are the label prefixes of options' wildcards.
func serverNameLabels(options option.MASQUEOutboundOptions) []string {
	if len(options.ServerNameLabels) == 0 {
		return defaultServerNameLabels
	}
	labels := make([]string, len(options.ServerNameLabels))
	for i, label := range options.ServerNameLabels {
		labels[i] = strings.ToLower(strings.TrimSpace(label))
	}
	return labels
}

// validateServerNames fails a config whose server names cannot be sent: a name that is no
// domain, a wildcard whose names would be too long, a bad label, or no SNI with a ClientHello
// split at the server name.
func validateServerNames(options option.MASQUEOutboundOptions) error {
	labels := serverNameLabels(options)
	longest := 0
	for _, label := range labels {
		if !isLabel(label) || len(label)+wildcardSuffixLen > 63 {
			return E.New("masque: server_name_labels: ", label, " is no DNS label of at most ", 63-wildcardSuffixLen, " letters, digits and hyphens")
		}
		longest = max(longest, len(label))
	}
	names := append([]string{options.ServerName}, options.ServerNames...)
	for i, raw := range names {
		if i == 0 && !isWildcard(strings.TrimSpace(raw)) { // server_name was never checked: an old config keeps it as it is
			continue
		}
		name, err := parseServerName(raw)
		if err != nil {
			return err
		}
		if domain, wildcard := strings.CutPrefix(name, "*."); wildcard && len(domain)+longest+wildcardSuffixLen+1 > 253 {
			return E.New("masque: server name ", raw, " is too long for a label before it")
		}
	}
	tlsOptions := options.MASQUEOutboundTLSOptions
	if tlsOptions.DisableSNI && (tlsOptions.Fragment || tlsOptions.RecordFragment) {
		return E.New("masque: tls.disable_sni cannot be combined with tls.fragment or tls.record_fragment: they split the ClientHello at its server name, and without one it is sent whole; turn one of them off")
	}
	return nil
}

// serverNameNoises are the noises of options' server_names, without the repeats and server_name.
func serverNameNoises(options option.MASQUEOutboundOptions) []string {
	configured := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(options.ServerName), "."))
	if options.ServerName == "" {
		configured = defaultServerName
	}
	seen := map[string]bool{configured: true}
	var noises []string
	for _, raw := range options.ServerNames {
		name, err := parseServerName(raw)
		if err != nil || seen[name] { // checked when the config loaded
			continue
		}
		seen[name] = true
		noises = append(noises, serverNameNoisePrefix+name)
	}
	return noises
}

// serverNameOfNoise is the server name of a server_names noise.
func serverNameOfNoise(noise string) (string, bool) {
	return strings.CutPrefix(noise, serverNameNoisePrefix)
}

// renderServerName is the name to send for name: a new <label>-<4 hex>.domain for a wildcard.
func renderServerName(name string, labels []string) string {
	domain, wildcard := strings.CutPrefix(name, "*.")
	if !wildcard {
		return name
	}
	if len(labels) == 0 {
		labels = defaultServerNameLabels
	}
	var random [6]byte
	_, _ = rand.Read(random[:])
	label := labels[int(binary.BigEndian.Uint32(random[:4])%uint32(len(labels)))]
	return fmt.Sprintf("%s-%04x.%s", label, binary.BigEndian.Uint16(random[4:]), domain)
}

func isWildcard(name string) bool {
	return strings.HasPrefix(name, "*.")
}

// serverNameRotation moves a tunnel without the scanner to the next of its server names (the
// configured one, then server_names) after failoverAfter failed connects in a row on an HTTP
// version, as the scanner would move to another endpoint; it keeps the endpoint.
type serverNameRotation struct {
	ctx    context.Context
	logger log.ContextLogger
	noises *masqueNoises
	names  []string // noises: "" (server_name), then server_names

	access sync.Mutex
	index  map[bool]int // per HTTP/2
}

func newServerNameRotation(ctx context.Context, logger log.ContextLogger, noises *masqueNoises, options option.MASQUEOutboundOptions) *serverNameRotation {
	noises.setLabels(serverNameLabels(options))
	return &serverNameRotation{
		ctx:    ctx,
		logger: logger,
		noises: noises,
		names:  append([]string{""}, serverNameNoises(options)...),
		index:  make(map[bool]int),
	}
}

// needed reports whether the tunnel needs it: with one fixed server name it connects as before.
func (r *serverNameRotation) needed() bool {
	return len(r.names) > 1 || r.noises.isWildcard("")
}

// NextEndpoint takes the next server name of the HTTP version, and keeps the endpoint (nil); see
// masque.TunnelOptions.
func (r *serverNameRotation) NextEndpoint(failed net.Addr, http2 bool) net.Addr {
	if len(r.names) < 2 {
		return nil
	}
	r.access.Lock()
	r.index[http2] = (r.index[http2] + 1) % len(r.names)
	noise := r.names[r.index[http2]]
	r.access.Unlock()
	r.noises.use(http2, noise)
	r.logger.InfoContext(r.ctx, "MASQUE: connects to ", failed, " keep failing, trying ", noiseName(noise), versionSuffix(http2))
	return nil
}
