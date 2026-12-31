package finalmask

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/hiddify/ghost"
	"github.com/sagernet/sing-box/option"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	ghostType = "ghost"

	defaultGhostDelay = 20   // milliseconds
	maxGhostDelay     = 2000 // milliseconds
)

var ghostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)+$`)

// GhostMask shows a filter an allowed server name in the TLS ClientHello, with five bytes of TCP urgent
// data that the server drops: see package ghost. The settings are those of sniSpoof in GFW-knocker's
// Xray-core for its method "ghost".
//
// It must be the last tcp mask, the one next to the socket, under no mask that splits the ClientHello. A
// connection that is not a socket, such as one through a detour, is left as it is: the filter does not
// see its ClientHello.
type GhostMask struct {
	Method string      `json:"method"` // "ghost" when set: another method is not this mask
	SNI    names       `json:"sni"`    // one is picked for each connection
	Delay  *Int32Range `json:"delay"`  // milliseconds between the parts, 20 when unset
	Strict bool        `json:"strict"` // fail in place of sending the real server name
}

// names is a list of server names: an array, or a text with commas.
type names []string

func (n *names) UnmarshalJSON(data []byte) error {
	var list []string
	if json.Unmarshal(data, &list) != nil {
		var text string
		if json.Unmarshal(data, &text) != nil {
			return errors.New("sni must be a name or a list of names")
		}
		list = strings.Split(text, ",")
	}
	*n = nil
	for _, name := range list {
		*n = append(*n, strings.ToLower(strings.TrimSpace(name)))
	}
	return nil
}

func (c *GhostMask) BuildTcpmask() (internet.TCPMask, error) {
	if c.Method != "" && !strings.EqualFold(c.Method, ghostType) {
		return nil, errors.New("unknown method: " + c.Method)
	}
	if len(c.SNI) == 0 {
		return nil, errors.New("sni is required")
	}
	for _, name := range c.SNI {
		if len(name) > ghost.MaxName || !ghostName.MatchString(name) {
			return nil, errors.New("invalid sni: " + name)
		}
	}
	options := ghost.Options{Names: c.SNI, Strict: c.Strict, DelayMin: millis(defaultGhostDelay), DelayMax: millis(defaultGhostDelay)}
	if c.Delay != nil {
		if c.Delay.From < 1 || c.Delay.To > maxGhostDelay {
			return nil, errors.New("delay must be from 1 to 2000 milliseconds")
		}
		options.DelayMin, options.DelayMax = millis(c.Delay.From), millis(c.Delay.To)
	}
	return &ghostTcpmask{options}, nil
}

type ghostTcpmask struct {
	options ghost.Options
}

func (m *ghostTcpmask) WrapConnClient(ctx context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	if !decoy222.OwnSocket(conn) {
		return conn, nil
	}
	return ghost.NewConn(ctx, conn, m.options)
}

// WrapConnServer leaves the connection as it is: only a client sends a ClientHello.
func (m *ghostTcpmask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}

// HasGhost tells whether a ghost mask is among the tcp masks of options.
func HasGhost(options *option.FinalMaskOptions) bool {
	return hasTCPMask(options, ghostType)
}

func hasTCPMask(options *option.FinalMaskOptions, maskType string) bool {
	if options == nil {
		return false
	}
	for _, mask := range options.TCP {
		if strings.EqualFold(mask.Type, maskType) {
			return true
		}
	}
	return false
}

// RefusesFastOpen returns the type of the first tcp mask of options that can not work with TCP Fast Open,
// as it needs a connection before the first write or opens it in its own way, "" without one.
func RefusesFastOpen(options *option.FinalMaskOptions) string {
	for _, maskType := range []string{decoy222Type, ghostType, tcpResetType} {
		if hasTCPMask(options, maskType) {
			return maskType
		}
	}
	return ""
}
