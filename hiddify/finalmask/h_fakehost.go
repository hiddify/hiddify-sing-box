package finalmask

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/sagernet/sing-box/hiddify/fakehost"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	fakeHost2Type = "fakehost2"

	defaultFirstRequest = "/cdn-cgi/trace"
)

// FakeHost2Mask shows a filter an allowed Host in the HTTP/1.x requests of a connection without TLS: see
// package fakehost. The settings are those of "packets": "fakehost2" in the fragment of a freedom outbound
// of GFW-knocker's Xray-core; the rest of that fragment is ignored there and here.
type FakeHost2Mask struct {
	Host         string `json:"host1_domain"`
	FirstRequest string `json:"firstRequest"` // a path, /cdn-cgi/trace when unset, or "none"
}

func (c *FakeHost2Mask) BuildTcpmask() (internet.TCPMask, error) {
	if c.Host == "" {
		return nil, errors.New("host1_domain is required")
	}
	if !isVisibleASCII(c.Host) || strings.ContainsAny(c.Host, "/@?#") {
		return nil, errors.New("invalid host1_domain: " + c.Host)
	}
	options := fakehost.Options{Host: c.Host, FirstRequest: c.FirstRequest}
	switch {
	case c.FirstRequest == "":
		options.FirstRequest = defaultFirstRequest
	case strings.EqualFold(c.FirstRequest, "none"):
		options.FirstRequest = ""
	case !strings.HasPrefix(c.FirstRequest, "/") || !isVisibleASCII(c.FirstRequest):
		return nil, errors.New(`firstRequest must be a path or "none": ` + c.FirstRequest)
	}
	return &fakeHost2Tcpmask{options}, nil
}

// isVisibleASCII is for what goes into a request as it is: no space and no line end.
func isVisibleASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) < 0
}

type fakeHost2Tcpmask struct {
	options fakehost.Options
}

func (m *fakeHost2Tcpmask) WrapConnClient(_ context.Context, conn net.Conn, _ *xnet.Destination, _ *internet.MaskDialer) (net.Conn, error) {
	return fakehost.NewConn(conn, m.options), nil
}

// WrapConnServer leaves the connection as it is: an HTTP server reads such requests by itself.
func (m *fakeHost2Tcpmask) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return conn, nil
}
