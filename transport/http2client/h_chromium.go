package http2client

import (
	"net/http"
	"net/url"
	"slices"

	"github.com/sagernet/sing-box/hiddify/h2window"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// With Config.HChromium a connection opens and goes on as Chromium's do, for whoever sees inside the TLS (a
// CDN, a reverse proxy): SETTINGS and their order, the windows and when they are given back, the order of the
// pseudo-headers and headers, the priority of a request and the size of DATA. The numbers are those of Xray's
// common/http2 (XTLS/Xray-core#7674, #7733), which XHTTP uses; h_chromium_test.go compares the two on the wire.
//
// A stream may have 6 MB that nobody has read yet, as in Chromium. Where memory is short (h2window.Enabled)
// h2window puts its own smaller window in the SETTINGS, and gives back what is read at once: the server would
// wait for ever for half of 6 MB.
const (
	hChromiumHeaderTable  = 64 << 10
	hChromiumStreamWindow = 6 << 20
	hChromiumConnWindow   = 15 << 20
	hChromiumHeaderList   = 256 << 10
	// hChromiumData is Chromium's largest DATA: with the frame's header it is one full TLS record.
	hChromiumData = frameSize - frameHeaderSize
	// hChromiumWeight is that of a fetch(), urgency 1, minus one as it is on the wire.
	hChromiumWeight = 219
	priorityLen     = 5
)

func (c *Config) hSetDefaults() {
	if !c.HChromium {
		return
	}
	if c.StreamReceiveWindow == 0 {
		c.StreamReceiveWindow = hChromiumStreamWindow
	}
	if c.ConnectionReceiveWindow == 0 {
		c.ConnectionReceiveWindow = hChromiumConnWindow
	}
}

func (c *Config) hSettings(settings ...http2.Setting) []http2.Setting {
	if !c.HChromium {
		return settings
	}
	return []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: hChromiumHeaderTable},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingInitialWindowSize, Val: uint32(c.StreamReceiveWindow)},
		{ID: http2.SettingMaxHeaderListSize, Val: hChromiumHeaderList},
	}
}

// hHeaderTable is the size of the table for the headers of the server, which the SETTINGS allow it.
func (c *Config) hHeaderTable() uint32 {
	if c.HChromium {
		return hChromiumHeaderTable
	}
	return 4096
}

func (c *Config) hMaxData() int64 {
	if c.HChromium {
		return hChromiumData
	}
	return frameSize
}

// hWindow is a window that is given back as Chromium does, once half of it was read. As in Xray it is a
// little less than half, or only half of the window would ever be on the way.
func (c *Config) hWindow(size uint64) receiveWindow {
	window := receiveWindow{available: int(size)}
	if c.HChromium {
		window.hold = window.available/2 - window.available/64
	}
	return window
}

func (c *Config) hStreamWindow() receiveWindow {
	window := c.hWindow(c.StreamReceiveWindow)
	if h2window.Enabled {
		window.hold = 0
	}
	return window
}

// hChromiumOrder is the order of the headers of a fetch(). Others go after cache-control.
var hChromiumOrder = []string{
	"pragma", "cache-control", "", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "dnt", "content-type", "sec-ch-ua-mobile",
	"accept", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer", "accept-encoding", "accept-language",
	"cookie", "priority",
}

func hChromiumFields(fields []hpack.HeaderField) []hpack.HeaderField {
	rank := func(name string) int {
		if i := slices.Index(hChromiumOrder, name); i >= 0 {
			return i
		}
		return slices.Index(hChromiumOrder, "")
	}
	sorted := slices.Clone(fields)
	slices.SortStableFunc(sorted, func(a, b hpack.HeaderField) int {
		if by := rank(a.Name) - rank(b.Name); by != 0 || a.Name == b.Name {
			return by
		}
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	return sorted
}

func (w *frameWriter) hWriteChromium(id uint32, request Request) error {
	w.headers.Reset()
	w.encoder.WriteField(hpack.HeaderField{Name: ":method", Value: request.Method})
	w.encoder.WriteField(hpack.HeaderField{Name: ":authority", Value: request.Authority})
	if request.Method != http.MethodConnect || request.Protocol != "" {
		w.encoder.WriteField(hpack.HeaderField{Name: ":scheme", Value: request.Scheme})
		w.hWritePath(request.Path)
	}
	if request.Protocol != "" {
		w.encoder.WriteField(hpack.HeaderField{Name: ":protocol", Value: request.Protocol})
	}
	for _, field := range hChromiumFields(request.Header.fields) {
		w.encoder.WriteField(field)
	}
	err := w.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: w.headers.Next(frameSize - priorityLen),
		EndHeaders:    w.headers.Len() == 0,
		// next to open streams it is an equal sibling, so that it does not take their place
		Priority: http2.PriorityParam{Exclusive: request.hAlone, Weight: hChromiumWeight},
	})
	for err == nil && w.headers.Len() > 0 {
		fragment := w.headers.Next(frameSize)
		err = w.WriteContinuation(id, w.headers.Len() == 0, fragment)
	}
	return err
}

// hWritePath writes :path as Chromium does, not for the table of the headers that come again, and with the first
// :path of the static table. The encoder of x/net can only write "never indexed" in place of "not indexed".
func (w *frameWriter) hWritePath(path string) {
	if path == "/" || path == "/index.html" {
		w.encoder.WriteField(hpack.HeaderField{Name: ":path", Value: path})
		return
	}
	at := w.headers.Len()
	w.encoder.WriteField(hpack.HeaderField{Name: ":path", Value: path, Sensitive: true})
	w.headers.Bytes()[at] = 0x04
}

// hWakePing starts the PINGs again that Config.HPingOnlyWithStreams stopped when the last stream ended.
func (cc *clientConn) hWakePing() {
	if cc.config.HPingOnlyWithStreams && cc.pingTimer != nil && !cc.pingPending && len(cc.streams) == 1 {
		cc.pingTimer.Reset(cc.config.SendPingTimeout)
	}
}

// hGRPCStatus is the error a gRPC server ended a stream with, such as a path it does not know: it answers
// with the HTTP status 200 all the same, and the proxy connection just ended.
func hGRPCStatus(frame *http2.MetaHeadersFrame) error {
	var status, message string
	for _, field := range frame.RegularFields() {
		switch field.Name {
		case "grpc-status":
			status = field.Value
		case "grpc-message":
			message = field.Value
		}
	}
	if status == "" || status == "0" {
		return nil
	}
	if unescaped, err := url.PathUnescape(message); err == nil {
		message = unescaped
	}
	return E.New("gRPC status ", status, ": ", message)
}
