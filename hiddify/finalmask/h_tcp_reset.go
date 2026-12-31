package finalmask

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/hiddify/tcpreset"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	tcpResetType = "tcp-reset"

	defaultResetKeepAlive = 5 // seconds
	maxResetKeepAlive     = 3600
)

// TCPResetMask makes a filter forget the connection, by a reset that only the filter sees: see package
// tcpreset. The settings are those of sockopt.tcpReset in GFW-knocker's Xray-core. It changes how the
// socket is opened and none of its bytes, so its place among the tcp masks does not matter.
type TCPResetMask struct {
	Method    string   `json:"method"`    // "ttl" (default) or "seq"
	TTL       resetTTL `json:"ttl"`       // of the reset, for "ttl"; "auto" (default) measures it
	Strict    bool     `json:"strict"`    // fail in place of a usual connection
	KeepAlive *int     `json:"keepAlive"` // seconds between keep-alives
}

// resetTTL is a number, or 0 for "auto".
type resetTTL int

func (t *resetTTL) UnmarshalJSON(data []byte) error {
	text := strings.Trim(string(data), `"`)
	if text == "null" || strings.EqualFold(text, "auto") {
		*t = 0
		return nil
	}
	ttl, err := strconv.ParseUint(text, 10, 8)
	if err != nil || ttl == 0 {
		return errors.New(`ttl must be "auto" or from 1 to 255`)
	}
	*t = resetTTL(ttl)
	return nil
}

func (c *TCPResetMask) build() (*tcpreset.Options, error) {
	options := &tcpreset.Options{Method: strings.ToLower(c.Method), TTL: int(c.TTL), Strict: c.Strict, KeepAlive: defaultResetKeepAlive * time.Second}
	switch options.Method {
	case "":
		options.Method = tcpreset.MethodTTL
	case tcpreset.MethodTTL:
	case tcpreset.MethodSeq:
		if c.TTL != 0 {
			return nil, errors.New("ttl is for the method ttl")
		}
	default:
		return nil, errors.New("unknown method " + c.Method + `, want "ttl" or "seq"`)
	}
	if c.KeepAlive != nil {
		if *c.KeepAlive < 1 || *c.KeepAlive > maxResetKeepAlive {
			return nil, errors.New("keepAlive must be from 1 to 3600 seconds")
		}
		options.KeepAlive = time.Duration(*c.KeepAlive) * time.Second
	}
	if c.Strict && !tcpreset.Supported {
		return nil, errors.New("strict works only on Linux, Android and Windows")
	}
	return options, nil
}

// takeTCPReset builds the tcp-reset item, which is no mask of the bytes and so not one of Xray's masks.
func (m *Masks) takeTCPReset(item option.FinalMaskItem) error {
	if m.reset != nil {
		return E.New("more than one tcp-reset")
	}
	var config TCPResetMask
	if len(item.Settings) > 0 {
		if err := json.Unmarshal(item.Settings, &config); err != nil {
			return E.Cause(err, "parse settings")
		}
	}
	reset, err := config.build()
	m.reset = reset
	return err
}

// TCPReset is how the sockets of TCP connections are opened, nil for the usual way. The dialer that opens
// them has to do it.
func (m *Masks) TCPReset() *tcpreset.Options {
	if m == nil {
		return nil
	}
	return m.reset
}
