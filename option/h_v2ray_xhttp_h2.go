package option

import (
	"net/http"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

// V2RayXHTTPH2Params are Xray's h2Params of XHTTP: the fields of net/http's HTTP2Config. One that is
// not set keeps its default, which is Chrome's for the client.
type V2RayXHTTPH2Params struct {
	MaxConcurrentStreams          int                `json:"max_concurrent_streams,omitempty"`
	StrictMaxConcurrentRequests   bool               `json:"strict_max_concurrent_requests,omitempty"`
	MaxDecoderHeaderTableSize     int                `json:"max_decoder_header_table_size,omitempty"`
	MaxEncoderHeaderTableSize     int                `json:"max_encoder_header_table_size,omitempty"`
	MaxReadFrameSize              int                `json:"max_read_frame_size,omitempty"`
	MaxReceiveBufferPerConnection int                `json:"max_receive_buffer_per_connection,omitempty"`
	MaxReceiveBufferPerStream     int                `json:"max_receive_buffer_per_stream,omitempty"`
	SendPingTimeout               badoption.Duration `json:"send_ping_timeout,omitempty"`
	PingTimeout                   badoption.Duration `json:"ping_timeout,omitempty"`
	WriteByteTimeout              badoption.Duration `json:"write_byte_timeout,omitempty"`
	PermitProhibitedCipherSuites  bool               `json:"permit_prohibited_cipher_suites,omitempty"`
}

func (p *V2RayXHTTPH2Params) check() error {
	if p == nil {
		return nil
	}
	for _, value := range []int64{
		int64(p.MaxConcurrentStreams), int64(p.MaxDecoderHeaderTableSize), int64(p.MaxEncoderHeaderTableSize),
		int64(p.MaxReadFrameSize), int64(p.MaxReceiveBufferPerConnection), int64(p.MaxReceiveBufferPerStream),
	} {
		if value < 0 || value > 1<<31-1 {
			return E.New("h2_params: out of range: ", value)
		}
	}
	for _, value := range []badoption.Duration{p.SendPingTimeout, p.PingTimeout, p.WriteByteTimeout} {
		if value < 0 {
			return E.New("h2_params: negative duration: ", value.Build())
		}
	}
	return nil
}

// Build is nil when nothing is set.
func (p *V2RayXHTTPH2Params) Build() *http.HTTP2Config {
	if p == nil {
		return nil
	}
	return &http.HTTP2Config{
		MaxConcurrentStreams:          p.MaxConcurrentStreams,
		StrictMaxConcurrentRequests:   p.StrictMaxConcurrentRequests,
		MaxDecoderHeaderTableSize:     p.MaxDecoderHeaderTableSize,
		MaxEncoderHeaderTableSize:     p.MaxEncoderHeaderTableSize,
		MaxReadFrameSize:              p.MaxReadFrameSize,
		MaxReceiveBufferPerConnection: p.MaxReceiveBufferPerConnection,
		MaxReceiveBufferPerStream:     p.MaxReceiveBufferPerStream,
		SendPingTimeout:               p.SendPingTimeout.Build(),
		PingTimeout:                   p.PingTimeout.Build(),
		WriteByteTimeout:              p.WriteByteTimeout.Build(),
		PermitProhibitedCipherSuites:  p.PermitProhibitedCipherSuites,
	}
}
