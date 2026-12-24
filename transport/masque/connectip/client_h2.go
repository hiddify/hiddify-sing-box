package connectip

import (
	"bufio" //H
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
)

const h2DatagramCapsuleType uint64 = 0

// DialH2 dials a proxied connection over HTTP/2 CONNECT-IP.
//
// This transport carries proxied packets inside HTTP capsule DATAGRAM frames.
func DialH2(ctx context.Context, client *http.Client, template *uritemplate.Template, additionalHeaders http.Header) (*Conn, *http.Response, error) {
	if len(template.Varnames()) > 0 {
		return nil, nil, errors.New("connect-ip: IP flow forwarding not supported")
	}

	u, err := url.Parse(template.Raw())
	if err != nil {
		return nil, nil, fmt.Errorf("connect-ip: failed to parse URI: %w", err)
	}

	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, u.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, fmt.Errorf("connect-ip: failed to create request: %w", err)
	}
	req.Host = authorityFromURL(u)
	req.ContentLength = -1
	req.Header = make(http.Header)
	for k, v := range additionalHeaders {
		req.Header[k] = v
	}

	rsp, err := client.Do(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, fmt.Errorf("connect-ip: failed to send request: %w", err)
	}
	if rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		_ = pr.Close()
		_ = pw.Close()
		_ = rsp.Body.Close()
		return nil, rsp, fmt.Errorf("connect-ip: server responded with %d", rsp.StatusCode)
	}

	stream := &h2DatagramStream{
		requestBody:  pw,
		responseBody: rsp.Body,
	}
	return newDatagramOnlyConn(stream, nil), rsp, nil
}

func authorityFromURL(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	host := u.Hostname()
	if host == "" {
		return u.Host
	}
	return host + ":443"
}

type h2DatagramStream struct {
	requestBody  *io.PipeWriter
	responseBody io.ReadCloser

	readMu  sync.Mutex
	writeMu sync.Mutex
	hReader *bufio.Reader //H
	hPacket []byte        //H
}

// ReceiveDatagram is in h_receive.go. //H

func (s *h2DatagramStream) SendDatagram(data []byte) error {
	contextID, n, err := quicvarint.Parse(data)
	if err != nil {
		return fmt.Errorf("connect-ip: malformed datagram: %w", err)
	}
	if contextID != 0 {
		return fmt.Errorf("connect-ip: unsupported datagram context ID: %d", contextID)
	}

	frame := make([]byte, 0, 2*quicvarint.Len(0)+len(data[n:]))
	frame = quicvarint.Append(frame, h2DatagramCapsuleType)
	frame = quicvarint.Append(frame, uint64(len(data[n:])))
	frame = append(frame, data[n:]...)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.requestBody.Write(frame)
	if err != nil {
		return fmt.Errorf("connect-ip: failed to send datagram capsule: %w", err)
	}
	return nil
}

func (s *h2DatagramStream) CancelRead(quic.StreamErrorCode)  {}
func (s *h2DatagramStream) CancelWrite(quic.StreamErrorCode) {}

func (s *h2DatagramStream) SetWriteDeadline(time.Time) error { return nil }

func (s *h2DatagramStream) Read(_ []byte) (int, error) {
	return 0, io.EOF
}

func (s *h2DatagramStream) Write(_ []byte) (int, error) {
	return 0, errors.New("connect-ip: control capsules are not supported by this transport")
}

func (s *h2DatagramStream) Close() error {
	_ = s.requestBody.Close()
	return s.responseBody.Close()
}
