package urltest

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// URLTestTransfer moves upload bytes up and download bytes down through detour, by the speed test
// contract at endpoint (a base URL): POST <endpoint>/__up with the upload as its body, then GET
// <endpoint>/__down?bytes=<download>, read to its end; a direction of 0 bytes is skipped. It fails
// unless each one made answers 2xx and the download brings every byte: an outbound that answers a
// URL test but stalls past its first kilobytes fails here. The deadline is ctx's.
func URLTestTransfer(ctx context.Context, endpoint string, detour N.Dialer, upload, download int) error {
	if detour == nil {
		return E.New("urltest dialer is nil")
	}
	endpoint = strings.TrimRight(endpoint, "/")
	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return detour.DialContext(ctx, network, M.ParseSocksaddr(addr))
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
			MaxIdleConnsPerHost: 1,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	if upload > 0 {
		if err := transferUp(ctx, &client, endpoint, upload); err != nil {
			return err
		}
	}
	if download > 0 {
		return transferDown(ctx, &client, endpoint, download)
	}
	return nil
}

// TransferRejectedError is a non-2xx answer of the endpoint. The request and its answer went
// through the outbound, so it tells about the endpoint (a rate limit on the exit IP, an outage),
// not about whether the outbound carries data.
type TransferRejectedError struct {
	Direction  string
	StatusCode int
}

func (e *TransferRejectedError) Error() string {
	return e.Direction + ": status " + strconv.Itoa(e.StatusCode)
}

// transferUp sends size bytes with POST <endpoint>/__up and wants a 2xx answer.
func transferUp(ctx context.Context, client *http.Client, endpoint string, size int) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/__up", bytes.NewReader(make([]byte, size)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := client.Do(request)
	if err != nil {
		return E.Cause(err, "upload")
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode/100 != 2 {
		return &TransferRejectedError{Direction: "upload", StatusCode: response.StatusCode}
	}
	return nil
}

// transferDown receives size bytes with GET <endpoint>/__down?bytes=<size> and wants every one.
func transferDown(ctx context.Context, client *http.Client, endpoint string, size int) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/__down?bytes="+strconv.Itoa(size), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return E.Cause(err, "download")
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return &TransferRejectedError{Direction: "download", StatusCode: response.StatusCode}
	}
	received, err := io.Copy(io.Discard, io.LimitReader(response.Body, int64(size)))
	if err != nil {
		return E.Cause(err, "download after ", received, " bytes")
	}
	if received < int64(size) {
		return E.New("download: ", received, " of ", size, " bytes")
	}
	return nil
}
