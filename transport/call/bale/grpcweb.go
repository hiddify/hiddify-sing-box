package bale

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/transport/call/common"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/protobuf/encoding/protowire"
)

// GRPCError represents a non-zero gRPC-Web status returned by Bale.
type GRPCError struct {
	Code    int
	Message string
}

func (e *GRPCError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("bale grpc error %d: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("bale grpc error %d", e.Code)
}

type Client struct {
	httpClient *http.Client
	baseURL    string
	jwt        string
	sessionID  string
}

func newClient(dialer N.Dialer, cookies []*http.Cookie, jwt string) *Client {
	jar, _ := cookiejar.New(nil)
	if len(cookies) > 0 {
		for _, base := range []string{GRPCBase, FallbackGRPCBase} {
			if u, err := url.Parse(base); err == nil {
				jar.SetCookies(u, cookies)
			}
		}
	}
	baseClient := common.HttpClient(dialer)
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: baseClient.Transport,
		Jar:       jar,
	}
	return &Client{
		httpClient: hc,
		baseURL:    GRPCBase,
		jwt:        jwt,
		sessionID:  strconv.FormatInt(time.Now().UnixMilli(), 10),
	}
}

func (c *Client) exportedCookies() []*http.Cookie {
	if c.httpClient.Jar == nil {
		return nil
	}
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return nil
	}
	return c.httpClient.Jar.Cookies(u)
}

func (c *Client) unary(ctx context.Context, service, method string, reqProto []byte) ([]byte, error) {
	frame := make([]byte, 5+len(reqProto))
	frame[0] = 0 // uncompressed grpc-web data frame
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(reqProto)))
	copy(frame[5:], reqProto)

	endpoint := strings.TrimRight(c.baseURL, "/") + "/" + service + "/" + method
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", common.UserAgent)
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	req.Header.Set("Accept", "application/grpc-web+proto")
	req.Header.Set("X-Grpc-Web", "1")
	req.Header.Set("Origin", Origin)
	req.Header.Set("Referer", Origin+"/")
	req.Header.Set("app_version", AppVersion)
	req.Header.Set("mt_app_version", AppVersion)
	req.Header.Set("browser_type", "1")
	req.Header.Set("mt_browser_type", "1")
	req.Header.Set("os_type", "1")
	req.Header.Set("mt_os_type", "1")
	req.Header.Set("session_id", c.sessionID)
	req.Header.Set("mt_session_id", c.sessionID)
	if c.jwt != "" {
		req.Header.Set("Authorization", "Bearer "+c.jwt)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bale: %s/%s: %w", service, method, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("bale: %s/%s read: %w", service, method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bale: %s/%s http %s: %s", service, method, resp.Status, common.BodySnippet(body))
	}

	if st := resp.Header.Get("grpc-status"); st != "" && st != "0" {
		code, _ := strconv.Atoi(st)
		return nil, &GRPCError{Code: code, Message: resp.Header.Get("grpc-message")}
	}

	msg, trailers, err := decodeGRPCWebFrames(body)
	if err != nil {
		return nil, fmt.Errorf("bale: %s/%s: %w", service, method, err)
	}
	if st := trailers["grpc-status"]; st != "" && st != "0" {
		code, _ := strconv.Atoi(st)
		return nil, &GRPCError{Code: code, Message: trailers["grpc-message"]}
	}
	return msg, nil
}

func decodeGRPCWebFrames(body []byte) (msg []byte, trailers map[string]string, err error) {
	trailers = make(map[string]string)
	pos := 0
	for pos < len(body) {
		if pos+5 > len(body) {
			return nil, nil, fmt.Errorf("truncated grpc-web frame header")
		}
		flag := body[pos]
		n := int(binary.BigEndian.Uint32(body[pos+1 : pos+5]))
		pos += 5
		if pos+n > len(body) {
			return nil, nil, fmt.Errorf("truncated grpc-web frame payload")
		}
		payload := body[pos : pos+n]
		pos += n

		if flag&0x80 != 0 {
			for _, line := range strings.Split(string(payload), "\r\n") {
				if line == "" {
					continue
				}
				k, v, ok := strings.Cut(line, ":")
				if ok {
					trailers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				}
			}
		} else if msg == nil {
			msg = payload
		}
	}
	return msg, trailers, nil
}

// Protobuf wire helpers for Bale messages.
func appendTag(b []byte, num protowire.Number, typ protowire.Type) []byte {
	return protowire.AppendTag(b, num, typ)
}

func appendString(b []byte, num protowire.Number, v string) []byte {
	if v == "" {
		return b
	}
	b = appendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, v)
}

func appendBytes(b []byte, num protowire.Number, v []byte) []byte {
	if len(v) == 0 {
		return b
	}
	b = appendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func appendVarint(b []byte, num protowire.Number, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func appendBool(b []byte, num protowire.Number, v bool) []byte {
	if !v {
		return b
	}
	return appendVarint(b, num, 1)
}

func appendStringValue(b []byte, num protowire.Number, v string) []byte {
	inner := appendString(nil, 1, v)
	b = appendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, inner)
}

func appendBoolValue(b []byte, num protowire.Number, v bool) []byte {
	var inner []byte
	if v {
		inner = appendBool(inner, 1, true)
	}
	b = appendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, inner)
}

func decodeStringValue(b []byte) (string, error) {
	var out string
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			v, vn := protowire.ConsumeString(b)
			if vn < 0 {
				return "", protowire.ParseError(vn)
			}
			out = v
			b = b[vn:]
		} else {
			vn := protowire.ConsumeFieldValue(num, typ, b)
			if vn < 0 {
				return "", protowire.ParseError(vn)
			}
			b = b[vn:]
		}
	}
	return out, nil
}
