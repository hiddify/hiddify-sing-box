package bale

import (
	"context"
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
)

const meetService = "bale.meet.v1.Meet"

// GroupCallInfo holds the Bale call identifiers and LiveKit room credentials.
type GroupCallInfo struct {
	ID       int64
	Room     string
	Token    string
	URL      string
	Link     string
	IsPublic bool
}

// GenerateCallLink creates a new public Bale call link via bale.meet.v1.Meet/GenerateCallLink.
func GenerateCallLink(ctx context.Context, meet *wsMeet, title string) (*GroupCallInfo, error) {
	var req []byte
	req = appendBool(req, 1, true) // is_public = true
	if title != "" {
		req = appendStringValue(req, 3, title)
	}
	resp, err := meet.unary(ctx, "GenerateCallLink", req)
	if err != nil {
		return nil, err
	}
	return decodeGroupCallWrapper(resp)
}

// GetCallLinkDetails resolves a Bale meet session code via bale.meet.v1.Meet/GetCallLinkDetails.
func GetCallLinkDetails(ctx context.Context, meet *wsMeet, sessionCode string) (*GroupCallInfo, error) {
	var req []byte
	req = appendString(req, 1, sessionCode)
	resp, err := meet.unary(ctx, "GetCallLinkDetails", req)
	if err != nil {
		return nil, err
	}
	return decodeGroupCallWrapper(resp)
}

// JoinGroupCall joins a Bale group/link call and obtains the LiveKit URL and JWT Token.
func JoinGroupCall(ctx context.Context, meet *wsMeet, callID int64, displayName string) (*GroupCallInfo, error) {
	var req []byte
	req = appendVarint(req, 1, uint64(callID))
	if displayName != "" {
		req = appendStringValue(req, 2, displayName)
	}
	resp, err := meet.unary(ctx, "JoinGroupCall", req)
	if err != nil {
		return nil, err
	}
	return decodeGroupCallWrapper(resp)
}

// LeaveGroupCall leaves (and optionally ends) a Bale group call.
func LeaveGroupCall(ctx context.Context, meet *wsMeet, callID int64, end bool) error {
	if meet == nil {
		return nil
	}
	var req []byte
	req = appendVarint(req, 1, uint64(callID))
	req = appendBool(req, 2, end)
	_, err := meet.unary(ctx, "LeaveGroupCall", req)
	return err
}

func decodeGroupCallWrapper(b []byte) (*GroupCallInfo, error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			inner, vn := protowire.ConsumeBytes(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			return decodeGroupCall(inner)
		}
		vn := protowire.ConsumeFieldValue(num, typ, b)
		if vn < 0 {
			return nil, protowire.ParseError(vn)
		}
		b = b[vn:]
	}
	return nil, fmt.Errorf("bale: response missing groupCall field")
}

func decodeGroupCall(b []byte) (*GroupCallInfo, error) {
	var out GroupCallInfo
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, vn := protowire.ConsumeVarint(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			out.ID = int64(v)
			b = b[vn:]
		case num == 2 && typ == protowire.BytesType:
			v, vn := protowire.ConsumeString(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			out.Room = v
			b = b[vn:]
		case num == 3 && typ == protowire.BytesType:
			v, vn := protowire.ConsumeString(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			out.Token = v
			b = b[vn:]
		case num == 4 && typ == protowire.BytesType:
			msg, vn := protowire.ConsumeBytes(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			u, err := decodeStringValue(msg)
			if err != nil {
				return nil, err
			}
			out.URL = u
			b = b[vn:]
		case num == 12 && typ == protowire.BytesType:
			v, vn := protowire.ConsumeString(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			out.Link = v
			b = b[vn:]
		case num == 13 && typ == protowire.VarintType:
			v, vn := protowire.ConsumeVarint(b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			out.IsPublic = v != 0
			b = b[vn:]
		default:
			vn := protowire.ConsumeFieldValue(num, typ, b)
			if vn < 0 {
				return nil, protowire.ParseError(vn)
			}
			b = b[vn:]
		}
	}
	return &out, nil
}
