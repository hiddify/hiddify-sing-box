package bale

import (
	"encoding/binary"
	"testing"
)

func TestParseMeetSession(t *testing.T) {
	cases := []struct {
		link string
		want string
	}{
		{"https://meet.ble.ai/i/AbCd123", "AbCd123"},
		{"https://meet.bale.ai/i/AbCd123?ref=1", "AbCd123"},
		{"bale://AbCd123", "AbCd123"},
		{"AbCd123", "AbCd123"},
		{"  https://meet.ble.ai/i/AbCd123/  ", "AbCd123"},
		{"", ""},
	}
	for _, c := range cases {
		if got := ParseMeetSession(c.link); got != c.want {
			t.Errorf("ParseMeetSession(%q) = %q, want %q", c.link, got, c.want)
		}
	}
}

func TestNormalizePhone(t *testing.T) {
	n, d, err := NormalizePhone("09123456789")
	if err != nil {
		t.Fatalf("NormalizePhone: %v", err)
	}
	if n != 989123456789 || d != "989123456789" {
		t.Fatalf("got (%d, %q), want (989123456789, 989123456789)", n, d)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	orig := SessionData{
		JWT:    "eyJhbGciOiJIUzI1NiJ9.test.sig",
		UserID: 42,
		Phone:  "989123456789",
		Cookies: []SavedCookie{
			{Name: "access_token", Value: "tok123", Path: "/"},
		},
	}
	encoded, err := orig.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := ParseSession(encoded)
	if err != nil {
		t.Fatalf("ParseSession: %v", err)
	}
	if got.JWT != orig.JWT || got.UserID != orig.UserID || len(got.Cookies) != 1 || got.Cookies[0].Value != "tok123" {
		t.Fatalf("roundtrip mismatch: got=%+v want=%+v", got, orig)
	}
}

func TestDecodeGroupCall(t *testing.T) {
	var gc []byte
	gc = appendVarint(gc, 1, 987654321)
	gc = appendString(gc, 2, "room-abc")
	gc = appendString(gc, 3, "jwt-room-token")
	gc = appendStringValue(gc, 4, "wss://lk.bale.ai")
	gc = appendString(gc, 12, "https://meet.ble.ai/i/sessXYZ")
	gc = appendBool(gc, 13, true)

	wrapper := appendBytes(nil, 1, gc)
	got, err := decodeGroupCallWrapper(wrapper)
	if err != nil {
		t.Fatalf("decodeGroupCallWrapper: %v", err)
	}
	if got.ID != 987654321 || got.Room != "room-abc" || got.Token != "jwt-room-token" ||
		got.URL != "wss://lk.bale.ai" || got.Link != "https://meet.ble.ai/i/sessXYZ" || !got.IsPublic {
		t.Fatalf("unexpected decoded GroupCallInfo: %+v", got)
	}
}

func TestDecodeGRPCWebFrames(t *testing.T) {
	payload := []byte("hello-proto")
	trailer := []byte("grpc-status:0\r\n")
	var wire []byte
	wire = append(wire, 0x00, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(wire[1:5], uint32(len(payload)))
	wire = append(wire, payload...)
	var tHdr [5]byte
	tHdr[0] = 0x80
	binary.BigEndian.PutUint32(tHdr[1:5], uint32(len(trailer)))
	wire = append(wire, tHdr[:]...)
	wire = append(wire, trailer...)

	msg, trailers, err := decodeGRPCWebFrames(wire)
	if err != nil {
		t.Fatalf("decodeGRPCWebFrames: %v", err)
	}
	if string(msg) != "hello-proto" || trailers["grpc-status"] != "0" {
		t.Fatalf("unexpected result: msg=%q trailers=%v", msg, trailers)
	}
}
