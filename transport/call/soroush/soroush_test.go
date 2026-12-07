package soroush

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseMeetSlug(t *testing.T) {
	cases := []struct {
		link string
		want string
	}{
		{"https://splus.ir/meet/AbCd123", "AbCd123"},
		{"https://talkapp.ir/meet/AbCd123?src=share", "AbCd123"},
		{"https://web.splus.ir/meet/AbCd123#x", "AbCd123"},
		{"soroush://AbCd123", "AbCd123"},
		{"AbCd123", "AbCd123"},
		{"  https://splus.ir/meet/AbCd123/  ", "AbCd123"},
		{"", ""},
	}
	for _, c := range cases {
		if got := ParseMeetSlug(c.link); got != c.want {
			t.Errorf("ParseMeetSlug(%q) = %q, want %q", c.link, got, c.want)
		}
	}
}

func TestNormalizePhone(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"+98 912 345 6789", "989123456789", false},
		{"09123456789", "989123456789", false},
		{"00989123456789", "989123456789", false},
		{"989123456789", "989123456789", false},
		{"123", "", true},
	}
	for _, c := range cases {
		got, err := NormalizePhone(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("NormalizePhone(%q) err=%v, wantErr=%v", c.in, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("NormalizePhone(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSessionRoundTrip(t *testing.T) {
	orig := SessionData{
		DCID:    2,
		AuthKey: bytes.Repeat([]byte{0x42}, 256),
		Salt:    123456789,
		Phone:   "989123456789",
	}
	encoded, err := orig.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := ParseSession(encoded)
	if err != nil {
		t.Fatalf("ParseSession: %v", err)
	}
	if got.DCID != orig.DCID || got.Salt != orig.Salt || got.Phone != orig.Phone || !bytes.Equal(got.AuthKey, orig.AuthKey) {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, orig)
	}
}

func TestAESIGERoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	iv := bytes.Repeat([]byte{0x22}, 32)
	plain := bytes.Repeat([]byte("soroush-mtproto!"), 3)
	enc, err := aesIGEEncrypt(key, iv, plain)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	dec, err := aesIGEDecrypt(key, iv, enc)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("AES-IGE roundtrip mismatch")
	}
}

func TestFactorPQ(t *testing.T) {
	p, q := factorPQ(uint64(1000000007) * uint64(1000000009))
	if p != 1000000007 || q != 1000000009 {
		t.Fatalf("factorPQ = (%d, %d), want (1000000007, 1000000009)", p, q)
	}
}

func TestParseConferenceJoinUpdates(t *testing.T) {
	var w tlWriter
	w.writeUint32(tlUpdates)
	w.writeUint32(tlVector)
	w.writeInt32(1)
	w.writeUint32(tlUpdateConferenceCallConn)
	w.writeString("wss://lk.splus.ir")
	w.writeString("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig")
	w.writeUint32(tlVector)
	w.writeInt32(0)
	w.writeUint32(tlVector)
	w.writeInt32(0)
	w.writeInt32(0)
	w.writeInt32(0)

	creds, err := parseConferenceJoinUpdates(w.bytes())
	if err != nil {
		t.Fatalf("parseConferenceJoinUpdates: %v", err)
	}
	if creds.ServerURL != "wss://lk.splus.ir" {
		t.Fatalf("ServerURL = %q", creds.ServerURL)
	}
	if creds.Token == "" {
		t.Fatalf("empty Token")
	}

	// Ensure TL bytes align with little-endian constructor
	if binary.LittleEndian.Uint32(w.bytes()[0:4]) != tlUpdates {
		t.Fatalf("bad TL header")
	}
}
