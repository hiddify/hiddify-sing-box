package soroush

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
)

const conferenceVersion = "1.0.0"

type ConferenceInfo struct {
	ID         int64
	AccessHash int64
	Slug       string
	Version    string
}

type LiveKitCredentials struct {
	ServerURL string
	Token     string
}

// CreateConference creates a new Soroush Plus conference call and returns its slug.
func CreateConference(ctx context.Context, conn *mtConn, name string) (string, error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	randomID := int64(binary.LittleEndian.Uint64(rnd[:]))

	var q tlWriter
	q.writeUint32(tlConferenceCreate)
	flags := int32(0)
	if strings.TrimSpace(name) != "" {
		flags |= 1
	}
	q.writeInt32(flags)
	q.writeString(conferenceVersion)
	q.writeInt64(randomID)
	if flags&1 != 0 {
		q.writeString(strings.TrimSpace(name))
	}

	res, err := conn.invoke(ctx, q.bytes())
	if err != nil {
		return "", fmt.Errorf("soroush: conference.createConferenceCall: %w", err)
	}
	rd := newTLReader(res)
	ctor, err := rd.readUint32()
	if err != nil || ctor != tlConferenceCreated {
		return "", fmt.Errorf("soroush: expected conferenceCreated, got 0x%08x (%v)", ctor, err)
	}
	slug, err := rd.readString()
	if err != nil || slug == "" {
		return "", fmt.Errorf("soroush: conferenceCreated missing slug (%v)", err)
	}
	return slug, nil
}

// ResolveConference resolves a conference slug to its ConferenceInfo (id, access_hash, version).
func ResolveConference(ctx context.Context, conn *mtConn, slug string) (*ConferenceInfo, error) {
	var q tlWriter
	q.writeUint32(tlConferenceResolve)
	q.writeString(slug)

	res, err := conn.invoke(ctx, q.bytes())
	if err != nil {
		return nil, fmt.Errorf("soroush: conference.resolveConferenceCall: %w", err)
	}
	return parseConferenceCallResponse(res)
}

// JoinConference joins a resolved conference and extracts the LiveKit ServerURL and JWT Token
// from the returned Updates (updateConferenceCallConnection#9addabd6).
func JoinConference(ctx context.Context, conn *mtConn, info *ConferenceInfo) (*LiveKitCredentials, error) {
	ver := info.Version
	if ver == "" {
		ver = conferenceVersion
	}
	var q tlWriter
	q.writeUint32(tlConferenceJoin)
	q.writeString(ver)
	q.writeUint32(tlInputConferenceCall)
	q.writeInt64(info.ID)
	q.writeInt64(info.AccessHash)

	res, err := conn.invoke(ctx, q.bytes())
	if err != nil {
		return nil, fmt.Errorf("soroush: conference.joinConferenceCall: %w", err)
	}
	return parseConferenceJoinUpdates(res)
}

// LeaveConference leaves the Soroush Plus conference call.
func LeaveConference(ctx context.Context, conn *mtConn, id, accessHash int64) error {
	var q tlWriter
	q.writeUint32(tlConferenceLeave)
	q.writeUint32(tlInputConferenceCall)
	q.writeInt64(id)
	q.writeInt64(accessHash)
	_, err := conn.invoke(ctx, q.bytes())
	return err
}

func parseConferenceCallResponse(b []byte) (*ConferenceInfo, error) {
	rd := newTLReader(b)
	ctor, err := rd.readUint32()
	if err != nil {
		return nil, err
	}
	if ctor != tlConferenceConferenceCall {
		return nil, fmt.Errorf("soroush: expected conference.conferenceCall, got 0x%08x", ctor)
	}
	ccCtor, err := rd.readUint32()
	if err != nil || ccCtor != tlConferenceCall {
		return nil, fmt.Errorf("soroush: expected conferenceCall, got 0x%08x (%v)", ccCtor, err)
	}
	flags, err := rd.readInt32()
	if err != nil {
		return nil, err
	}
	id, err := rd.readInt64()
	if err != nil {
		return nil, err
	}
	accessHash, err := rd.readInt64()
	if err != nil {
		return nil, err
	}
	if _, err := rd.readInt32(); err != nil { // seq
		return nil, err
	}
	if _, err := rd.readInt32(); err != nil { // start_time
		return nil, err
	}
	version, err := rd.readString()
	if err != nil {
		return nil, err
	}
	if flags&1 != 0 {
		if _, err := rd.readString(); err != nil { // name
			return nil, err
		}
	}
	slug, err := rd.readString()
	if err != nil {
		return nil, err
	}
	return &ConferenceInfo{
		ID:         id,
		AccessHash: accessHash,
		Slug:       slug,
		Version:    version,
	}, nil
}

// parseConferenceJoinUpdates extracts LiveKit URL + JWT token from updateConferenceCallConnection#9addabd6
// inside the Updates vector returned by conference.joinConferenceCall.
func parseConferenceJoinUpdates(b []byte) (*LiveKitCredentials, error) {
	// Fast path: check direct constructor or scan Updates payload for updateConferenceCallConnection#9addabd6.
	// Scanning aligns on 4-byte TL word boundaries and validates both TL strings (ws/http URL + JWT token).
	var marker [4]byte
	binary.LittleEndian.PutUint32(marker[:], tlUpdateConferenceCallConn)

	for idx := 0; idx+4 < len(b); idx++ {
		if !bytes.Equal(b[idx:idx+4], marker[:]) {
			continue
		}
		rd := newTLReader(b[idx+4:])
		u, err1 := rd.readString()
		tok, err2 := rd.readString()
		if err1 == nil && err2 == nil &&
			(strings.HasPrefix(u, "wss://") || strings.HasPrefix(u, "ws://") || strings.HasPrefix(u, "https://")) &&
			len(tok) > 16 {
			return &LiveKitCredentials{
				ServerURL: u,
				Token:     tok,
			}, nil
		}
	}
	return nil, fmt.Errorf("soroush: joinConferenceCall response had no updateConferenceCallConnection")
}
