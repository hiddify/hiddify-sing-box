package option

// MieruTCPFragment splits the segments this side sends on a mieru TCP connection into small TCP
// packets, so their sizes say less to a filter that looks at the start of a connection. Each side
// splits only what it sends, and the other side needs no setting. //H
type MieruTCPFragment struct {
	Enabled bool `json:"enabled,omitempty"`
	// Target is what to split: "session" (default) the segments that open and close a session,
	// "first_write" only the first segment of each connection.
	Target string `json:"target,omitempty"`
	// MaxSleepMs is the longest random pause between two pieces, 0 (default, no pause) to 100 ms.
	MaxSleepMs int32 `json:"max_sleep_ms,omitempty"`
	// MinLen and MaxLen limit the size of a piece, 0 (default, from the size of the segment) to
	// 1024 bytes. The last piece takes what is left.
	MinLen int32 `json:"min_len,omitempty"`
	MaxLen int32 `json:"max_len,omitempty"`
	// MaxFragments is the most pieces a segment is split into: 2 to 16, or 0 (default) for 16.
	MaxFragments int32 `json:"max_fragments,omitempty"`
}
