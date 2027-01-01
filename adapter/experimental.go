package adapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"time"

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/common/varbin"
)

type ClashServer interface {
	LifecycleService
	ConnectionTracker
	Mode() string
	ModeList() []string
	SetMode(mode string) //H
	SetModeUpdateHook(hook *observable.Subscriber[struct{}])
	HistoryStorage() URLTestHistoryStorage
}

type URLTestHistory struct {
	Time        time.Time      `json:"time"`
	Delay       uint16         `json:"delay"`
	IpInfo      *ipinfo.IpInfo `json:"ipinfo"`
	IsFromCache bool           `json:"from_cache"`
	// IpInfoFromCache: IpInfo is the one of a previous run, not looked up in this one yet. //H
	IpInfoFromCache bool `json:"ipinfo_from_cache"` //H
	// ServerIpInfo: the IP info of the server the outbound connects to, its entry; IpInfo is its
	// exit. nil until looked up, and for an outbound without a single server. //H
	ServerIpInfo *ipinfo.IpInfo `json:"server_ipinfo,omitempty"` //H
	// ServerIpInfoFromCache: ServerIpInfo is the one of a previous run, not looked up in this one yet. //H
	ServerIpInfoFromCache bool `json:"server_ipinfo_from_cache,omitempty"` //H
	// IPv6: whether the outbound carries IPv6, as the monitoring verified at the URL test, the
	// link declared or the connections showed; nil until known. //H
	IPv6 *bool `json:"ipv6,omitempty"` //H
	// IPv6FromCache: IPv6 is the answer of a previous run, not verified in this one yet. //H
	IPv6FromCache bool `json:"ipv6_from_cache,omitempty"` //H
	// Error: why the last URL test failed; empty when it worked. //H
	Error string `json:"error,omitempty"` //H
	// LastGood: the last delay of a test that worked, kept when a later one fails: of the
	// outbounds that fail, the ones that worked are tested first. //H
	LastGood uint16 `json:"last_good,omitempty"` //H
	// Tentative: Delay is a staged test's notice that there is no answer yet, not a result. A group may prefer another member on it, but must not take the member for dead
	// and close its connections. Only what monitoring hands a group; never stored. //H
	Tentative bool `json:"-"` //H
	// Jitter: how much the round trips of one connection through the outbound vary, in ms, when
	// the monitoring measures it (option measure_jitter); 0 when not measured. //H
	Jitter uint16 `json:"jitter,omitempty"` //H
	// Transfer: whether the outbound carried the transfer check's upload and download (option
	// transfer_check), when a check of this run told; nil when not checked, or when no outbound
	// passed that check, so the endpoint may be what failed. Never stored. //H
	Transfer *bool `json:"-"` //H
	// TransferTime: how long the transfer check's upload and download took through the
	// outbound, in ms, when it passed that check; 0 otherwise. Never stored. //H
	TransferTime uint32 `json:"-"` //H
	// TransferAt: when the transfer check told Transfer, the last time also when it told the same
	// again; zero when Transfer is nil. Never stored. //H
	TransferAt time.Time `json:"-"` //H
}

type URLTestHistoryStorage interface {
	SetHook(hook *observable.Subscriber[struct{}])
	LoadURLTestHistory(tag string) *URLTestHistory
	DeleteURLTestHistory(tag string)
	StoreURLTestHistory(tag string, history *URLTestHistory) *URLTestHistory
	AddOnlyIpToHistory(tag string, history *URLTestHistory)
	Close() error
}

type V2RayServer interface {
	LifecycleService
	StatsService() ConnectionTracker
}

type CacheFile interface {
	LifecycleService

	CacheID() string

	StoreFakeIP() bool
	FakeIPStorage

	StoreRDRC() bool
	RDRCStore

	StoreWARPConfig() bool
	StoreMASQUEConfig() bool

	StoreDNS() bool
	DNSCacheStore

	SetDisableExpire(disableExpire bool)
	SetOptimisticTimeout(timeout time.Duration)
	Flush()

	LoadMode() string
	StoreMode(mode string) error
	LoadSelected(group string) string
	StoreSelected(group string, selected string) error
	LoadGroupExpand(group string) (isExpand bool, loaded bool)
	StoreGroupExpand(group string, expand bool) error
	LoadRuleSet(tag string) *SavedBinary
	SaveRuleSet(tag string, set *SavedBinary) error
	LoadBinary(tag string) *SavedBinary
	SaveBinary(tag string, set *SavedBinary) error
}

type SavedBinary struct {
	Content     []byte
	LastUpdated time.Time
	LastEtag    string
	URLHash     []byte
}

func (s *SavedBinary) MarshalBinary() ([]byte, error) {
	var buffer bytes.Buffer
	buffer.Grow(len(s.Content) + len(s.LastEtag) + len(s.URLHash) + 64) //H: not grown to twice its size on the way
	err := binary.Write(&buffer, binary.BigEndian, uint8(2))
	if err != nil {
		return nil, err
	}
	err = varbin.Write(&buffer, binary.BigEndian, s.Content)
	if err != nil {
		return nil, err
	}
	err = binary.Write(&buffer, binary.BigEndian, s.LastUpdated.Unix())
	if err != nil {
		return nil, err
	}
	err = varbin.Write(&buffer, binary.BigEndian, s.LastEtag)
	if err != nil {
		return nil, err
	}
	_, err = varbin.WriteUvarint(&buffer, uint64(len(s.URLHash)))
	if err != nil {
		return nil, err
	}
	_, err = buffer.Write(s.URLHash)
	if err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (s *SavedBinary) UnmarshalBinary(data []byte) error {
	reader := bytes.NewReader(data)
	var version uint8
	err := binary.Read(reader, binary.BigEndian, &version)
	if err != nil {
		return err
	}
	contentLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if contentLength > uint64(reader.Len()) {
		return E.New("invalid content length: ", contentLength)
	}
	s.Content = make([]byte, contentLength)
	_, err = io.ReadFull(reader, s.Content)
	if err != nil {
		return err
	}
	var lastUpdated int64
	err = binary.Read(reader, binary.BigEndian, &lastUpdated)
	if err != nil {
		return err
	}
	s.LastUpdated = time.Unix(lastUpdated, 0)
	etagLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if etagLength > uint64(reader.Len()) {
		return E.New("invalid etag length: ", etagLength)
	}
	etagBytes := make([]byte, etagLength)
	_, err = io.ReadFull(reader, etagBytes)
	if err != nil {
		return err
	}
	s.LastEtag = string(etagBytes)
	if version < 2 {
		return nil
	}
	urlHashLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if urlHashLength > uint64(reader.Len()) {
		return E.New("invalid url hash length: ", urlHashLength)
	}
	s.URLHash = make([]byte, urlHashLength)
	_, err = io.ReadFull(reader, s.URLHash)
	if err != nil {
		return err
	}
	return nil
}

type OutboundGroup interface {
	Outbound
	All() []string
	Selected(network string) Outbound
	AttachConnection(closer io.Closer) (detach func())
}

// H: PerConnectionOutboundGroup is a group that picks its outbound for each connection
// (e.g. balancer), so the router hands connections to the group instead of resolving Selected.
type PerConnectionOutboundGroup interface {
	OutboundGroup
	SelectsPerConnection()
}

type URLTestGroup interface {
	OutboundGroup
	URLTest(ctx context.Context) (map[string]uint16, error)
	PerformUpdateCheck()
}
