package monitoring

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// Which outbounds keep top may keep by where they are: keep_top.countries, by the country of the
// exit, and keep_top.same_country, by whether the server is in the exit's country. A relay, or a
// server that sends its traffic on to another, has its exit in another country than its server.

// topPlace is whether the server of an outbound is in the country of its exit.
type topPlace uint8

const (
	placeUnknown topPlace = iota // one of the two countries is not known
	placeSame                    // it is, or there is no server to compare (hasServerPlace)
	placeDiffers
)

// topPlaces is the places keep top keeps outbounds of; the zero value is any.
type topPlaces struct {
	countries   []string // keep_top.countries, normalized
	sameCountry bool     // keep_top.same_country
}

func (p topPlaces) any() bool { return len(p.countries) == 0 && !p.sameCountry }

func (p topPlaces) equal(other topPlaces) bool {
	return p.sameCountry == other.sameCountry && slices.Equal(p.countries, other.countries)
}

// leavesOut reports whether the outbound tagged tag, with what is known of it (ping, nil for
// nothing), may not be kept. tested: it was tested, so a place still unknown leaves it out until it
// is learned; before the test it does not, or it would never be tested.
func (p topPlaces) leavesOut(tag string, ping *topPing, tested bool, now time.Time) bool {
	if len(p.countries) > 0 {
		country := ""
		if ping != nil {
			country = ping.Country
		}
		if country == "" {
			country = proxyCountry(tag, nil)
		}
		if outsideCountries(p.countries, country, tested) {
			return true
		}
	}
	if !p.sameCountry {
		return false
	}
	switch {
	case ping == nil || ping.Place == placeUnknown:
		return tested
	case ping.Place == placeSame:
		return false
	default:
		// a server moves, and an exit too: one not tested for a day is looked at again
		return tested || now.Sub(time.Unix(ping.Time, 0)) <= previousMaxAge
	}
}

// String is for the log, after "the lazy outbounds"; "" for any.
func (p topPlaces) String() string {
	where := ""
	if len(p.countries) > 0 {
		where = " in " + strings.Join(p.countries, " ")
	}
	if p.sameCountry {
		where += " with server and exit in one country"
	}
	return where
}

// placeOf compares the country of the server of the outbound tagged tag with its exit's, as the
// monitoring looked them up. The flag in the name does not count: it may mean either of the two.
func (m *OutboundMonitoring) placeOf(tag string, history *adapter.URLTestHistory) topPlace {
	if !hasServerPlace(adapter.ServerAddress(m.outboundManager, tag)) {
		return placeSame
	}
	if history.IpInfo == nil || history.ServerIpInfo == nil ||
		len(history.IpInfo.CountryCode) != 2 || len(history.ServerIpInfo.CountryCode) != 2 {
		return placeUnknown
	}
	if strings.EqualFold(history.IpInfo.CountryCode, history.ServerIpInfo.CountryCode) {
		return placeSame
	}
	return placeDiffers
}

// hasServerPlace reports whether a server's address can have a country: not "" (no single server:
// adapter.ServerAddress), nor an IP of the device or the local network, which is never looked up
// (serverIpInfoOf).
func hasServerPlace(address string) bool {
	if address == "" {
		return false
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return true
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// keepTopPlaceLearned gives keep top where a proxy is when that was looked up after its test was
// noted (keepTopNoted): the exit's country, or the server's. A tested proxy whose place is not
// known is left out, and the lookups do not end before the test does. history is the result with
// what was learned.
func (m *OutboundMonitoring) keepTopPlaceLearned(tag string, outbound adapter.Outbound, history adapter.URLTestHistory) {
	if !m.parkLazy.Load() {
		return
	}
	for _, k := range m.keepTops() {
		m.keepTopPlaceLearnedOf(k, tag, outbound, history)
	}
}

func (m *OutboundMonitoring) keepTopPlaceLearnedOf(k *keepTopState, tag string, outbound adapter.Outbound, history adapter.URLTestHistory) {
	k.access.Lock()
	defer k.access.Unlock()
	if owner, managed := k.owners[tag]; !managed || owner != outbound || !k.on {
		return
	}
	ping := k.pings[tag]
	if ping == nil || !m.takePlace(tag, ping, &history) {
		return
	}
	now := time.Now()
	ping.placedAt = now
	if k.picking && k.round > 0 && ping.pick != 0 && pingAlive(ping.Delay) && !k.places.any() && !k.places.leavesOut(tag, ping, true, now) {
		// every test of the round before ended before the lookups did, and none could be kept: this
		// one answered then, and now it is known that it fits, so the pick goes on from it
		ping.pick, k.hold = k.pick, now
	}
	if !k.places.any() {
		m.keepTopEvaluateLocked(k)
	}
}

// takePlace writes what history knows of the place of tag to ping, and reports whether it is
// news. What history does not know stays as it was.
func (m *OutboundMonitoring) takePlace(tag string, ping *topPing, history *adapter.URLTestHistory) bool {
	news := false
	if country := proxyCountry(tag, history); country != "" && country != ping.Country {
		ping.Country, news = country, true
	}
	if place := m.placeOf(tag, history); place != placeUnknown && place != ping.Place {
		ping.Place, news = place, true
	}
	return news
}

// misplacedLocked are the kept outbounds that turned out to be of a place that is left out:
// they were kept by what the cache knew, and the lookup of this run says otherwise. Not the
// pinned ones, nor the guests: those are used wherever they are.
func (k *keepTopState) misplacedLocked(pinned []string, now time.Time) []string {
	if k.places.any() {
		return nil
	}
	var misplaced []string
	for tag := range k.kept {
		if _, guest := k.guests[tag]; guest || slices.Contains(pinned, tag) {
			continue
		}
		if k.places.leavesOut(tag, k.pings[tag], false, now) {
			misplaced = append(misplaced, tag)
		}
	}
	return misplaced
}
