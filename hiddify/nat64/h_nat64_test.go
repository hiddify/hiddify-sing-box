package nat64

import (
	"net/netip"
	"strings"
	"testing"
)

func TestH_EmbedPutsIPv4InLow32Bits(t *testing.T) {
	got := Embed(netip.MustParsePrefix("2a00:1098:2b::1:0:0/96"), netip.MustParseAddr("162.159.192.1"))
	if want := netip.MustParseAddr("2a00:1098:2b::1:a29f:c001"); got != want {
		t.Fatalf("Embed = %s, want %s", got, want)
	}
	// a 4in6 address embeds its IPv4 part
	got = Embed(netip.MustParsePrefix("64:ff9b::/96"), netip.MustParseAddr("::ffff:1.1.1.1"))
	if want := netip.MustParseAddr("64:ff9b::101:101"); got != want {
		t.Fatalf("Embed = %s, want %s", got, want)
	}
}

func TestH_ParsePrefixOnly96(t *testing.T) {
	if _, err := ParsePrefix("2a00:1098:2b::/64"); err == nil {
		t.Fatal("a /64 is accepted")
	}
	if _, err := ParsePrefix("1.2.3.0/96"); err == nil {
		t.Fatal("an IPv4 address is accepted")
	}
	prefix, err := ParsePrefix("2a00:1098:2b::1:0:0")
	if err != nil || prefix != netip.MustParsePrefix("2a00:1098:2b::1:0:0/96") {
		t.Fatalf("no length: %s, %v", prefix, err)
	}
	prefix, err = ParsePrefix(" [2a00:1098:2c::5:1:2]/96 ")
	if err != nil || prefix != netip.MustParsePrefix("2a00:1098:2c::5:0:0/96") {
		t.Fatalf("host bits: %s, %v", prefix, err)
	}
}

func tierOf(prefix Prefix) int {
	for i, tier := range Public {
		for _, known := range tier {
			if known.Net == prefix.Net {
				return i
			}
		}
	}
	return -1
}

func TestH_CandidatesSpreadWithinTier(t *testing.T) {
	firsts := map[string]bool{}
	for _, seed := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		list, err := Candidates(nil, nil, seed)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 5 {
			t.Fatalf("%d candidates", len(list))
		}
		for i := 1; i < len(list); i++ {
			if tierOf(list[i]) < tierOf(list[i-1]) {
				t.Fatalf("seed %s: tier order broken: %v", seed, list)
			}
		}
		again, _ := Candidates(nil, nil, seed)
		for i := range list {
			if list[i] != again[i] {
				t.Fatalf("seed %s: order not stable", seed)
			}
		}
		firsts[list[0].Country] = true
	}
	if !firsts["NL"] || !firsts["GB"] {
		t.Fatalf("tier 1 not spread across seeds: %v", firsts)
	}
}

func TestH_CandidatesCountries(t *testing.T) {
	list, err := Candidates([]string{"gb", "us"}, nil, "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Country != "GB" || list[1].Country != "US" || list[2].Country != "US" {
		t.Fatalf("countries: %v", list)
	}
	custom := netip.MustParsePrefix("64:ff9b::/96")
	list, err = Candidates([]string{"FI"}, []netip.Prefix{custom, netip.MustParsePrefix("2a01:4f9:c010:3f02:64::/96")}, "x")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Country != "FI" || list[1].Net != custom || list[1].Country != "" {
		t.Fatalf("countries and prefixes: %v", list)
	}
	list, _ = Candidates(nil, []netip.Prefix{custom}, "x")
	if len(list) != 1 || list[0].Net != custom {
		t.Fatalf("prefixes alone: %v", list)
	}
}

func TestH_CandidatesCountryUnknown(t *testing.T) {
	_, err := Candidates([]string{"JP"}, nil, "x")
	if err == nil {
		t.Fatal("JP accepted")
	}
	for _, country := range []string{"NL", "GB", "FI", "US"} {
		if !strings.Contains(err.Error(), country) {
			t.Fatalf("error does not name %s: %v", country, err)
		}
	}
}

func TestH_PromoteLastGood(t *testing.T) {
	list, _ := Candidates(nil, nil, "seed")
	last := list[3].Net
	promoted := Promote(list, last)
	if promoted[0].Net != last || len(promoted) != len(list) {
		t.Fatalf("promote: %v", promoted)
	}
	if list[3].Net != last {
		t.Fatal("Promote changed its input")
	}
	if found, ok := Find(list, list[2].Embed(netip.MustParseAddr("162.159.192.1"))); !ok || found != list[2] {
		t.Fatalf("Find: %v %v", found, ok)
	}
}
