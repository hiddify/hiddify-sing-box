package monitoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_ProxyCountryFromTheFlag(t *testing.T) {
	for tag, country := range map[string]string{
		"": "", "DE server": "", "🇩🇪": "DE", "76 🇳🇱 NL": "NL", "🇺 🇸 🇯🇵": "JP", "🇫🇷🇬🇧": "FR", "x🇦": "", "سرور 🇮🇷": "IR",
		"\U0001F1FF\U0001F1E6 last and first": "ZA",
	} {
		require.Equal(t, country, proxyCountry(tag, nil), tag)
	}
}

// TestH_KeepTopPlanGarbage: a stage is planned after each test, so planning may not copy the
// profile each time. It took 380 KB with 1500 proxies, a quarter of all that a pick allocated.
func TestH_KeepTopPlanGarbage(t *testing.T) {
	in := topPlanInput{pings: map[string]*topPing{}, pick: 1, count: 5, batch: 10, now: time.Now()}
	for i := range 1500 {
		tag := fmt.Sprintf("🇩🇪 a proxy with a name of the usual length %d", i)
		in.tags = append(in.tags, tag)
		if i < 700 {
			in.pings[tag] = &topPing{Delay: int32(100 + i), pick: 1}
		}
	}
	result := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			planKeepTop(in)
		}
	})
	require.Less(t, result.AllocedBytesPerOp(), int64(200<<10))
	t.Log(result.AllocedBytesPerOp(), "bytes,", result.AllocsPerOp(), "allocations,", result.NsPerOp(), "ns")
}
