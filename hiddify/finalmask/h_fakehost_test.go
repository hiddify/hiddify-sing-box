package finalmask

import (
	"testing"

	"github.com/sagernet/sing-box/hiddify/fakehost"

	"github.com/stretchr/testify/require"
)

func TestH_FakeHost2Settings(t *testing.T) {
	for settings, want := range map[string]fakehost.Options{
		`{"host1_domain":"a.example"}`:                                  {Host: "a.example", FirstRequest: "/cdn-cgi/trace"},
		`{"host1_domain":"a.example:8080","firstRequest":"/x?y=1"}`:     {Host: "a.example:8080", FirstRequest: "/x?y=1"},
		`{"host1_domain":"a.example","firstRequest":"None"}`:            {Host: "a.example"},
		`{"host1_domain":"a.example","length":"x","host2_domain":"b."}`: {Host: "a.example", FirstRequest: "/cdn-cgi/trace"}, // of other modes
	} {
		masks, err := hBuildTCP("FakeHost2", settings)
		require.NoError(t, err, settings)
		require.Equal(t, want, masks.tcp[0].(*fakeHost2Tcpmask).options, settings)
	}
	for _, settings := range []string{
		`{}`, `{"host1_domain":"a.example\r\nX: y"}`, `{"host1_domain":"http://a.example"}`,
		`{"host1_domain":"a.example","firstRequest":"x"}`, `{"host1_domain":"a.example","firstRequest":"/x y"}`,
	} {
		_, err := hBuildTCP("fakehost2", settings)
		require.Error(t, err, settings)
	}
}
