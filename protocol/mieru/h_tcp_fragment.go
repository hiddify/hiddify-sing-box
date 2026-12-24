package mieru

import (
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

// hTrafficPattern is the mieru traffic pattern of a config, or nil (mieru's own) without one.
// Every field is set: mieru fills in a missing one with a choice of its own for the device.
func hTrafficPattern(fragment *option.MieruTCPFragment) (*mierupb.TrafficPattern, error) {
	if fragment == nil {
		return nil, nil
	}
	var target mierupb.TCPFragmentTarget
	switch strings.ToLower(fragment.Target) {
	case "", "session":
		target = mierupb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_SESSION
	case "first_write":
		target = mierupb.TCPFragmentTarget_TCP_FRAGMENT_TARGET_FIRST_WRITE
	default:
		return nil, E.New("tcp_fragment: unknown target: ", fragment.Target)
	}
	pattern := &mierupb.TrafficPattern{TcpFragment: &mierupb.TCPFragment{
		Enable:       proto.Bool(fragment.Enabled),
		Target:       target.Enum(),
		MaxSleepMs:   proto.Int32(fragment.MaxSleepMs),
		MinLen:       proto.Int32(fragment.MinLen),
		MaxLen:       proto.Int32(fragment.MaxLen),
		MaxFragments: proto.Int32(fragment.MaxFragments),
	}}
	err := trafficpattern.Validate(pattern)
	if err != nil {
		return nil, E.Cause(err, "tcp_fragment")
	}
	return pattern, nil
}

func hSetClientFragment(config *mieruclient.ClientConfig, fragment *option.MieruTCPFragment) (err error) {
	config.Profile.TrafficPattern, err = hTrafficPattern(fragment)
	return
}

func hSetServerFragment(config *mieruserver.ServerConfig, fragment *option.MieruTCPFragment) (err error) {
	config.Config.TrafficPattern, err = hTrafficPattern(fragment)
	return
}
