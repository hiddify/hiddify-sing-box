package adapter

import "github.com/sagernet/sing-box/hiddify/ipinfo"

func init() {
	ipinfo.RootPool = RootPoolFromContext
}
