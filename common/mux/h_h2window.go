package mux

import (
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-mux"
)

func init() {
	mux.HWrapH2Client = h2window.NewConn
}
