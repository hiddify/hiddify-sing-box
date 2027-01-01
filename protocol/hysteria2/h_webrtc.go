package hysteria2

import (
	"slices"
	"strings"

	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
)

// hWebRTCObfs makes the finalmask "webrtc" of the obfs with that name, which sing-quic does not have: the first of
// the udp masks, where an obfs is. Without a password of its own it takes that of the connection, as Aetheria's
// clients do. The masks and the obfs that are left are returned.
func hWebRTCObfs(obfs *option.Hysteria2Obfs, password string, hasRealm bool, masks *option.FinalMaskOptions) (*option.FinalMaskOptions, *option.Hysteria2Obfs, error) {
	if obfs == nil || obfs.Type != constant.Hysteria2ObfsTypeWebRTC {
		return masks, obfs, nil
	}
	if hasRealm {
		return nil, nil, E.New("obfs webrtc cannot be used together with realm")
	}
	if obfs.Password != "" {
		password = obfs.Password
	}
	if password == "" {
		return nil, nil, E.New("missing obfs password")
	}
	settings, err := json.Marshal(map[string]string{"password": password})
	if err != nil {
		return nil, nil, err
	}
	changed := option.FinalMaskOptions{}
	if masks != nil {
		changed = *masks
	}
	changed.UDP = append([]option.FinalMaskItem{{Type: "webrtc", Settings: settings}}, changed.UDP...)
	return &changed, nil, nil
}

// hInTwoPieces reports whether the masks have webrtc, which sends a packet in pieces of 640 bytes. Two hold a packet of
// QUIC's first size, 1,280 bytes; the larger ones that MTU discovery finds would need three.
func hInTwoPieces(masks *option.FinalMaskOptions) bool {
	return masks != nil && slices.ContainsFunc(masks.UDP, func(mask option.FinalMaskItem) bool {
		return strings.EqualFold(mask.Type, "webrtc")
	})
}

// hHidden reports whether one of the masks hides what is inside, so that nobody on the way sees how QUIC looks.
func hHidden(masks *option.FinalMaskOptions) bool {
	return masks != nil && slices.ContainsFunc(masks.UDP, func(mask option.FinalMaskItem) bool {
		switch strings.ToLower(mask.Type) {
		case "mend", "salamander", "sudoku", "tsudoku", "webrtc":
			return true
		}
		return false
	})
}
