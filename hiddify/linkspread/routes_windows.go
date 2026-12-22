package linkspread

import (
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func defaultRoutes() (map[int]bool, map[int]bool, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, nil, err
	}
	ipv4, ipv6 := make(map[int]bool), make(map[int]bool)
	for _, row := range rows {
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Bits() != 0 {
			continue
		}
		if prefix.Addr().Is4() {
			ipv4[int(row.InterfaceIndex)] = true
		} else {
			ipv6[int(row.InterfaceIndex)] = true
		}
	}
	return ipv4, ipv6, nil
}
