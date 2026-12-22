//go:build !(linux || windows || darwin)

package linkspread

import "os"

func defaultRoutes() (map[int]bool, map[int]bool, error) {
	return nil, nil, os.ErrInvalid
}
