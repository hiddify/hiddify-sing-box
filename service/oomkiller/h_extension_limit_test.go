package oomkiller

import "testing"

func TestH_ExtensionLimit(t *testing.T) {
	const megabyte = 1 << 20
	for _, test := range []struct{ used, left, want uint64 }{
		{12*megabyte + 300, 38*megabyte - 5000, 50 * megabyte},
		{20 * megabyte, 60 * megabyte, 80 * megabyte},
		{9 * megabyte, 6 * megabyte, 15 * megabyte},
		{12 * megabyte, 0, 50 * megabyte},
		{12 * megabyte, 3 << 30, 50 * megabyte},
		{2 * megabyte, megabyte, 50 * megabyte},
	} {
		if limit := extensionLimit(test.used, test.left); limit != test.want {
			t.Errorf("%d used and %d left: %d", test.used, test.left, limit)
		}
	}
}
