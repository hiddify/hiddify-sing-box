package stun

import "time"

// hMaxRTO caps the retransmission timeout of the NAT type test. Through a proxy that is just
// connecting, the first request also pays for the handshake, and each of the two filtering tests
// waits seven timeouts for an answer that a normal NAT never lets through: 33 s after a first
// answer in 0.8 s. A late answer still counts until its test ends.
const hMaxRTO = time.Second

func hClampRTO(latency time.Duration) time.Duration {
	return min(hMaxRTO, max(minRTO, 3*latency))
}
