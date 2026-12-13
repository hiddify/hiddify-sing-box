package warp

import (
	"time"
)

// When Cloudflare's edge refuses a pooled MASQUE device (a TLS "unknown certificate" alert, a
// CONNECT-IP 401 or 403), the tunnel only reconnected, and the API was asked about the device
// after 3 minutes of not being connected (watchHealth). With profile.check_on_reject (on by
// default) the API is asked at once, at most once per profile.reject_check_interval: when it says
// the device is gone, disabled or out of quota, the device is retired and WARP starts again with
// another; otherwise (the API cannot be reached, or the device is fine) the device stays in use,
// as before. The edge alone does not retire it: it refuses some connects right after enrolment.

// defaultRejectCheckInterval is the least time between two checks of a refused device.
const defaultRejectCheckInterval = time.Minute

// checkOnReject reports whether a refused pooled device is checked with the API at once.
func (w *WARPEndpoint) checkOnReject() bool {
	return w.options.Profile.CheckOnReject == nil || *w.options.Profile.CheckOnReject
}

func (w *WARPEndpoint) rejectCheckInterval() time.Duration {
	if interval := time.Duration(w.options.Profile.RejectCheckInterval); interval > 0 {
		return interval
	}
	return defaultRejectCheckInterval
}

// pooledDeviceRejected is the tunnel's answer to the edge refusing the pooled device of profile.
// The tunnel calls it from its connect, which closing the tunnel waits for, so the check (and a
// restart) runs on its own. It reports whether a check started.
func (w *WARPEndpoint) pooledDeviceRejected(profile *warpProfile, err error) bool {
	if !w.checkOnReject() || profile == nil || profile.inline {
		return false
	}
	now := time.Now().UnixNano()
	last := w.rejectCheckAt.Load()
	if last != 0 && time.Duration(now-last) < w.rejectCheckInterval() {
		return false
	}
	if !w.rejectCheckAt.CompareAndSwap(last, now) {
		return false // another rejection started the check
	}
	w.logger.InfoContext(w.ctx, "WARP: Cloudflare refused device ", profile.ID, " (", err, "), asking the API about it")
	go w.checkRejectedDevice(profile)
	return true
}

func (w *WARPEndpoint) checkRejectedDevice(profile *warpProfile) {
	var (
		problem string
		known   bool
	)
	if w.checkProfileWith != nil {
		problem, known = w.checkProfileWith(profile)
	} else {
		problem, known = w.profileProblem(profile)
	}
	switch {
	case known && problem != "":
		if w.currentProfile() != profile {
			return // the endpoint moved to another device meanwhile
		}
		w.profiles.retire(profile, problem)
		w.restart("device " + profile.ID + ": " + problem)
	case known:
		w.logger.InfoContext(w.ctx, "WARP: device ", profile.ID, " is fine by the API, keeping it")
	default:
		w.logger.InfoContext(w.ctx, "WARP: the API about device ", profile.ID, " cannot be reached, keeping it")
	}
}
