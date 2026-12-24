package route

import "time"

// Every result of a URL test may change what a group selected, so each one had the references of
// all outbounds collected again. While a profile of 1500 proxies is tested that is many times a second,
// 9 MB of garbage each second, and on iOS the VPN has 50 MB in all. After an update the results of
// tests wait for hReferenceInterval, and one update then stands for all of them. What subscriber
// tells (a change of the mode, a pause, a wake) is never held back.
const hReferenceInterval = time.Second

// hReferenceLoop runs update for what comes on changes, and, paced, on results, until done. Both
// have room for one event, so none that comes during an update or the wait is lost.
func hReferenceLoop(changes, results <-chan struct{}, done <-chan struct{}, interval time.Duration, update func()) {
	due := results
	var wait <-chan time.Time
	for {
		select {
		case <-changes:
		case <-due:
		case <-wait:
			due, wait = results, nil
			continue
		case <-done:
			return
		}
		update()
		due, wait = nil, time.After(interval)
	}
}
