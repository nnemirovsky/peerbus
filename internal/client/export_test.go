package client

import "time"

// SetFollowerAfterFunc replaces the timer that starts the pause of a held log
// of f, so a test can end the pause when it chooses.
func SetFollowerAfterFunc(f *Follower, fn func(d time.Duration, end func()) (stop func() bool)) {
	f.afterFunc = fn
}
