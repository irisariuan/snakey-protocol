package cobra

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Once one lane's keepalive is due, lanes that have been quiet for a while
// send theirs with it; one that just sent does not, and none is sent early
// when no lane is due.
func TestKeepalivesGoTogether(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name  string
		quiet []time.Duration // per lane, since it last sent
		want  []int
	}{
		{"none due", []time.Duration{9 * time.Second, 6 * time.Second}, []int{0, 0}},
		{"one due", []time.Duration{11 * time.Second, 6 * time.Second, 4 * time.Second, 9 * time.Second}, []int{1, 1, 0, 1}},
		{"the last one due", []time.Duration{6 * time.Second, 11 * time.Second}, []int{1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			co := &core{lanes: make([]atomic.Pointer[lane], len(c.quiet)+1)} // and a lane that is not there
			for i, q := range c.quiet {
				a, b := net.Pipe()
				defer a.Close()
				defer b.Close()
				l := newLane(i, 0, a, nil, nil)
				l.up.Store(true)
				l.lastSend.Store(now.Add(-q).UnixNano())
				co.lanes[i].Store(l)
			}
			co.keepalives(now)
			for i, want := range c.want {
				if got := len(co.lanes[i].Load().out); got != want {
					t.Errorf("lane %d, quiet for %v: %d sent, want %d", i, c.quiet[i], got, want)
				}
			}
		})
	}
}
