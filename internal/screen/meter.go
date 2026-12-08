package screen

import "time"

// The socket's read pace: at most this much in any 1-second window, the same limits the launcher
// writes by. The connector never closes for rate: it waits before it reads on, so the launcher's
// writes wait too.
const (
	maxFramesPerSecond = 20
	maxBytesPerSecond  = 512 << 10
	window             = time.Second
)

// meter keeps the frames read in the last second.
type meter struct {
	at    []time.Time
	sizes []int
	bytes int
}

// take counts a frame of n bytes (with its length) at now and returns 0, or returns how long to
// wait before asking again. n is at most maxFrame, so a frame always fits an empty window.
func (m *meter) take(now time.Time, n int) time.Duration {
	for len(m.at) > 0 && now.Sub(m.at[0]) >= window {
		m.bytes -= m.sizes[0]
		m.at, m.sizes = m.at[1:], m.sizes[1:]
	}
	if len(m.at) > 0 && (len(m.at) >= maxFramesPerSecond || m.bytes+n > maxBytesPerSecond) {
		return max(m.at[0].Add(window).Sub(now), time.Millisecond)
	}
	m.at, m.sizes = append(m.at, now), append(m.sizes, n)
	m.bytes += n
	return 0
}
