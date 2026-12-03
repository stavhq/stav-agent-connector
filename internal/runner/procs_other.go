//go:build unix && !linux

package runner

func adoptOrphans() {}

// descendants: this system has no way to find a process that left its group. One that does
// (setsid) outlives its run here; README.md says so.
func descendants(int) []int { return nil }
