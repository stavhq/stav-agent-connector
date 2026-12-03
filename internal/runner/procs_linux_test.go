package runner

import (
	"context"
	"os/exec"
	"testing"
)

// A process that leaves the group and the session is still found.
func TestADaemonEndsWithTheRun(t *testing.T) {
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid command")
	}
	r := start(t, `setsid sh -c 'echo $$ > "$RIG_DIR/child"; trap "" TERM HUP; (while :; do sleep 0.05; done) >/dev/null 2>&1 & while :; do sleep 0.05; done' >/dev/null 2>&1 &
while [ ! -s "$RIG_DIR/child" ]; do sleep 0.02; done; echo out`)
	res, err := r.c.Run(context.Background(), request(idA, 30))
	if err != nil || res.Status != "finished" || res.Output != "out\n" {
		t.Fatalf("%+v %v", res, err)
	}
	if !dead(r.pid(t, "child")) {
		t.Fatal("the daemon is alive")
	}
	if left := descendants(0); len(left) != 0 {
		t.Fatal("left:", left)
	}
}
