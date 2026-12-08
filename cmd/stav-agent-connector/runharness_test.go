package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunHarnessFlags(t *testing.T) {
	for _, args := range [][]string{
		{"run-harness"},
		{"run-harness", "--"},
		{"run-harness", "--size", "10x10", "--", "true"},
		{"run-harness", "--size", "120", "--", "true"},
		{"run-harness", "--screen", "relative/path", "--", "true"},
		{"run-harness", "--screen", "http://x", "--", "true"},
	} {
		var out, errb bytes.Buffer
		if code := realMain(args, &out, &errb); code != exitUsage || out.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", args, code, out.String())
		}
	}
	var out bytes.Buffer
	realMain([]string{"help"}, &out, &out)
	if !strings.Contains(out.String(), "run-harness [--screen unix:///PATH] [--size COLSxROWS] -- COMMAND") {
		t.Fatal("run-harness is not in the usage")
	}
}
