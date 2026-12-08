//go:build unix

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/state"
)

// screenSettings writes a settings file with a screen socket; decl is put in as it is.
func screenSettings(t *testing.T, socket, decl string) (path, stateDir string) {
	t.Helper()
	tmp := t.TempDir()
	stateDir = filepath.Join(tmp, "state")
	raw := fmt.Sprintf(`{"access":[],"harness_user":"1","state_dir":%q,"probe_result_file":%q,
		"harness_url":"unix:///nowhere/runner.sock","screen_socket":"unix://%s"%s}`,
		stateDir, filepath.Join(tmp, "r.json"), socket, decl)
	path = filepath.Join(tmp, "config.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, stateDir
}

// R-6: a screen without the harness's promise to ask through the connector. Neither run nor probe
// gets past the settings, so no hello and no stop is ever sent.
func TestNoScreenWithoutTheDeclaration(t *testing.T) {
	for _, decl := range []string{"", `,"harness_asks_through_connector":false`} {
		path, _ := screenSettings(t, "/run/stav-agent-screen/screen.sock", decl)
		for _, cmd := range []string{"run", "probe"} {
			var out, errOut bytes.Buffer
			if code := realMain([]string{cmd, "--config", path}, &out, &errOut); code != exitError ||
				!strings.Contains(errOut.String(), config.DeclarationMissing) {
				t.Errorf("%s %q: exit %d, %s", cmd, decl, code, errOut.String())
			}
		}
	}
}

// run makes the screen socket before it goes online, and stops with the fix when it cannot.
func TestRunStopsWhenTheScreenSocketCannotBeMade(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir", "screen.sock")
	path, stateDir := screenSettings(t, missing, `,"harness_asks_through_connector":true`)
	dir, err := state.Create(stateDir)
	if err == nil {
		_, err = dir.NewPendingKey()
	}
	if err == nil {
		err = dir.CommitEnrolment(state.Agent{AgentID: agentID, TeamID: teamID}, e2eKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := realMain([]string{"run", "--config", path, "--relay", "wss://relay.invalid/agent"}, &out, &errOut)
	if code != exitError || !strings.Contains(errOut.String(), "screen socket directory") || !strings.Contains(errOut.String(), "create it") {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), `"msg":"start"`) {
		t.Fatal("the agent started before the screen socket was made")
	}
}
