// Package report keeps what the harness wrote during a task, in reports/<task id>.json in the
// state directory, for a person on this machine. Nothing here is ever sent.
package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
)

// Keep is how long a report is kept.
const Keep = 90 * 24 * time.Hour

const dirName = "reports"

// Report is one task.
type Report struct {
	TaskID  string    `json:"task_id"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended"`
	Prompt  string    `json:"prompt"`
	Outputs []string  `json:"outputs"` // what each run wrote: one, or two with a repair run
	Report  string    `json:"report"`  // the answer's own report text
	Result  string    `json:"result"`  // done, or the reason or code the task ended with
	// Questions are what a person was asked, and the answers.
	Questions []ask.Record `json:"questions,omitempty"`
}

// Write stores r and removes reports past Keep.
func Write(stateDir string, r Report) error {
	dir := filepath.Join(stateDir, dirName)
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, r.TaskID+".json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > Keep {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}
