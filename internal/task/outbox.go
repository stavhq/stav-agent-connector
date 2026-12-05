package task

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/frames"
)

// box is the outbox file: the frames of the last accepted task, as the exact text sent, so a
// repeat is the same bytes also after a restart.
type box struct {
	TaskID   string          `json:"task_id"`
	Accepted string          `json:"accepted"`
	Progress string          `json:"progress"`
	Counters frames.Counters `json:"counters"` // of the latest progress
	Final    string          `json:"final"`
	Logged   []string        `json:"logged"` // SHA-256 of the frames already in the crossing log
}

// load reads the outbox after a start. A task that was running then has lost its run.
func (m *Manager) load() error {
	raw, err := m.o.Dir.Outbox()
	if err != nil || raw == nil {
		return err
	}
	var b box
	if err := json.Unmarshal(raw, &b); err != nil || !frames.TaskIDOK(b.TaskID) || !b.Counters.OK() {
		return errors.New("outbox.json in the state directory is not valid: remove it to start without the last task's result")
	}
	m.box = b
	if b.Final != "" {
		return nil
	}
	f, err := frames.BuildFailed(b.TaskID, codeAgentFailed, b.Counters)
	if err != nil {
		return err
	}
	m.box.Final = string(f)
	m.o.Log.Warn("task_lost_at_restart", "task_id", b.TaskID)
	return m.save()
}

// save writes the outbox. The caller holds m.mu, or is the only one.
func (m *Manager) save() error {
	b, err := json.Marshal(m.box)
	if err != nil {
		return err
	}
	return m.o.Dir.WriteOutbox(b)
}

// transmit sends a frame that is already in the outbox, when there is a connection. It goes into
// the crossing log first, once; a frame that cannot be logged is not sent. The caller holds m.mu.
func (m *Manager) transmit(typ, frame string) {
	if m.send == nil || frame == "" {
		return
	}
	id := frameID(frame)
	if !slices.Contains(m.box.Logged, id) {
		if err := m.o.Crossings.Add(crossinglog.Out, typ, []byte(frame), ""); err != nil {
			m.o.Log.Error("crossing_not_logged", "type", typ, "task_id", m.box.TaskID, "error", err.Error())
			m.tryAgain()
			return
		}
		m.box.Logged = append(m.box.Logged, id)
		// Only the accepted, the latest progress and the final can come again.
		if len(m.box.Logged) > 3 {
			m.box.Logged = slices.Delete(m.box.Logged, 1, 2)
		}
		if err := m.save(); err != nil {
			m.o.Log.Error("outbox_not_written", "task_id", m.box.TaskID, "error", err.Error())
		}
	}
	if err := m.send([]byte(frame)); err != nil {
		m.o.Log.Warn("frame_not_sent", "type", typ, "task_id", m.box.TaskID)
	}
}

func frameID(frame string) string {
	sum := sha256.Sum256([]byte(frame))
	return hex.EncodeToString(sum[:])
}

// tryAgain sends the result, or the latest progress, again in a while, when it could not be logged or
// kept. The broker does not ask for it, so without this it would wait for the next connection, and a
// wait for a person would not be known. One timer is enough: it sends what is the latest at that
// moment. The caller holds m.mu.
func (m *Manager) tryAgain() {
	if m.retry != nil {
		return
	}
	m.retry = time.AfterFunc(m.o.Timings.Retry, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.retry = nil
		typ, frame := "result", m.box.Final
		if frame == "" {
			typ, frame = "progress", m.box.Progress
		}
		if frame == "" || slices.Contains(m.box.Logged, frameID(frame)) { // a new connection may have sent it
			return
		}
		if typ == "progress" {
			if err := m.save(); err != nil {
				m.tryAgain()
				return
			}
		}
		m.transmit(typ, frame)
	})
}

// again sends what the broker must have for the last task: after a hello, and when it repeats the
// task. The caller holds m.mu.
func (m *Manager) again() {
	if m.box.Final != "" {
		m.transmit("result", m.box.Final)
		return
	}
	m.transmit("accepted", m.box.Accepted)
	m.transmit("progress", m.box.Progress)
}

// accept makes id the outbox's task and sends `accepted`. Without the file nothing is sent and the
// task is not started: a restart could otherwise start it twice.
func (m *Manager) accept(id string) bool {
	f, err := frames.BuildAccepted(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		old := m.box
		m.box = box{TaskID: id, Accepted: string(f)}
		if err = m.save(); err != nil {
			m.box = old
		}
	}
	if err != nil {
		m.o.Log.Error("task_not_accepted", "task_id", id, "error", err.Error())
		return false
	}
	m.transmit("accepted", m.box.Accepted)
	return true
}

func (m *Manager) progress(id string, c frames.Counters, w frames.Wait) {
	f, err := frames.BuildProgress(id, c, w)
	if err != nil {
		m.o.Log.Error("progress_not_built", "task_id", id)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.box.Progress, m.box.Counters = string(f), c
	if err := m.save(); err != nil {
		m.o.Log.Error("outbox_not_written", "task_id", id, "error", err.Error())
		m.tryAgain()
		return
	}
	m.transmit("progress", m.box.Progress)
}

func (m *Manager) final(f []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.box.Final = string(f)
	if err := m.save(); err != nil {
		// Sent all the same: a result that arrives is better than none.
		m.o.Log.Error("outbox_not_written", "task_id", m.box.TaskID, "error", err.Error())
	}
	m.transmit("result", m.box.Final)
}
