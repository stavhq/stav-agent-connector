package crossinglog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testAgent = "00000000-0000-4000-8000-000000000001"

var t0 = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func hashOf(frame string) string {
	s := sha256.Sum256([]byte(frame))
	return hex.EncodeToString(s[:])
}

// frame is one frame with when it crossed.
type frame struct {
	at        time.Duration // after t0
	direction string
	typ       string
	text      string
}

func task(n int) string {
	return fmt.Sprintf(`{"type":"task","task_id":"%032x","definition":"1","template":{}}`, n)
}

func progress(n int) string {
	return fmt.Sprintf(`{"type":"progress","task_id":"%032x","counters":{"model_calls":%d}}`, n, n)
}

// writeLog writes the frames with the real writer, at their own times, and returns the lines read
// back.
func writeLog(t *testing.T, dir string, fs []frame) []Entry {
	t.Helper()
	write(t, dir, fs)
	lines, err := ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// write writes the frames with the real writer, at their own times.
func write(t *testing.T, dir string, fs []frame) {
	t.Helper()
	var now time.Time
	l := NewWithClock(dir, func() time.Time { return now })
	for _, f := range fs {
		now = t0.Add(f.at)
		refusal := ""
		if f.typ == "unknown" {
			refusal = "invalid"
		}
		if err := l.Add(f.direction, f.typ, []byte(f.text), refusal); err != nil {
			t.Fatal(err)
		}
	}
}

// row is one broker row of the export.
type row struct {
	at        time.Duration
	direction string
	typ       string
	sha       string // "-" for no hash
}

func brokerRow(f frame, skew time.Duration) row {
	return row{f.at + skew, f.direction, f.typ, hashOf(f.text)}
}

// csvPiece writes a piece as the broker exports it: Python's csv writer ends lines with \r\n.
func csvPiece(agent string, from, to time.Duration, rows []row) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# stav crossing log 1; agent=%s; from=%s; to=%s\r\n", agent,
		t0.Add(from).Format(time.RFC3339), t0.Add(to).Format(time.RFC3339))
	b.WriteString("created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code\r\n")
	for _, r := range rows {
		sum := r.sha
		if sum == "-" {
			sum = ""
		}
		fmt.Fprintf(&b, "%s,%s,%s,%032x,120,%s,0,\r\n", t0.Add(r.at).Format("2006-01-02T15:04:05.000000Z07:00"), r.direction, r.typ, 1, sum)
	}
	return b.String()
}

func piece(t *testing.T, agent string, from, to time.Duration, rows []row) Piece {
	t.Helper()
	p, err := ReadPiece(strings.NewReader(csvPiece(agent, from, to, rows)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// session is two hours of a normal agent: a task in, accepted, progress and a result out.
func session() []frame {
	var fs []frame
	for i := 0; i < 8; i++ {
		at := time.Duration(i)*15*time.Minute + time.Minute
		fs = append(fs,
			frame{at, In, "task", task(i)},
			frame{at + time.Second, Out, "accepted", fmt.Sprintf(`{"type":"accepted","task_id":"%032x"}`, i)},
			frame{at + 2*time.Second, Out, "progress", progress(i)},
		)
	}
	return fs
}

func rowsFor(fs []frame, skew time.Duration) []row {
	var rs []row
	for _, f := range fs {
		rs = append(rs, brokerRow(f, skew))
	}
	return rs
}

func kinds(r Result) map[Kind]int {
	m := map[Kind]int{}
	for _, f := range r.Findings {
		m[f.Kind]++
	}
	return m
}

func TestTheSameFramesMatch(t *testing.T) {
	fs := session()
	// The connector logs a repeat of a progress frame it sent twice; the broker logs it once.
	lines := writeLog(t, t.TempDir(), append(fs, frame{fs[2].at + 3*time.Second, Out, "progress", fs[2].text}))
	r, err := Compare(lines, []Piece{piece(t, testAgent, -time.Hour, 3*time.Hour, rowsFor(fs, 700*time.Millisecond))})
	if err != nil {
		t.Fatal(err)
	}
	if r.Differences() != 0 || len(r.Findings) != 0 || r.Connector == 0 || r.Broker == 0 {
		t.Fatalf("%+v", r)
	}
	if !r.From.Equal(t0.Add(time.Minute)) || !r.To.Equal(t0.Add(106*time.Minute+2*time.Second)) {
		t.Fatal(r.From, r.To)
	}
}

func TestEachDifference(t *testing.T) {
	fs := session()
	mid := 50 * time.Minute
	notSent := frame{mid, Out, "result", `{"type":"result","task_id":"0","outcome":"done"}`}
	notLogged := frame{mid + time.Minute, Out, "progress", `{"type":"progress","forged":true}`}
	gotUnlogged := frame{mid + 2*time.Minute, In, "cancel", `{"type":"cancel","task_id":"5"}`}
	lines := writeLog(t, t.TempDir(), append(slicesClone(fs), notLogged, gotUnlogged))
	rows := append(rowsFor(fs, 0), brokerRow(notSent, 0))
	r, err := Compare(lines, []Piece{piece(t, testAgent, 0, 3*time.Hour, rows)})
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(r)
	if r.Differences() != 3 || k[BrokerOutMissing] != 1 || k[ConnectorOutMissing] != 1 || k[ConnectorInMissing] != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	want := []string{hashOf(notSent.text), hashOf(notLogged.text), hashOf(gotUnlogged.text)}
	for i, f := range r.Findings {
		if f.Entry.SHA256 != want[i] {
			t.Fatal(i, f)
		}
	}
	// A frame the connector refused is still matched by its hash.
	refused := frame{mid, In, "unknown", "not json"}
	lines = writeLog(t, t.TempDir(), append(slicesClone(fs), refused))
	if r, _ := Compare(lines, []Piece{piece(t, testAgent, 0, 3*time.Hour, append(rowsFor(fs, 0), row{mid, In, "", hashOf(refused.text)}))}); r.Differences() != 0 {
		t.Fatalf("%+v", r.Findings)
	}
}

func slicesClone(fs []frame) []frame { return append([]frame(nil), fs...) }

func TestWhatIsNotCounted(t *testing.T) {
	fs := session()
	mid := 50 * time.Minute
	relayError := frame{mid, In, "error", `{"type":"error","code":"agent_stopped"}`}
	lines := writeLog(t, t.TempDir(), append(slicesClone(fs), relayError))
	away := frame{mid + time.Minute, In, "task", task(99)}
	cancel := frame{mid + 2*time.Minute, In, "cancel", `{"type":"cancel","task_id":"99"}`}
	rows := append(rowsFor(fs, 0), brokerRow(away, 0), brokerRow(cancel, 0), row{mid + 3*time.Minute, Out, "", "-"}, row{mid + 4*time.Minute, In, "", "-"})
	r, err := Compare(lines, []Piece{piece(t, testAgent, 0, 3*time.Hour, rows)})
	if err != nil {
		t.Fatal(err)
	}
	k := kinds(r)
	if r.Differences() != 0 || k[SentWhileAway] != 2 || k[NoHash] != 2 || len(r.Findings) != 4 || r.RelayErrors != 1 {
		t.Fatalf("%+v", r.Findings)
	}
	// The broker never sends any other type: an in row of another type the connector never got
	// is a difference.
	odd := frame{mid + time.Minute, In, "answer", `{"type":"answer"}`}
	r, _ = Compare(lines, []Piece{piece(t, testAgent, 0, 3*time.Hour, append(rowsFor(fs, 0), brokerRow(odd, 0)))})
	if k := kinds(r); r.Differences() != 1 || k[BrokerInMissing] != 1 {
		t.Fatalf("%+v", r.Findings)
	}
}

func TestFiveMinutesAtEachEndAreNotCounted(t *testing.T) {
	first := frame{0, Out, "accepted", `{"type":"accepted","n":0}`}
	last := frame{time.Hour, Out, "accepted", `{"type":"accepted","n":9}`}
	// Missing from the broker: counted only from 5 minutes after the start to 5 minutes
	// before the end, both included.
	gone := []frame{
		{5*time.Minute - time.Second, Out, "progress", progress(1)},
		{5 * time.Minute, Out, "progress", progress(2)},
		{55 * time.Minute, Out, "progress", progress(3)},
		{55*time.Minute + time.Second, Out, "progress", progress(4)},
	}
	lines := writeLog(t, t.TempDir(), []frame{first, gone[0], gone[1], gone[2], gone[3], last})
	r, err := Compare(lines, []Piece{piece(t, testAgent, -time.Hour, 2*time.Hour, rowsFor([]frame{first, last}, 0))})
	if err != nil {
		t.Fatal(err)
	}
	if r.Differences() != 2 || r.Findings[0].Entry.SHA256 != hashOf(progress(2)) || r.Findings[1].Entry.SHA256 != hashOf(progress(3)) {
		t.Fatalf("%+v", r.Findings)
	}
	// A broker row a second outside the connector's log, when the clocks differ, still matches.
	r, _ = Compare(lines, []Piece{piece(t, testAgent, -time.Hour, 2*time.Hour, append(rowsFor([]frame{first, last}, -time.Second), rowsFor(gone, 0)...))})
	if r.Differences() != 0 {
		t.Fatalf("%+v", r.Findings)
	}
	// Under 10 minutes in common: nothing counted, no error.
	short := writeLog(t, t.TempDir(), []frame{first, {8 * time.Minute, Out, "progress", progress(1)}})
	r, err = Compare(short, []Piece{piece(t, testAgent, 0, time.Hour, nil)})
	if err != nil || r.Connector != 0 || r.Broker != 0 || len(r.Findings) != 0 {
		t.Fatal(r, err)
	}
}

func TestSeveralPieces(t *testing.T) {
	fs := session() // 0:01 to 1:46
	seam := time.Hour
	atSeam := frame{seam, Out, "progress", progress(50)}
	lines := writeLog(t, t.TempDir(), append(slicesClone(fs), atSeam))
	var early, late []row
	for _, r := range rowsFor(fs, 0) {
		if r.at < seam {
			early = append(early, r)
		} else {
			late = append(late, r)
		}
	}
	late = append(late, brokerRow(atSeam, 0))
	// In any order; the seam between two pieces is not an end.
	p1, p2 := piece(t, testAgent, -time.Hour, seam, early), piece(t, testAgent, seam, 3*time.Hour, late)
	r, err := Compare(lines, []Piece{p2, p1})
	// 25 lines; the first three and the last three are within 5 minutes of an end. The line at
	// the seam is counted.
	if err != nil || r.Differences() != 0 || r.Connector != 19 || r.Broker != 19 {
		t.Fatal(r, err)
	}
	// Without the late piece, the frame at the seam is past the end.
	if r, err := Compare(lines, []Piece{p1}); err != nil || r.Differences() != 0 {
		t.Fatal(r, err)
	}
	// Overlapping pieces: a row in both is judged once.
	extra := frame{30 * time.Minute, Out, "result", `{"type":"result","n":1}`}
	both := append(early, brokerRow(extra, 0))
	r, err = Compare(lines, []Piece{piece(t, testAgent, -time.Hour, seam, both), piece(t, testAgent, 0, 3*time.Hour, append(both, late...))})
	if err != nil || r.Differences() != 1 {
		t.Fatal(r, err)
	}
	// A gap between pieces would make every frame in it a difference: refused.
	_, err = Compare(lines, []Piece{piece(t, testAgent, -time.Hour, 30*time.Minute, nil), p2})
	var pe *PieceError
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "gap") {
		t.Fatal(err)
	}
}

func TestNoTimeInCommon(t *testing.T) {
	lines := writeLog(t, t.TempDir(), session())
	var pe *PieceError
	for name, c := range map[string]struct {
		lines  []Entry
		pieces []Piece
	}{
		"before":   {lines, []Piece{piece(t, testAgent, -3*time.Hour, -time.Hour, nil)}},
		"after":    {lines, []Piece{piece(t, testAgent, 3*time.Hour, 4*time.Hour, nil)}},
		"no lines": {nil, []Piece{piece(t, testAgent, 0, time.Hour, nil)}},
		"no piece": {lines, nil},
	} {
		if _, err := Compare(c.lines, c.pieces); !errors.As(err, &pe) {
			t.Fatal(name, err)
		}
	}
}

func TestReadDirReadsRotatedFiles(t *testing.T) {
	dir := t.TempDir()
	fs := session()
	writeLog(t, dir, fs[:6])
	// What rotate does on the first write of a new day.
	if err := os.Rename(filepath.Join(dir, current), filepath.Join(dir, prefix+"2026-10-31"+suffix)); err != nil {
		t.Fatal(err)
	}
	writeLog(t, dir, fs[6:])
	os.WriteFile(filepath.Join(dir, prefix+"notes"+suffix), []byte("not a log\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "crossings.jsonl.bak"), []byte("not a log\n"), 0o600)
	lines, err := ReadDir(dir)
	if err != nil || len(lines) != len(fs) {
		t.Fatal(len(lines), err)
	}
	for i, f := range fs {
		found := false
		for _, l := range lines {
			found = found || (l.SHA256 == hashOf(f.text) && l.Direction == f.direction && l.Type == f.typ && l.Time.Equal(t0.Add(f.at)))
		}
		if !found {
			t.Fatal("missing frame", i)
		}
	}
}

func TestReadDirReadsAgainAfterARotation(t *testing.T) {
	dir := t.TempDir()
	fs := session()
	writeLog(t, dir, fs[:6])
	rotations := 0
	listed = func() {
		if rotations > 0 {
			return
		}
		rotations++
		// The service starts a new day between the listing and the reading.
		if err := os.Rename(filepath.Join(dir, current), filepath.Join(dir, prefix+"2026-11-01"+suffix)); err != nil {
			t.Fatal(err)
		}
		write(t, dir, fs[6:])
	}
	defer func() { listed = func() {} }()
	lines, err := ReadDir(dir)
	if err != nil || rotations != 1 || len(lines) != len(fs) {
		t.Fatal(len(lines), rotations, err)
	}
	// Files that change at every reading: an error, not a part of the log.
	n := 0
	listed = func() {
		n++
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s2026-10-%02d%s", prefix, n, suffix)), nil, 0o600)
	}
	if _, err := ReadDir(dir); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Fatal(err)
	}
}

func TestHalfWrittenAndBadLines(t *testing.T) {
	good := func(t *testing.T) string {
		dir := t.TempDir()
		writeLog(t, dir, session()[:3])
		return dir
	}
	appendTo := func(t *testing.T, path, s string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	// A line being written: left out.
	dir := good(t)
	appendTo(t, filepath.Join(dir, current), `{"time":"2026-11-01T00:30:00Z","direction":"out","type":"pro`)
	if lines, err := ReadDir(dir); err != nil || len(lines) != 3 {
		t.Fatal(len(lines), err)
	}
	// A whole line with no newline yet: left out too.
	dir = good(t)
	appendTo(t, filepath.Join(dir, current), fmt.Sprintf(`{"time":"2026-11-01T00:30:00Z","direction":"out","type":"progress","bytes":2,"sha256":"%s","refusal":null,"frame":"{}"}`, hashOf("{}")))
	if lines, err := ReadDir(dir); err != nil || len(lines) != 3 {
		t.Fatal(len(lines), err)
	}
	// Not a line at the very end of the current file: left out.
	dir = good(t)
	appendTo(t, filepath.Join(dir, current), "{\"time\":\n")
	if lines, err := ReadDir(dir); err != nil || len(lines) != 3 {
		t.Fatal(len(lines), err)
	}
	// A bad line before the end: the log cannot be read.
	dir = good(t)
	appendTo(t, filepath.Join(dir, current), "{\"time\":\n")
	write(t, dir, session()[3:4])
	if _, err := ReadDir(dir); err == nil || !strings.Contains(err.Error(), "is not a crossing line") {
		t.Fatal(err)
	}
	// A bad last line of a rotated file is not being written: the log cannot be read.
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, prefix+"2026-10-30"+suffix), []byte(`{"time":"x","direction":"out","type":"a","sha256":"b"}`+"\n"), 0o600)
	if _, err := ReadDir(dir); err == nil {
		t.Fatal("a bad rotated line was read")
	}
	// A line of another shape.
	for _, bad := range []string{
		`{"time":"2026-11-01T00:00:00Z","direction":"sideways","type":"a","sha256":"` + hashOf("a") + `"}`,
		`{"time":"2026-11-01T00:00:00Z","direction":"out","type":"a","sha256":"` + strings.ToUpper(hashOf("a")) + `"}`,
		`{"time":"yesterday","direction":"out","type":"a","sha256":"` + hashOf("a") + `"}`,
		``,
	} {
		dir = good(t)
		appendTo(t, filepath.Join(dir, current), bad+"\n")
		write(t, dir, session()[3:4])
		if _, err := ReadDir(dir); err == nil {
			t.Fatal("read:", bad)
		}
	}
	// A link is not read.
	dir = t.TempDir()
	os.Symlink("/etc/hosts", filepath.Join(dir, current))
	if _, err := ReadDir(dir); err == nil {
		t.Fatal("a link was read")
	}
}

func TestALongFrameIsRead(t *testing.T) {
	big := `{"type":"progress","pad":"` + strings.Repeat("x", 1<<20) + `"}`
	lines := writeLog(t, t.TempDir(), []frame{{0, Out, "progress", big}})
	if len(lines) != 1 || lines[0].SHA256 != hashOf(big) {
		t.Fatal(lines)
	}
}

func TestReadPiece(t *testing.T) {
	fs := session()
	text := csvPiece(testAgent, 0, 3*time.Hour, append(rowsFor(fs[:2], 0), row{time.Minute, Out, "", "-"}))
	for name, s := range map[string]string{
		"crlf":     text,
		"lf":       strings.ReplaceAll(text, "\r\n", "\n"),
		"bom":      "\ufeff" + text,
		"no final": strings.TrimSuffix(text, "\r\n"),
		"quoted":   strings.Replace(text, ",task,", `,"task",`, 1),
	} {
		p, err := ReadPiece(strings.NewReader(s))
		if err != nil || p.Agent != testAgent || !p.From.Equal(t0) || !p.To.Equal(t0.Add(3*time.Hour)) || len(p.Rows) != 3 {
			t.Fatal(name, p, err)
		}
		if p.Rows[0] != (Entry{t0.Add(time.Minute), In, "task", hashOf(fs[0].text)}) || p.Rows[2].SHA256 != "" {
			t.Fatal(name, p.Rows)
		}
	}
	// Times with microseconds and an offset are the same instant.
	p, err := ReadPiece(strings.NewReader(strings.Replace(text, "from="+t0.Format(time.RFC3339), "from=2026-11-01T01:00:00.000000+01:00", 1)))
	if err != nil || !p.From.Equal(t0) {
		t.Fatal(p.From, err)
	}

	// As the broker writes it: six digits and a Z everywhere, "\n" between lines.
	broker := "# stav crossing log 1; agent=" + testAgent + "; from=2026-11-01T00:00:00.000000Z; to=2026-12-01T00:00:00.000000Z\n" +
		"created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code\n" +
		"2026-11-01T00:00:00.000000Z,in,task," + fmt.Sprintf("%032x", 7) + ",88," + hashOf("t") + ",0,\n" +
		"2026-11-30T23:59:59.999999Z,in,,,2000000,,0,frame_too_large\n"
	if p, err := ReadPiece(strings.NewReader(broker)); err != nil || len(p.Rows) != 2 || !p.Rows[0].Time.Equal(t0) || p.Rows[1].SHA256 != "" {
		t.Fatal(p, err)
	}

	header := "created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code\r\n"
	first := "# stav crossing log 1; agent=" + testAgent + "; from=2026-11-01T00:00:00Z; to=2026-12-01T00:00:00Z\r\n"
	okRow := "2026-11-01T00:01:00.000000Z,out,progress,,12," + hashOf("a") + ",0,\r\n"
	var pe *PieceError
	for name, s := range map[string]string{
		"empty":         "",
		"other format":  "# stav crossing log 2; agent=" + testAgent + "; from=2026-11-01T00:00:00Z; to=2026-12-01T00:00:00Z\r\n" + header,
		"no first line": header + okRow,
		"bad from":      strings.Replace(first, "2026-11-01T00:00:00Z", "November", 1) + header,
		"from after to": strings.Replace(first, "2026-11-01T00:00:00Z", "2026-12-02T00:00:00Z", 1) + header,
		"no header":     first,
		"other header":  first + "created_at,direction,type\r\n",
		"short row":     first + header + "2026-11-01T00:01:00Z,out\r\n",
		"bad time":      first + header + strings.Replace(okRow, "2026-11-01T00:01:00.000000Z", "soon", 1),
		"bad direction": first + header + strings.Replace(okRow, ",out,", ",up,", 1),
		"bad hash":      first + header + strings.Replace(okRow, hashOf("a"), "abc", 1),
		"before from":   first + header + strings.Replace(okRow, "2026-11-01T00:01:00", "2026-10-31T23:59:59", 1),
		"at to":         first + header + strings.Replace(okRow, "2026-11-01T00:01:00", "2026-12-01T00:00:00", 1),
		"bad quote":     first + header + "\"2026,out\r\n",
	} {
		if _, err := ReadPiece(strings.NewReader(s)); !errors.As(err, &pe) {
			t.Fatal(name, err)
		}
	}
	if p, err := ReadPiece(strings.NewReader(first + header + okRow)); err != nil || len(p.Rows) != 1 {
		t.Fatal(p, err)
	}
}
