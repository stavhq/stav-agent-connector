package crossinglog

// Comparing the connector's log with the broker's export (PROTOCOL.md § The crossing logs).
// The logs are two sets of (direction, sha256), not two lists: one side can log a repeat the
// other does not. Nothing here reads or keeps the words of a frame.

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Margin is how close to an end of the compared time a frame may be and still not count: the
// two clocks differ.
const Margin = 5 * time.Minute

// Entry is one frame as the compare sees it: when, which way, its type and its hash.
type Entry struct {
	Time      time.Time
	Direction string
	Type      string // "" for a frame the broker could not read
	SHA256    string // "" for a broker row without a hash
}

// Piece is one piece of the broker's export.
type Piece struct {
	Agent    string
	From, To time.Time // From is included, To is not
	Rows     []Entry
}

// PieceError means the pieces are wrong: another agent, another format, no time in common.
type PieceError struct{ msg string }

func (e *PieceError) Error() string { return e.msg }

func pieceErr(format string, a ...any) error { return &PieceError{fmt.Sprintf(format, a...)} }

// Kind is what a finding is.
type Kind int

// The kinds, in the order they are printed. The first three are differences.
const (
	BrokerOutMissing    Kind = iota // a broker out row the connector did not send
	BrokerInMissing                 // a broker in row of a type it never sends, which the connector did not get
	ConnectorOutMissing             // a frame left the data side and the broker has no row for it
	ConnectorInMissing              // the connector got a frame the broker did not log
	SentWhileAway                   // a broker task or cancel the connector never got: listed, not counted
	NoHash                          // a broker row without a hash: listed, not counted
)

// Difference reports whether k makes the logs differ.
func (k Kind) Difference() bool { return k <= ConnectorInMissing }

// Finding is one frame the compare lists.
type Finding struct {
	Kind  Kind
	Entry Entry
}

// Result is the answer of Compare.
type Result struct {
	// From and To are the time both logs cover. Frames closer than Margin to either end are not
	// counted.
	From, To time.Time
	// Connector and Broker are how many lines and rows were counted.
	Connector, Broker int
	// RelayErrors is how many connector in lines of type error were left out: the relay's own
	// last word before it closes. They are not counted and not listed.
	RelayErrors int
	// Findings are sorted by kind, then by time.
	Findings []Finding
}

// Differences is how many findings are differences.
func (r Result) Differences() int {
	n := 0
	for _, f := range r.Findings {
		if f.Kind.Difference() {
			n++
		}
	}
	return n
}

// Compare compares the connector's lines with the broker's pieces. It returns a *PieceError when
// the pieces leave a gap or have no time in common with the lines.
func Compare(lines []Entry, pieces []Piece) (Result, error) {
	if len(pieces) == 0 {
		return Result{}, pieceErr("no piece of the export was given")
	}
	ordered := slices.Clone(pieces)
	slices.SortFunc(ordered, func(a, b Piece) int { return a.From.Compare(b.From) })
	start, end := ordered[0].From, ordered[0].To
	for _, p := range ordered[1:] {
		// A gap would make every frame of the missing time look like a difference.
		if p.From.After(end) {
			return Result{}, pieceErr("the pieces leave a gap from %s to %s: download that month too, or compare each run of months on its own",
				end.UTC().Format(time.RFC3339), p.From.UTC().Format(time.RFC3339))
		}
		if p.To.After(end) {
			end = p.To
		}
	}
	if len(lines) == 0 {
		return Result{}, pieceErr("no time in common: this connector's log has no lines")
	}
	oldest, newest := lines[0].Time, lines[0].Time
	for _, l := range lines[1:] {
		if l.Time.Before(oldest) {
			oldest = l.Time
		}
		if l.Time.After(newest) {
			newest = l.Time
		}
	}
	r := Result{From: later(oldest, start), To: earlier(newest, end)}
	if !r.From.Before(r.To) {
		return Result{}, pieceErr("no time in common: this connector's log runs from %s to %s, the pieces from %s to %s",
			oldest.UTC().Format(time.RFC3339), newest.UTC().Format(time.RFC3339),
			start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
	}
	counted := func(t time.Time) bool {
		return !t.Before(r.From.Add(Margin)) && !t.After(r.To.Add(-Margin))
	}

	// Each side is looked up in all of the other's log, so a frame near an end still finds its
	// match when the two clocks differ.
	inConnector := make(map[string]bool, len(lines))
	for _, l := range lines {
		inConnector[l.Direction+" "+l.SHA256] = true
	}
	inBroker := map[string]bool{}
	seen := map[Entry]bool{} // pieces may overlap: a row is judged once
	var rows []Entry
	for _, p := range ordered {
		for _, row := range p.Rows {
			if seen[row] {
				continue
			}
			seen[row] = true
			rows = append(rows, row)
			if row.SHA256 != "" {
				inBroker[row.Direction+" "+row.SHA256] = true
			}
		}
	}

	add := func(k Kind, e Entry) { r.Findings = append(r.Findings, Finding{k, e}) }
	for _, row := range rows {
		if !counted(row.Time) {
			continue
		}
		r.Broker++
		switch {
		case row.SHA256 == "":
			add(NoHash, row)
		case inConnector[row.Direction+" "+row.SHA256]:
		case row.Direction == In && (row.Type == "task" || row.Type == "cancel"):
			add(SentWhileAway, row)
		case row.Direction == In:
			// The broker sends only task and cancel: another type is a difference too.
			add(BrokerInMissing, row)
		default:
			add(BrokerOutMissing, row)
		}
	}
	for _, l := range lines {
		if !counted(l.Time) {
			continue
		}
		if l.Direction == In && l.Type == "error" {
			r.RelayErrors++
			continue
		}
		r.Connector++
		switch {
		case inBroker[l.Direction+" "+l.SHA256]:
		case l.Direction == Out:
			add(ConnectorOutMissing, l)
		default:
			add(ConnectorInMissing, l)
		}
	}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		if a.Kind != b.Kind {
			return int(a.Kind) - int(b.Kind)
		}
		return a.Entry.Time.Compare(b.Entry.Time)
	})
	return r, nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ReadDir reads every crossings*.jsonl in dir, the rotated files too. It only reads: the service
// may write while it runs. A half-written last line is left out; any other bad line is an error.
func ReadDir(dir string) ([]Entry, error) {
	// The service renames crossings.jsonl on the first write of a new day, and removes old files.
	// When that happens while the files are read, a day's lines could be missed: read again. A line
	// read twice changes no set.
	for try := 0; ; try++ {
		lines, changed, err := readDir(dir)
		if (changed || errors.Is(err, fs.ErrNotExist)) && try < 3 {
			continue
		}
		if err == nil && changed {
			err = errors.New("the files kept changing while they were read: try again")
		}
		return lines, err
	}
}

// readDir reads the files, and reports whether the list of files changed while it read them.
func readDir(dir string) ([]Entry, bool, error) {
	names, err := logNames(dir)
	if err != nil {
		return nil, false, err
	}
	listed()
	var all []Entry
	for _, name := range names {
		lines, err := readFile(filepath.Join(dir, name))
		if err != nil {
			return nil, false, err
		}
		all = append(all, lines...)
	}
	after, err := logNames(dir)
	if err != nil {
		return nil, false, err
	}
	return all, !slices.Equal(names, after), nil
}

// listed runs after the first listing. A test rotates the log there.
var listed = func() {}

// logNames lists the log files in dir, sorted.
func logNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if logName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// logName reports whether name is crossings.jsonl or crossings-YYYY-MM-DD.jsonl.
func logName(name string) bool {
	if name == current {
		return true
	}
	day, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	day, ok = strings.CutSuffix(day, suffix)
	if !ok {
		return false
	}
	_, err := time.Parse(time.DateOnly, day)
	return err == nil
}

func readFile(path string) ([]Entry, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLines(f, filepath.Base(path))
}

// readLines reads one file's lines. A line holds the whole frame, so it is read without a length
// limit, and only time, direction, type and hash are kept.
func readLines(r io.Reader, name string) ([]Entry, error) {
	br := bufio.NewReader(r)
	var out []Entry
	for n := 1; ; n++ {
		raw, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			// No newline at the end: a line being written, or one a crash cut short.
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		e, ok := parseLine(raw)
		if !ok {
			if _, err := br.Peek(1); errors.Is(err, io.EOF) && name == current {
				return out, nil // the very end of the current file: half-written
			}
			return nil, fmt.Errorf("%s line %d is not a crossing line", name, n)
		}
		out = append(out, e)
	}
}

func parseLine(raw []byte) (Entry, bool) {
	var l struct {
		Time      string `json:"time"`
		Direction string `json:"direction"`
		Type      string `json:"type"`
		SHA256    string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return Entry{}, false
	}
	t, err := time.Parse(time.RFC3339, l.Time)
	if err != nil || (l.Direction != In && l.Direction != Out) || !hashPattern.MatchString(l.SHA256) {
		return Entry{}, false
	}
	return Entry{Time: t.UTC(), Direction: l.Direction, Type: l.Type, SHA256: l.SHA256}, true
}

// Header is the second line of a piece.
var Header = []string{"created_at", "direction", "frame_type", "task_id", "bytes", "sha256", "bits", "refusal_code"}

var firstLine = regexp.MustCompile(`^# stav crossing log 1; agent=([^;]+); from=([^;]+); to=([^;]+)$`)

// ReadPiece reads one piece of the export. A piece of another format is a *PieceError; an error
// while reading is a plain error.
func ReadPiece(r io.Reader) (Piece, error) {
	br := bufio.NewReader(r)
	first, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Piece{}, err
	}
	first = strings.TrimPrefix(first, "\ufeff")
	first = strings.TrimRight(first, "\r\n")
	m := firstLine.FindStringSubmatch(first)
	if m == nil {
		return Piece{}, pieceErr("the first line is not \"# stav crossing log 1; …\": not a piece of the crossing log export")
	}
	p := Piece{Agent: m[1]}
	if p.From, err = time.Parse(time.RFC3339Nano, m[2]); err != nil {
		return Piece{}, pieceErr("the first line has no valid from time")
	}
	if p.To, err = time.Parse(time.RFC3339Nano, m[3]); err != nil {
		return Piece{}, pieceErr("the first line has no valid to time")
	}
	if !p.From.Before(p.To) {
		return Piece{}, pieceErr("the first line's from is not before its to")
	}
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = len(Header)
	cr.ReuseRecord = true
	header, err := cr.Read()
	if err != nil {
		if pe := (*csv.ParseError)(nil); errors.As(err, &pe) || errors.Is(err, io.EOF) {
			return Piece{}, pieceErr("the second line is not the header of the crossing log export")
		}
		return Piece{}, err
	}
	if !slices.Equal(header, Header) {
		return Piece{}, pieceErr("the second line is not the header of the crossing log export")
	}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return p, nil
		}
		if err != nil {
			if pe := (*csv.ParseError)(nil); errors.As(err, &pe) {
				return Piece{}, pieceErr("line %d is not a row of the crossing log export", pe.Line+1)
			}
			return Piece{}, err
		}
		line, _ := cr.FieldPos(0)
		e, ok := parseRow(rec)
		if !ok {
			return Piece{}, pieceErr("line %d is not a row of the crossing log export", line+1)
		}
		if e.Time.Before(p.From) || !e.Time.Before(p.To) {
			return Piece{}, pieceErr("line %d is outside the piece's from and to", line+1)
		}
		p.Rows = append(p.Rows, e)
	}
}

func parseRow(rec []string) (Entry, bool) {
	t, err := time.Parse(time.RFC3339Nano, rec[0])
	if err != nil {
		return Entry{}, false
	}
	dir, sum := rec[1], strings.ToLower(rec[5])
	if (dir != In && dir != Out) || (sum != "" && !hashPattern.MatchString(sum)) {
		return Entry{}, false
	}
	return Entry{Time: t.UTC(), Direction: dir, Type: rec[2], SHA256: sum}, true
}

// NewWithClock is New with another clock, for tests.
func NewWithClock(dir string, now func() time.Time) *Log { return &Log{dir: dir, now: now} }
