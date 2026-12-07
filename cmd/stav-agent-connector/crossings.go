package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/frames"
)

// exitDiffer: the two crossing logs differ (PROTOCOL.md § Comparing them).
const exitDiffer = 5

var headings = map[crossinglog.Kind]string{
	crossinglog.BrokerOutMissing:    "Difference: the broker logged a frame from the data side that this connector did not send",
	crossinglog.BrokerInMissing:     "Difference: the broker logged a frame to this connector of a type it never sends, and this connector did not get it",
	crossinglog.ConnectorOutMissing: "Difference: a frame left the data side and the broker has no row for it",
	crossinglog.ConnectorInMissing:  "Difference: this connector got a frame the broker did not log",
	crossinglog.SentWhileAway:       "Not counted: the broker sent it while the agent was away",
	crossinglog.NoHash:              "Not counted: the broker did not hash it, so it cannot be matched",
}

// cmdCrossings is `crossings compare <piece.csv> …`. It only reads, and takes no lock, so it runs
// while the service runs.
func cmdCrossings(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "compare" {
		usage(stderr)
		return exitUsage
	}
	args = args[1:]
	var paths []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		paths, args = append(paths, args[0]), args[1:]
	}
	if len(paths) == 0 {
		usage(stderr)
		return exitUsage
	}
	fs := flag.NewFlagSet("crossings compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c, code := load(fs, args, stderr, false)
	if c == nil {
		return code
	}
	dir := openState(c, stderr)
	if dir == nil {
		return exitError
	}
	agent, err := dir.Agent()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}

	var pieces []crossinglog.Piece
	for _, path := range paths {
		p, err := readPiece(path)
		var pe *crossinglog.PieceError
		if errors.As(err, &pe) {
			fmt.Fprintf(stderr, "%s: %v\n", path, err)
			return exitUsage
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		if !strings.EqualFold(p.Agent, agent.AgentID) {
			fmt.Fprintf(stderr, "%s is the log of agent %s, and this connector is agent %s\n",
				path, frames.Printable(p.Agent, 64), agent.AgentID)
			return exitUsage
		}
		pieces = append(pieces, p)
	}
	lines, err := crossinglog.ReadDir(dir.Path)
	if err != nil {
		fmt.Fprintln(stderr, "reading this connector's crossing log:", err)
		return exitError
	}
	r, err := crossinglog.Compare(lines, pieces)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	printResult(stdout, r)
	if r.Differences() > 0 {
		return exitDiffer
	}
	return exitOK
}

func readPiece(path string) (crossinglog.Piece, error) {
	f, err := os.Open(path)
	if err != nil {
		return crossinglog.Piece{}, err
	}
	defer f.Close()
	p, err := crossinglog.ReadPiece(f)
	if err != nil {
		var pe *crossinglog.PieceError
		if !errors.As(err, &pe) {
			err = fmt.Errorf("reading %s: %w", path, err)
		}
	}
	return p, err
}

func printResult(w io.Writer, r crossinglog.Result) {
	from, to := r.From.Add(crossinglog.Margin), r.To.Add(-crossinglog.Margin)
	if to.Before(from) {
		fmt.Fprintf(w, "Both logs cover %s to %s: under 10 minutes, and 5 minutes are left out at each end.\n",
			r.From.UTC().Format(time.RFC3339), r.To.UTC().Format(time.RFC3339))
	} else {
		fmt.Fprintf(w, "Compared %s to %s (5 minutes left out at each end): %d lines from this connector, %d rows from the broker.\n",
			from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339), r.Connector, r.Broker)
	}
	last := crossinglog.Kind(-1)
	for _, f := range r.Findings {
		if f.Kind != last {
			fmt.Fprintf(w, "\n%s\n", headings[f.Kind])
			last = f.Kind
		}
		typ := frames.Printable(f.Entry.Type, 32)
		if typ == "" {
			typ = "(unread)"
		}
		sum := f.Entry.SHA256
		if sum == "" {
			sum = "(no hash)"
		}
		fmt.Fprintf(w, "  %s  %-3s  %-10s  %s\n", f.Entry.Time.UTC().Format(time.RFC3339Nano), f.Entry.Direction, typ, sum)
	}
	fmt.Fprintln(w)
	if r.RelayErrors > 0 {
		fmt.Fprintf(w, "Not counted: %d error frames, the relay's last word before it closed.\n", r.RelayErrors)
	}
	switch n := r.Differences(); {
	case r.Connector == 0 && r.Broker == 0:
		fmt.Fprintln(w, "Nothing to compare: no frame in that time.")
	case n == 0:
		fmt.Fprintln(w, "No difference.")
	case n == 1:
		fmt.Fprintln(w, "1 difference.")
	default:
		fmt.Fprintf(w, "%d differences.\n", n)
	}
}
