package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/watch"
	"github.com/stavhq/stav-agent-connector/internal/watchwire"
)

// How long `pair` waits for the passkey after the code was used (the service gives it 2 minutes),
// how often it looks at the files, and how long the running connector needs to see a new code (it
// looks every 2 s) and connect: a code typed before that finds nobody.
var (
	pairPasskeyWait = 130 * time.Second
	pairLook        = time.Second
	pairReady       = 3 * time.Second
)

// watch keeps the connection for paired computers until ctx ends. It needs no harness and no task,
// and nothing about it can stop the agent.
func (c *common) watch(ctx context.Context, dir *state.Dir, f *feed.Feed, desk *ask.Desk, log *slog.Logger) {
	url, err := config.WatchURL(c.relay)
	if err != nil {
		log.Warn("watch_off", "error", err.Error())
		return
	}
	o := watch.Options{URL: url, Version: version, Dir: dir, Site: c.cfg.Portal, Feed: f, Desk: desk, Log: log}
	if c.screen != nil {
		o.Screen = c.screen.Source()
	}
	watch.Run(ctx, o)
}

// mayBeAsked reports whether a paired computer may answer the harness's questions. Nobody may when the
// list cannot be read.
func mayBeAsked(dir *state.Dir) bool {
	list, err := dir.Devices()
	return err == nil && slices.ContainsFunc(list, func(d state.Device) bool { return d.CanAnswer })
}

// openState opens the state directory of an enrolled connector, for `pair` and `devices`.
func openState(c *common, stderr io.Writer) *state.Dir {
	dir, err := state.Open(c.stateDir)
	if err == nil {
		_, err = dir.Agent()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil
	}
	return dir
}

func cmdPair(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	canAnswer := fs.Bool("can-answer", false, "the computer may also answer the agent's questions")
	c, code := load(fs, args, stderr, false)
	if c == nil {
		return code
	}
	dir := openState(c, stderr)
	if dir == nil {
		return exitError
	}
	return pair(ctx, dir, *canAnswer, stdout, stderr)
}

func pair(ctx context.Context, dir *state.Dir, canAnswer bool, stdout, stderr io.Writer) int {
	// A closed terminal must not leave a code behind that works.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stop()
	list, err := dir.Devices()
	if err == nil && len(list) >= state.MaxDevices {
		err = state.ErrTooManyDevices
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	code := watchwire.NewCode()
	p, err := dir.NewPairing(code, canAnswer, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	defer dir.UsePairing(p, time.Now()) // the code ends with this command (the time is now: it is valid)
	select {
	case <-ctx.Done():
		fmt.Fprintln(stderr, "stopped. There is no code.")
		return exitError
	case <-time.After(pairReady):
	}
	fmt.Fprintf(stdout, `Pairing code:  %s

It works once, for 10 minutes. Whoever has it can pair a computer with this agent and see its data.
On your own computer, in a terminal that no coding agent can read, run:

  stav agent pair <agent>

and type the code. The connector must be running here. Ctrl-C ends the code.
`, watchwire.GroupCode(code))

	t := time.NewTicker(pairLook)
	defer t.Stop()
	used := false
	end := time.Unix(p.ExpiresAt, 0)
	for {
		select {
		case <-ctx.Done():
			if used {
				fmt.Fprintln(stderr, "stopped. The code was used already: `stav-agent-connector devices` shows if a computer was paired.")
			} else {
				fmt.Fprintln(stderr, "stopped. The code no longer works.")
			}
			return exitError
		case <-t.C:
		}
		now := time.Now()
		// The code first: a computer is stored only after its code is gone.
		left, perr := dir.Pairing(now)
		list, derr := dir.Devices()
		if err := errors.Join(perr, derr); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		for _, d := range list {
			if d.Pairing == p.ID() {
				fmt.Fprintf(stdout, "\nPaired: %s  (id %s, %s)\n", shown(d.Name), d.ID(), mayAnswer(d))
				return exitOK
			}
		}
		switch {
		case !now.Before(end) && used:
			fmt.Fprintln(stderr, "no computer was paired. Run this command again for a new code.")
			return exitError
		case !now.Before(end):
			fmt.Fprintln(stderr, "the code ran out. Run this command again for a new one.")
			return exitError
		case !used && (left == nil || left.ID() != p.ID()):
			used, end = true, now.Add(pairPasskeyWait)
			fmt.Fprintln(stdout, "\nThe code was used, or a newer one took its place. Waiting for the passkey …")
		}
	}
}

func cmdDevices(args []string, stdout, stderr io.Writer) int {
	remove, id := len(args) > 0 && args[0] == "remove", ""
	if remove {
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			usage(stderr)
			return exitUsage
		}
		id, args = strings.ToUpper(args[1]), args[2:]
	}
	fs := flag.NewFlagSet("devices", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c, code := load(fs, args, stderr, false)
	if c == nil {
		return code
	}
	dir := openState(c, stderr)
	if dir == nil {
		return exitError
	}
	if remove {
		d, found, err := dir.RemoveDevice(id)
		if err == nil && !found {
			err = errors.New("no paired computer has this id: run `stav-agent-connector devices`")
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
		fmt.Fprintf(stdout, "removed %s (id %s). If it is watching now, that ends within seconds.\n", shown(d.Name), d.ID())
		return exitOK
	}
	list, err := dir.Devices()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no computer is paired")
		return exitOK
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tPAIRED\tMAY ANSWER")
	for _, d := range list {
		answer := "no"
		if d.CanAnswer {
			answer = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.ID(), shown(d.Name), time.Unix(d.PairedAt, 0).Format("2006-01-02 15:04"), answer)
	}
	w.Flush()
	return exitOK
}

// shown makes a name another computer sent fit for a terminal.
func shown(name string) string { return frames.Printable(name, 64) }

func mayAnswer(d state.Device) string {
	if d.CanAnswer {
		return "may watch and answer"
	}
	return "may watch"
}
