// Command stav-agent-connector runs beside a Sovereign Data Agent and connects it out to Stav
// (PROTOCOL.md).
//
//	stav-agent-connector enrol                  once, as the connector's own OS user
//	stav-agent-connector probe                  as the harness's OS user, at least once a day
//	stav-agent-connector run                    the service, as the connector's own OS user
//	stav-agent-connector pair                   as the connector's own OS user: let a person's computer watch
//	stav-agent-connector devices                as the connector's own OS user: the paired computers
//	stav-agent-connector crossings compare F…   as the connector's own OS user: compare the crossing log with Stav's export
//	stav-agent-connector runner … -- command    the runner in the box (HARNESS.md), as the harness's user
//	stav-agent-connector run-harness … -- cmd   inside the runner: the harness on a terminal, view only
//	stav-agent-connector ask … "question"       the harness, while a task runs: ask a person (HARNESS.md)
//	stav-agent-connector version
//
// enrol asks for the enrolment token. A script puts it in STAV_AGENT_TOKEN. --token works too, but a
// flag shows in the process list, where the harness's user could read it and enrol first. The
// relay is wss://relay.stav.ai/agent unless --relay, STAV_AGENT_RELAY_URL or the settings file
// say otherwise. The settings file is /etc/stav-agent-connector/config.json unless --config or
// STAV_AGENT_CONFIG say otherwise; the state directory comes from --state-dir,
// STAV_AGENT_STATE_DIR or the settings file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/stavhq/stav-agent-connector/internal/access"
	"github.com/stavhq/stav-agent-connector/internal/ask"
	"github.com/stavhq/stav-agent-connector/internal/codeindex"
	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/crossinglog"
	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/feed"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/harness"
	"github.com/stavhq/stav-agent-connector/internal/link"
	"github.com/stavhq/stav-agent-connector/internal/meter"
	"github.com/stavhq/stav-agent-connector/internal/probe"
	"github.com/stavhq/stav-agent-connector/internal/runner"
	"github.com/stavhq/stav-agent-connector/internal/screen"
	"github.com/stavhq/stav-agent-connector/internal/signed"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/task"
	"github.com/stavhq/stav-agent-connector/internal/trust"
)

// version is the one place the version is set: the release reads it for the tag, and no build
// overrides it (TestVersionHasOneSource).
var version = "0.4.0"

// Exit codes. The systemd unit lists 3 and 4 in RestartPreventExitStatus.
const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitRefused  = 3 // Stav refused the credential for good
	exitReplaced = 4 // another connector runs with the same credential
	// exitDiffer (5, crossings.go): the two crossing logs differ.
)

const maxCodeIndexBytes = 64 << 20

// rootKeys is replaced in tests only. The root key is compiled in; no setting changes it.
var rootKeys = trust.RootKeys

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version)
		return exitOK
	case "enrol", "enroll":
		return cmdEnrol(ctx, args[1:], stdout, stderr, log)
	case "run":
		return cmdRun(ctx, args[1:], stderr, log)
	case "probe":
		return cmdProbe(ctx, args[1:], stdout, stderr)
	case "pair":
		return cmdPair(ctx, args[1:], stdout, stderr)
	case "devices":
		return cmdDevices(args[1:], stdout, stderr)
	case "crossings":
		return cmdCrossings(args[1:], stdout, stderr)
	case "runner":
		return cmdRunner(ctx, args[1:], stderr, log)
	case "ask":
		return cmdAsk(ctx, args[1:], stdout, stderr)
	case "run-harness":
		return cmdRunHarness(ctx, args[1:], stdout, stderr, log)
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	}
	usage(stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  stav-agent-connector enrol [--relay URL] [--config FILE] [--state-dir DIR]   (asks for the token, or reads STAV_AGENT_TOKEN)
  stav-agent-connector probe [--config FILE] [--state-dir DIR]
  stav-agent-connector run   [--relay URL] [--config FILE] [--state-dir DIR]
  stav-agent-connector pair [--can-answer] [--config FILE] [--state-dir DIR]
  stav-agent-connector devices [remove ID] [--config FILE] [--state-dir DIR]
  stav-agent-connector crossings compare PIECE.csv [PIECE.csv …] [--config FILE] [--state-dir DIR]
  stav-agent-connector runner --listen IP:PORT|unix:///PATH --token-file FILE --tools FILE -- COMMAND [ARG …]
  stav-agent-connector run-harness [--screen unix:///PATH] [--size COLSxROWS] -- COMMAND [ARG …]
  stav-agent-connector ask --reason needs_approval|needs_login|needs_access|needs_answer [--choice TEXT …] "QUESTION"
  stav-agent-connector version
`)
}

// common holds what the commands share.
type common struct {
	def        *definition.Definition
	cfg        *config.Config
	relay      string
	stateDir   string
	harnessUID int
	runner     *harness.Client  // nil: no harness_url, so no tasks
	screen     *screen.Listener // nil: no screen_socket, so no screen for a person who watches
	signed     *signed.Keeper
	// index is the code index of the last hello that was sent.
	index   atomic.Pointer[codeindex.Index]
	timings task.Timings // zero outside tests
}

// load reads the settings. service is for enrol and run, which also need the relay and the harness.
func load(fs *flag.FlagSet, args []string, stderr io.Writer, service bool) (*common, int) {
	cfgPath := fs.String("config", "", "settings file (default "+config.DefaultPath+", or STAV_AGENT_CONFIG)")
	stateDir := fs.String("state-dir", "", "state directory (default from the settings, or STAV_AGENT_STATE_DIR)")
	var relay *string
	if service {
		relay = fs.String("relay", "", "relay URL (default "+config.DefaultRelayURL+", or STAV_AGENT_RELAY_URL)")
	}
	if err := fs.Parse(args); err != nil {
		return nil, exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected arguments:", fs.Args())
		return nil, exitUsage
	}
	if !frames.VersionOK(version) {
		fmt.Fprintln(stderr, "this build's version is not N.N.N; rebuild without -X main.version")
		return nil, exitError
	}
	def, err := definition.V1()
	if err != nil {
		fmt.Fprintln(stderr, "definition 1:", err)
		return nil, exitError
	}
	cfg, err := config.Load(config.PathFromEnv(*cfgPath), def)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitError
	}
	c := &common{def: def, cfg: cfg}
	if c.stateDir, err = config.StateDirFrom(*stateDir, cfg); err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitError
	}
	if service {
		if c.relay, err = config.RelayFrom(*relay, cfg); err != nil {
			fmt.Fprintln(stderr, err)
			return nil, exitError
		}
	}
	if c.harnessUID, err = config.ResolveUID(cfg.HarnessUser); err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitError
	}
	if err := checkSeparateUser(runtime.GOOS, os.Geteuid(), c.harnessUID); err != nil {
		fmt.Fprintln(stderr, err)
		return nil, exitError
	}
	if service && cfg.HarnessURL != "" {
		token := ""
		if cfg.HarnessTokenFile != "" {
			if token, err = harness.ReadToken(cfg.HarnessTokenFile); err != nil {
				fmt.Fprintln(stderr, err)
				return nil, exitError
			}
		}
		c.runner = harness.New(cfg.HarnessURL, token)
	}
	return c, exitOK
}

// checkSeparateUser: on macOS there is no service manager that gives the connector its own
// user for it, so the connector checks that it does not run as the harness's user. (On Linux the
// systemd unit sets User=, and the probe's key-file check catches a shared user.)
func checkSeparateUser(goos string, self, harness int) error {
	if goos == "darwin" && self == harness {
		return fmt.Errorf("the connector runs as uid %d, the harness's user: run it as its own user, so the harness cannot read its key", self)
	}
	return nil
}

// openSigned opens the signed lists in the state directory.
func (c *common) openSigned(dir *state.Dir, log *slog.Logger) error {
	roots, err := rootKeys()
	if err != nil {
		return err
	}
	c.signed, err = signed.Open(dir, c.cfg.GatewayURL, version, roots, c.def, log)
	return err
}

// decide makes the hello or stop for the current settings and probe result.
func (c *common) decide(log *slog.Logger) link.Decider {
	return func() (link.Decision, error) {
		return decideNow(c, log, time.Now())
	}
}

// access is what the agent can reach: the codes the settings declare, and one for each tool the
// harness says it has.
func (c *common) access(ctx context.Context) (access.Set, error) {
	var s access.Set
	if c.runner != nil {
		raw, err := c.runner.Tools(ctx)
		if err != nil {
			return s, err
		}
		if s, err = access.FromTools(raw, c.def); err != nil {
			return s, err
		}
	}
	return s.With(c.def, append(slices.Clone(c.cfg.Access), c.cfg.Forbidden...)...), nil
}

func stopFor(reason string) (link.Decision, error) {
	f, err := frames.BuildStop(reason)
	return link.Decision{Frame: f, Stop: reason}, err
}

func decideNow(c *common, log *slog.Logger, now time.Time) (link.Decision, error) {
	if len(c.cfg.Forbidden) > 0 {
		log.Warn("forbidden_access", "codes", c.cfg.Forbidden)
		return stopFor(frames.StopForbiddenAccess)
	}
	lists := c.signed.Check(context.Background(), now)
	if lists.Withdrawn {
		log.Warn("definition_withdrawn", "definition", c.def.Version, "fix", "install a newer connector")
		return stopFor(frames.StopTrust)
	}
	set, err := c.access(context.Background())
	if err != nil {
		log.Warn("runner_not_ready", "error", err.Error(), "fix", "start the runner at harness_url and check its token and its tool list")
		return link.Decision{Wait: true}, nil
	}
	if len(set.Forbidden) > 0 {
		log.Warn("forbidden_access", "codes", set.Forbidden)
		return stopFor(frames.StopForbiddenAccess)
	}
	if set.Unclassified > 0 {
		log.Warn("unclassified_tools", "tools", set.Unclassified, "fix", "give each tool in the runner's list a system from definitions/v1.json")
		return stopFor(frames.StopUnclassified)
	}
	d, err := decideOn(c, log, set, lists, probe.Check(c.judged(set), c.stateDir, c.harnessUID, os.Geteuid(), now))
	if again := now.Add(recheckTools); err == nil && c.runner != nil && d.Stop == "" && !d.Wait && again.Before(d.RecheckAt) {
		d.RecheckAt = again
	}
	return d, err
}

// recheckTools is how often the tool list is read again while the agent is online.
const recheckTools = 5 * time.Minute

// judged is the settings the setup check is judged by. The tools the harness names can ask for more
// checks (a database role), but only the operator's own list may allow a host to be reachable.
func (c *common) judged(set access.Set) *config.Config {
	cfg := *c.cfg
	places := config.PlaceReadCodes(c.def)
	cfg.Access = slices.Clone(c.cfg.Access)
	for _, code := range set.Codes {
		if !places[code] && !slices.Contains(cfg.Access, code) {
			cfg.Access = append(cfg.Access, code)
		}
	}
	return &cfg
}

// decideOn makes the decision from a probe verdict and the signed lists. The lists only make it wait,
// so they come last: a stop says more.
func decideOn(c *common, log *slog.Logger, set access.Set, lists signed.Answer, v probe.Verdict) (link.Decision, error) {
	if v.Stale {
		log.Warn("setup_check_not_fresh", "failures", v.Failures, "fix", "run `stav-agent-connector probe` as the harness's user")
		return link.Decision{Wait: true}, nil
	}
	if !v.OK {
		log.Warn("setup_check_failed", "failures", v.Failures)
		return stopFor(frames.StopSetupCheck)
	}
	if !lists.Good {
		log.Warn("no_signed_list", "reason", lists.Reason, "fix", "let this machine reach "+c.cfg.GatewayURL+signed.Path)
		return link.Decision{Wait: true}, nil
	}
	idx, err := c.readIndex()
	if err != nil {
		return link.Decision{}, err
	}
	f, err := frames.BuildHello(frames.Hello{
		Definitions:  map[string]string{c.def.Version: c.def.SHA256()},
		CodeIndex:    idx.SHA256(),
		Access:       set.Codes,
		Unclassified: c.def.UnclassifiedBands[0], // "0": an agent with more is not online
		Trust:        frames.Trust{KeylistSeq: lists.KeyListSeq, RevocationSeq: lists.RevocationSeq},
	})
	recheck := v.ExpiresAt
	if recheck.IsZero() || lists.RecheckAt.Before(recheck) {
		recheck = lists.RecheckAt
	}
	return link.Decision{Frame: f, RecheckAt: recheck, Sent: func() { c.index.Store(idx) }}, err
}

// readIndex reads the code index file; nil when none is set.
func (c *common) readIndex() (*codeindex.Index, error) {
	path := c.cfg.CodeIndexFile
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("code index: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxCodeIndexBytes {
		return nil, fmt.Errorf("code index %s is not a regular file under 64 MiB", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("code index: %w", err)
	}
	idx, err := codeindex.Parse(raw, c.def)
	if err != nil {
		return nil, fmt.Errorf("code index %s: %w", path, err)
	}
	return idx, nil
}

func cmdEnrol(ctx context.Context, args []string, stdout, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("enrol", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tokenFlag := fs.String("token", "", "enrolment token; STAV_AGENT_TOKEN is safer, every user on the machine can read a flag")
	c, code := load(fs, args, stderr, true)
	if c == nil {
		return code
	}
	token := *tokenFlag
	if token == "" {
		token = os.Getenv("STAV_AGENT_TOKEN")
	}
	if token == "" && term.IsTerminal(int(os.Stdin.Fd())) {
		var err error
		if token, err = askToken(ctx, os.Stdin, stderr); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	} else if token == "" {
		fmt.Fprintln(stderr, "put the enrolment token in STAV_AGENT_TOKEN")
		return exitUsage
	}
	if !frames.TokenOK(token) {
		fmt.Fprintln(stderr, "the enrolment token does not have the expected shape (sda_…)")
		return exitUsage
	}
	dir, err := state.Create(c.stateDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if err := c.openSigned(dir, log); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	// Check before spending the single-use token: an agent that would only send `stop` is better
	// enrolled after the checks pass.
	dec, err := decideNow(c, log, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if dec.Stop != "" || dec.Wait {
		fmt.Fprintln(stderr, "not enrolling: the setup is not ready. The log line above says what is wrong.")
		switch dec.Stop {
		case frames.StopForbiddenAccess:
			fmt.Fprintln(stderr, "remove the forbidden access codes from the settings file, and the forbidden tools from the harness, then run enrol again.")
		case frames.StopUnclassified:
			fmt.Fprintln(stderr, "correct the runner's tool list, then run enrol again.")
		case frames.StopTrust:
			fmt.Fprintln(stderr, "this connector's definition was withdrawn: install a newer connector, then run enrol again.")
		default:
			fmt.Fprintf(stderr, "start the runner if the settings name one, run `stav-agent-connector probe` as the harness's user (%s), fix what it reports, let this machine reach %s, then run enrol again.\n", c.cfg.HarnessUser, c.cfg.GatewayURL)
		}
		fmt.Fprintln(stderr, "the token was not used.")
		return exitError
	}
	if _, err := dir.NewPendingKey(); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	agent, err := link.Enrol(ctx, link.Options{RelayURL: c.relay, Version: version, Dir: dir, Decide: c.decide(log), Log: log,
		Crossings: crossinglog.New(dir.Path)}, token)
	if err != nil {
		fmt.Fprintln(stderr, "enrolment failed:", err)
		return exitError
	}
	fmt.Fprintf(stdout, "enrolled agent %s in workspace %s; start the service (stav-agent-connector run)\n", agent.AgentID, agent.TeamID)
	return exitOK
}

func cmdRun(ctx context.Context, args []string, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	c, code := load(fs, args, stderr, true)
	if c == nil {
		return code
	}
	dir, err := state.Open(c.stateDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if _, err := dir.Agent(); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if err := c.openSigned(dir, log); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if c.cfg.ScreenSocket != "" {
		// Before the agent goes online: a socket that cannot be made is a setup error to fix now.
		if c.screen, err = screen.Listen(screen.Options{Path: c.cfg.ScreenSocket, HarnessUID: uint32(c.harnessUID), Log: log}); err != nil {
			fmt.Fprintln(stderr, err)
			return exitError
		}
	}
	err = c.serve(ctx, dir, c.decide(log), log)
	var re *link.RefusedError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &re):
		fmt.Fprintln(stderr, err)
		return exitRefused
	case errors.Is(err, link.ErrReplaced):
		fmt.Fprintln(stderr, err)
		return exitReplaced
	default:
		fmt.Fprintln(stderr, err)
		return exitError
	}
}

// serve runs the agent: the link to the relay, the model proxy and the tasks.
func (c *common) serve(ctx context.Context, dir *state.Dir, decide link.Decider, log *slog.Logger) error {
	crossings := crossinglog.New(dir.Path)
	proxy := meter.New(c.cfg.GatewayURL, version, dir.StavKey, dir.Key, log)
	steps := feed.New()
	proxy.SetFeed(steps)
	desk := ask.New(ask.Options{MayAnswer: func() bool { return mayBeAsked(dir) }, Log: log,
		MaxWaits: int64(c.def.Waits.MaxPerTask), MaxWait: time.Duration(c.def.Waits.MaxTotalSeconds) * time.Second})
	var onRun func(string) func()
	if c.screen != nil {
		onRun = c.screen.Run
		sctx, sstop := context.WithCancel(context.Background())
		served := make(chan struct{})
		defer func() { sstop(); <-served }() // closes the launcher's connection and removes the socket
		go func() {
			defer close(served)
			// The screen is for people who watch: without it the agent still works.
			if err := c.screen.Serve(sctx); err != nil {
				log.Warn("screen_socket_failed", "code", "accept")
			}
		}()
	}
	tasks, err := task.New(task.Options{Def: c.def, Dir: dir, Crossings: crossings, Log: log, Runner: c.runner, Proxy: proxy,
		ProxyURL: c.cfg.ModelProxyURL, Access: c.access, Index: c.index.Load, Feed: steps, Desk: desk, OnRun: onRun, Timings: c.timings})
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	watched := make(chan struct{})
	defer func() { stop(); <-watched }()
	go func() { defer close(watched); c.watch(ctx, dir, steps, desk, log) }()
	proxyFailed := make(chan error, 1)
	if c.runner != nil {
		l, err := net.Listen("tcp", c.cfg.ModelProxyListen)
		if err != nil {
			return fmt.Errorf("model proxy: %w", err)
		}
		pctx, pstop := context.WithCancel(context.Background())
		defer pstop() // after the last task has ended
		go func() {
			if err := proxy.Serve(pctx, l); err != nil {
				proxyFailed <- fmt.Errorf("model proxy: %w", err)
				stop() // without the proxy no task can run
			}
		}()
	}
	var notEnabled func()
	if c.signed != nil {
		notEnabled = c.signed.Ask
	}
	log.Info("start", "version", version, "relay", c.relay, "tasks", c.runner != nil)
	err = link.Run(ctx, link.Options{RelayURL: c.relay, Version: version, Dir: dir, Decide: decide, Log: log, Tasks: tasks, Crossings: crossings,
		NotEnabled: notEnabled})
	tasks.Abort() // its result waits in the outbox for the next start
	select {
	case err = <-proxyFailed:
	default:
	}
	return err
}

// cmdRunner needs no settings file: the harness's user runs it, maybe in another container.
func cmdRunner(ctx context.Context, args []string, stderr io.Writer, log *slog.Logger) int {
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := runner.Options{Log: log}
	fs.StringVar(&o.Listen, "listen", "127.0.0.1:8600", "ip:port (loopback or private) or unix:///path")
	fs.StringVar(&o.TokenFile, "token-file", "", "file with the shared token (harness_token_file); optional with a unix socket")
	fs.StringVar(&o.ToolsFile, "tools", "", "file with the harness's tool list (HARNESS.md)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if o.Command = fs.Args(); len(o.Command) == 0 || o.ToolsFile == "" {
		usage(stderr)
		return exitUsage
	}
	if err := runner.Serve(ctx, o); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	return exitOK
}

func cmdProbe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "settings file (default "+config.DefaultPath+", or STAV_AGENT_CONFIG)")
	stateDir := fs.String("state-dir", "", "the connector's state directory (default from the settings, or STAV_AGENT_STATE_DIR)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitUsage
	}
	def, err := definition.V1()
	if err != nil {
		fmt.Fprintln(stderr, "definition 1:", err)
		return exitError
	}
	cfg, err := config.Load(config.PathFromEnv(*cfgPath), def)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if cfg.StateDir, err = config.StateDirFrom(*stateDir, cfg); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	harness, err := config.ResolveUID(cfg.HarnessUser)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	if os.Getuid() != harness {
		fmt.Fprintf(stderr, "run probe as the harness's user (%s, uid %d), not as uid %d\n", cfg.HarnessUser, harness, os.Getuid())
		return exitError
	}
	now := time.Now()
	r := probe.Run(ctx, cfg, probe.NetReach, probe.PGQuery, now)
	if err := probe.Write(cfg.ProbeResultFile, r); err != nil {
		fmt.Fprintln(stderr, err)
		return exitError
	}
	v := probe.Judge(r, cfg, cfg.StateDir, harness, -1, now)
	if !v.OK {
		fmt.Fprintf(stdout, "probe written to %s; the connector will refuse it:\n", cfg.ProbeResultFile)
		for _, f := range v.Failures {
			fmt.Fprintln(stdout, "  -", f)
		}
		return exitError
	}
	fmt.Fprintf(stdout, "probe written to %s; all checks pass (valid for %s)\n", cfg.ProbeResultFile, probe.MaxAge)
	return exitOK
}
