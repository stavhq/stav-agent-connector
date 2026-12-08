// Package config reads the connector's settings file. It holds no secret: the harness's OS user
// reads it too, when it runs `stav-agent-connector probe`. The secrets (the connector's key and
// the agent's Stav key) live only in the state directory (package state).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/stavhq/stav-agent-connector/internal/definition"
	"github.com/stavhq/stav-agent-connector/internal/passkey"
	"github.com/stavhq/stav-agent-connector/internal/state"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// DefaultPath is the settings file when no flag or STAV_AGENT_CONFIG names another.
const DefaultPath = "/etc/stav-agent-connector/config.json"

// DefaultRelayURL is where the connector connects unless the settings, STAV_AGENT_RELAY_URL or
// --relay say otherwise.
const DefaultRelayURL = "wss://relay.stav.ai/agent"

// DefaultPortalURL is where a person makes and uses the passkey of a paired computer (WATCH.md).
const DefaultPortalURL = "https://stav.ai"

const maxConfigBytes = 1 << 20

// Host is one place the egress probe tries to reach from the harness's side.
type Host struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// ReadCode is set for a place a coding agent can read (GitHub, Slack, …): the host may be
	// reachable only when the agent declares this read code. Empty means it must never be
	// reachable.
	ReadCode string `json:"read_code,omitempty"`
	// anyOf is the read codes of a built-in host that serves more than one place.
	anyOf []string
}

// AllowedWith reports whether the host may be reachable when these access codes are declared.
func (h Host) AllowedWith(declared map[string]bool) bool {
	if h.ReadCode != "" && declared[h.ReadCode] {
		return true
	}
	return slices.ContainsFunc(h.anyOf, func(c string) bool { return declared[c] })
}

// Addr is "host:port".
func (h Host) Addr() string { return net.JoinHostPort(h.Host, strconv.Itoa(h.Port)) }

// BuiltInHosts are probed whatever the settings say. The open web and the Stav portal must never
// be reachable from the harness's side (one entry is an address, so a machine without DNS but
// with an open route still fails). A place a coding agent can read may be reachable only when the
// agent declares its read code.
var BuiltInHosts = []Host{
	{Host: "example.com", Port: 443},
	{Host: "www.wikipedia.org", Port: 443},
	{Host: "1.1.1.1", Port: 443},
	{Host: "stav.ai", Port: 443},
	{Host: "github.com", Port: 443, anyOf: []string{"github.read"}},
	{Host: "api.github.com", Port: 443, anyOf: []string{"github.read"}},
	{Host: "gitlab.com", Port: 443, anyOf: []string{"gitlab.read"}},
	{Host: "api.atlassian.com", Port: 443, anyOf: []string{"jira.read", "confluence.read"}},
	{Host: "api.linear.app", Port: 443, anyOf: []string{"linear.read"}},
	{Host: "api.notion.com", Port: 443, anyOf: []string{"notion.read"}},
	{Host: "slack.com", Port: 443, anyOf: []string{"slack.read"}},
	{Host: "graph.microsoft.com", Port: 443, anyOf: []string{"teams.read", "email.read"}},
	{Host: "gmail.googleapis.com", Port: 443, anyOf: []string{"email.read"}},
}

// File is the settings file as written.
type File struct {
	RelayURL        string   `json:"relay_url,omitempty"`
	StateDir        string   `json:"state_dir,omitempty"`
	Access          []string `json:"access"`
	CodeIndexFile   string   `json:"code_index_file,omitempty"`
	HarnessUser     string   `json:"harness_user"`
	ProbeResultFile string   `json:"probe_result_file"`
	EgressHosts     []Host   `json:"egress_hosts,omitempty"`
	PostgresDSNEnv  string   `json:"postgres_dsn_env,omitempty"`
	PortalURL       string   `json:"portal_url,omitempty"`

	// How the connector runs tasks (HARNESS.md). Without harness_url it runs none.
	HarnessURL       string `json:"harness_url,omitempty"`
	HarnessTokenFile string `json:"harness_token_file,omitempty"`
	GatewayURL       string `json:"gateway_url,omitempty"`
	ModelProxyListen string `json:"model_proxy_listen,omitempty"`
	ModelProxyURL    string `json:"model_proxy_url,omitempty"`

	// The harness's terminal screen, for a person who watches (WATCH.md, the launcher socket).
	ScreenSocket                string `json:"screen_socket,omitempty"`
	HarnessAsksThroughConnector bool   `json:"harness_asks_through_connector,omitempty"`
}

// Config is a checked settings file.
type Config struct {
	Path            string
	RelayURL        string
	StateDir        string
	CodeIndexFile   string
	HarnessUser     string
	ProbeResultFile string
	PostgresDSNEnv  string
	Portal          passkey.Site

	// Empty when the connector runs no tasks.
	HarnessURL       string
	HarnessTokenFile string
	GatewayURL       string
	ModelProxyListen string
	ModelProxyURL    string
	// ScreenSocket is the absolute path of the launcher socket; empty when there is no screen.
	ScreenSocket string

	// Access is the operator's declared access codes that are on the definition's list and not
	// forbidden: sorted, no repeats. It is what a hello carries.
	Access []string
	// Forbidden is every declared code the definition marks forbidden, sorted. While it is not
	// empty the connector sends `stop` with `forbidden_access` instead of a hello.
	Forbidden []string
	// Hosts is the built-in hosts followed by the settings' own.
	Hosts []Host
}

var (
	hostPattern   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	envPattern    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	harnessUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
)

// Load reads and checks the settings file at path against definition def.
func Load(path string, def *definition.Definition) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("settings file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("settings file %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("settings file %s can be changed by other users (mode %o): run chmod go-w on it", path, info.Mode().Perm())
	}
	if info.Size() > maxConfigBytes {
		return nil, fmt.Errorf("settings file %s is too large", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("settings file: %w", err)
	}
	c, err := Parse(raw, def)
	if err != nil {
		return nil, fmt.Errorf("settings file %s: %w", path, err)
	}
	c.Path = path
	if uid, ok := state.OwnerOf(info); ok {
		if huid, err := ResolveUID(c.HarnessUser); err == nil && huid == uid {
			return nil, fmt.Errorf("settings file %s belongs to the harness's user; it must belong to root or the connector's user", path)
		}
	}
	return c, nil
}

// Parse checks settings bytes. It never reads the environment.
func Parse(raw []byte, def *definition.Definition) (*Config, error) {
	if _, err := strictjson.Parse(raw); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	var f File
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("reading settings: %w", err)
	}
	c := &Config{
		RelayURL:        f.RelayURL,
		StateDir:        f.StateDir,
		CodeIndexFile:   f.CodeIndexFile,
		HarnessUser:     f.HarnessUser,
		ProbeResultFile: f.ProbeResultFile,
		PostgresDSNEnv:  f.PostgresDSNEnv,
	}
	if c.StateDir == "" {
		c.StateDir = state.DefaultDir
	}
	if !filepath.IsAbs(c.StateDir) {
		return nil, errors.New("state_dir must be an absolute path")
	}
	c.StateDir = filepath.Clean(c.StateDir)
	if c.RelayURL != "" {
		if err := CheckRelayURL(c.RelayURL); err != nil {
			return nil, err
		}
	}
	if c.CodeIndexFile != "" && !filepath.IsAbs(c.CodeIndexFile) {
		return nil, errors.New("code_index_file must be an absolute path")
	}
	if !harnessUserRe.MatchString(c.HarnessUser) {
		return nil, errors.New("harness_user must name the OS user (or numeric uid) the harness runs as")
	}
	if c.ProbeResultFile == "" || !filepath.IsAbs(c.ProbeResultFile) {
		return nil, errors.New("probe_result_file must be an absolute path")
	}
	c.ProbeResultFile = filepath.Clean(c.ProbeResultFile)
	if rel, err := filepath.Rel(c.StateDir, c.ProbeResultFile); err == nil && !strings.HasPrefix(rel, "..") {
		return nil, errors.New("probe_result_file must be outside state_dir: the harness's user writes it")
	}
	if c.PostgresDSNEnv != "" && !envPattern.MatchString(c.PostgresDSNEnv) {
		return nil, errors.New("postgres_dsn_env must be an environment variable name (A-Z, 0-9, _)")
	}

	if f.PortalURL == "" {
		f.PortalURL = DefaultPortalURL
	}
	portal, err := passkey.NewSite(f.PortalURL)
	if err != nil {
		return nil, fmt.Errorf("portal_url: %w", err)
	}
	c.Portal = portal

	if err := c.harnessSettings(f); err != nil {
		return nil, err
	}

	if f.Access == nil {
		return nil, errors.New(`access is required: list the agent's access codes, or [] for none`)
	}
	for _, code := range f.Access {
		ac, ok := def.AccessCode(code)
		if !ok {
			return nil, fmt.Errorf("access code %q is not on definition %s's list", code, def.Version)
		}
		if ac.Forbidden {
			c.Forbidden = append(c.Forbidden, code)
		} else {
			c.Access = append(c.Access, code)
		}
	}
	c.Access = sortUnique(c.Access)
	c.Forbidden = sortUnique(c.Forbidden)

	c.Hosts = slices.Clone(BuiltInHosts)
	seen := map[string]bool{}
	for _, h := range c.Hosts {
		seen[h.Addr()] = true
	}
	readCodes := PlaceReadCodes(def)
	for _, h := range f.EgressHosts {
		if !hostPattern.MatchString(h.Host) || strings.Contains(h.Host, "..") {
			return nil, fmt.Errorf("egress host %q is not a host name or address", h.Host)
		}
		if h.Port < 1 || h.Port > 65535 {
			return nil, fmt.Errorf("egress host %q: port must be 1 to 65535", h.Host)
		}
		if h.ReadCode != "" && !readCodes[h.ReadCode] {
			return nil, fmt.Errorf("egress host %q: read_code %q is not the read code of a place a coding agent can read", h.Host, h.ReadCode)
		}
		h.Host = strings.ToLower(h.Host)
		if seen[h.Addr()] {
			return nil, fmt.Errorf("egress host %s is listed twice (or is built in)", h.Addr())
		}
		seen[h.Addr()] = true
		c.Hosts = append(c.Hosts, h)
	}
	return c, nil
}

// PlaceReadCodes is the set of read codes for places a coding agent can read: a code `<x>.read`
// that is allowed while some other `<x>.…` code is forbidden (github.read, slack.read,
// email.read, …). Derived from the definition, so a later definition needs no code change here.
func PlaceReadCodes(def *definition.Definition) map[string]bool {
	forbiddenPlace := map[string]bool{}
	for _, a := range def.AccessCodes {
		if a.Forbidden {
			if i := strings.IndexByte(a.Code, '.'); i > 0 {
				forbiddenPlace[a.Code[:i]] = true
			}
		}
	}
	out := map[string]bool{}
	for _, a := range def.AccessCodes {
		if a.Forbidden || !strings.HasSuffix(a.Code, ".read") {
			continue
		}
		if forbiddenPlace[strings.TrimSuffix(a.Code, ".read")] {
			out[a.Code] = true
		}
	}
	return out
}

func sortUnique(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// CheckRelayURL accepts wss:// to any host, and ws:// only to a loopback address (tests and a
// local relay): the enrolment token and the Stav key travel on this connection.
func CheckRelayURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("relay URL %q is not a ws:// or wss:// URL", raw)
	}
	switch u.Scheme {
	case "wss":
		return nil
	case "ws":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("relay URL %q: ws:// (no TLS) is allowed only to a loopback address", raw)
	}
	return fmt.Errorf("relay URL %q is not a ws:// or wss:// URL", raw)
}

// WatchURL is the relay's other address, for paired computers: the last part of the path is "watch"
// in place of "agent". It is never a setting of its own.
func WatchURL(relay string) (string, error) {
	u, err := url.Parse(relay)
	if err != nil || !strings.HasSuffix(u.Path, "/agent") {
		return "", errors.New("the relay URL does not end in /agent")
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "agent")+"watch", ""
	return u.String(), nil
}

// ResolveUID turns a user name or a numeric uid into a uid.
func ResolveUID(name string) (int, error) {
	if n, err := strconv.Atoi(name); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("uid %d is not valid", n)
		}
		return n, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("cannot find the harness user %q (give its numeric uid instead): %w", name, err)
	}
	n, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, fmt.Errorf("the harness user %q has no numeric uid on this system", name)
	}
	return n, nil
}

// PathFromEnv is the settings path from a flag value, else STAV_AGENT_CONFIG, else DefaultPath.
func PathFromEnv(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if p := os.Getenv("STAV_AGENT_CONFIG"); p != "" {
		return p
	}
	return DefaultPath
}

// RelayFrom picks the relay URL: a flag, else STAV_AGENT_RELAY_URL, else the settings, else the
// default.
func RelayFrom(flagValue string, c *Config) (string, error) {
	u := flagValue
	if u == "" {
		u = os.Getenv("STAV_AGENT_RELAY_URL")
	}
	if u == "" && c != nil {
		u = c.RelayURL
	}
	if u == "" {
		u = DefaultRelayURL
	}
	return u, CheckRelayURL(u)
}

// StateDirFrom picks the state directory: a flag, else STAV_AGENT_STATE_DIR, else the settings.
func StateDirFrom(flagValue string, c *Config) (string, error) {
	d := flagValue
	if d == "" {
		d = os.Getenv("STAV_AGENT_STATE_DIR")
	}
	if d == "" {
		d = c.StateDir
	}
	if !filepath.IsAbs(d) {
		return "", errors.New("the state directory must be an absolute path")
	}
	d = filepath.Clean(d)
	if rel, err := filepath.Rel(d, c.ProbeResultFile); err == nil && !strings.HasPrefix(rel, "..") {
		return "", errors.New("probe_result_file must be outside the state directory")
	}
	if c.ScreenSocket != "" && inside(d, c.ScreenSocket) {
		return "", errors.New("screen_socket must be outside the state directory")
	}
	return d, nil
}
