// Package harness is the connector's side of the runner contract (HARNESS.md): five small calls to
// the program that starts the harness. Everything the runner answers is untrusted; errors here
// never hold a word of it.
package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/config"
	"github.com/stavhq/stav-agent-connector/internal/frames"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// MaxOutput is the longest output of a run. Longer output keeps its end.
const MaxOutput = 1 << 20

const (
	maxSmallAnswer = 1 << 20
	maxRunAnswer   = 6*MaxOutput + 4096 // every byte of the output may be escaped as \u0000
	callTimeout    = 5 * time.Second
)

// Run statuses.
const (
	Finished  = "finished"
	Failed    = "failed"
	Timeout   = "timeout"
	Cancelled = "cancelled"
)

// Errors. A caller needs no more detail than these, and the runner's own words are not for a log.
var (
	ErrUnreachable = errors.New("the runner does not answer")
	ErrBadAnswer   = errors.New("the runner's answer is not valid")
	ErrRefused     = errors.New("the runner refused the call")
)

// Counts are what only the harness can count. They are clamped to what a frame may carry.
type Counts struct {
	ToolCalls int64 `json:"tool_calls"`
	SubAgents int64 `json:"sub_agents"`
}

// Add returns the sum, clamped.
func (c Counts) Add(d Counts) Counts {
	return Counts{min(c.ToolCalls+d.ToolCalls, frames.MaxCalls), min(c.SubAgents+d.SubAgents, frames.MaxSubAgents)}
}

// Max returns the larger of each, so counts never go down.
func (c Counts) Max(d Counts) Counts {
	return Counts{max(c.ToolCalls, d.ToolCalls), max(c.SubAgents, d.SubAgents)}
}

// Status is the answer of GET /v1/status.
type Status struct {
	Idle  bool
	RunID string // "" while idle
}

// Request starts a run.
type Request struct {
	RunID      string `json:"run_id"`
	Prompt     string `json:"prompt"`
	Model      Model  `json:"model"`
	MaxSeconds int64  `json:"max_seconds"`
}

// Model is where and with what key the harness calls a model during one run.
type Model struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key"`
}

// Result is how a run ended.
type Result struct {
	Status string
	Output string
	Counts
}

// Client talks to one runner.
type Client struct {
	base  string
	token string
	hc    *http.Client
}

// New makes a client for a checked harness_url. token is "" when none is set.
func New(harnessURL, token string) *Client {
	d := &net.Dialer{Timeout: callTimeout}
	tr := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	base := harnessURL
	if path, ok := strings.CutPrefix(harnessURL, "unix://"); ok {
		base = "http://runner"
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", path) }
	} else {
		// A name is checked where it leads, at every dial: the prompt and the token go there.
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !config.LocalAddr(ap.Addr()) {
				return ErrUnreachable
			}
			return nil
		}
		tr.DialContext = d.DialContext
	}
	return &Client{base: base, token: token, hc: &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) call(ctx context.Context, method, path string, body any, max int64) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, nil, ErrUnreachable
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, ErrUnreachable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return 0, nil, ErrUnreachable
	}
	if int64(len(raw)) > max {
		return 0, nil, ErrBadAnswer
	}
	return resp.StatusCode, raw, nil
}

// short is a call that answers at once, with 200 and one JSON object.
func (c *Client) short(ctx context.Context, method, path string) (*strictjson.Object, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	code, raw, err := c.call(ctx, method, path, nil, maxSmallAnswer)
	if err != nil {
		return nil, nil, err
	}
	if code != http.StatusOK {
		return nil, nil, ErrRefused
	}
	o, err := object(raw)
	return o, raw, err
}

func object(raw []byte) (*strictjson.Object, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, ErrBadAnswer
	}
	o, ok := tree.(*strictjson.Object)
	if !ok {
		return nil, ErrBadAnswer
	}
	return o, nil
}

// Status asks whether the runner can take a run.
func (c *Client) Status(ctx context.Context) (Status, error) {
	o, _, err := c.short(ctx, http.MethodGet, "/v1/status")
	if err != nil {
		return Status{}, err
	}
	if p, ok := strictjson.Int64In(o.Values["protocol"], 1, 1); !ok || p != 1 {
		return Status{}, ErrBadAnswer
	}
	id, _ := o.Values["run_id"].(string)
	switch o.Values["state"] {
	case "idle":
		return Status{Idle: true}, nil
	case "running":
		return Status{RunID: id}, nil
	}
	return Status{}, ErrBadAnswer
}

// Tools returns the runner's tool list as it came, for access.FromTools.
func (c *Client) Tools(ctx context.Context) ([]byte, error) {
	_, raw, err := c.short(ctx, http.MethodGet, "/v1/tools")
	return raw, err
}

// Counts asks for the counts of the current or last run.
func (c *Client) Counts(ctx context.Context, runID string) (Counts, error) {
	o, _, err := c.short(ctx, http.MethodGet, "/v1/runs/"+runID)
	if err != nil {
		return Counts{}, err
	}
	if o.Values["run_id"] != runID {
		return Counts{}, ErrBadAnswer
	}
	return countsOf(o)
}

func countsOf(o *strictjson.Object) (Counts, error) {
	t, ok1 := strictjson.Int64In(o.Values["tool_calls"], 0, strictjson.MaxSafeInt)
	s, ok2 := strictjson.Int64In(o.Values["sub_agents"], 0, strictjson.MaxSafeInt)
	if !ok1 || !ok2 {
		return Counts{}, ErrBadAnswer
	}
	return Counts{min(t, frames.MaxCalls), min(s, frames.MaxSubAgents)}, nil
}

// Cancel asks the runner to stop a run. It does not wait for the end.
func (c *Client) Cancel(ctx context.Context, runID string) error {
	_, _, err := c.short(ctx, http.MethodPost, "/v1/runs/"+runID+"/cancel")
	return err
}

// Run starts a run and returns when it has ended. Ending ctx drops the connection, which makes the
// runner end the run.
func (c *Client) Run(ctx context.Context, r Request) (Result, error) {
	code, raw, err := c.call(ctx, http.MethodPost, "/v1/runs", r, maxRunAnswer)
	if err != nil {
		return Result{}, err
	}
	if code != http.StatusOK {
		return Result{}, ErrRefused
	}
	o, err := object(raw)
	if err != nil {
		return Result{}, err
	}
	status, _ := o.Values["status"].(string)
	output, ok := o.Values["output"].(string)
	switch status {
	case Finished, Failed, Timeout, Cancelled:
	default:
		ok = false
	}
	if !ok {
		return Result{}, ErrBadAnswer
	}
	n, err := countsOf(o)
	if err != nil {
		return Result{}, err
	}
	if len(output) > MaxOutput {
		output = strings.ToValidUTF8(output[len(output)-MaxOutput:], "")
	}
	return Result{Status: status, Output: output, Counts: n}, nil
}
