package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/stavhq/stav-agent-connector/internal/ask"
)

// exitTooMany: nobody can be asked any more in this task (HARNESS.md § Asking a person).
const exitTooMany = 3

// A call is held for 50 s. One that failed is tried again after a second, for askPatience.
var (
	askCallTime = 90 * time.Second
	askAgain    = time.Second
	askPatience = 30 * time.Second
)

// cmdAsk asks a person through the connector that runs the task, and prints the answer. The harness's
// user runs it: it needs no settings and no state directory, only the address and the key of the run.
func cmdAsk(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fail := func(text string) int {
		fmt.Fprintln(stderr, text)
		return exitError
	}
	q := struct {
		Reason  string   `json:"reason"`
		Text    string   `json:"text"`
		Choices []string `json:"choices,omitempty"`
	}{}
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&q.Reason, "reason", "", "required: "+strings.Join(ask.Reasons, ", "))
	fs.Func("choice", "an answer the person can pick; once for each, 1 to 8", func(s string) error {
		q.Choices = append(q.Choices, s)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() != 1 {
		return fail("give the question as one text in quotes, after the flags")
	}
	q.Text = fs.Arg(0)
	body, err := json.Marshal(q)
	if err != nil {
		return fail(err.Error())
	}
	if _, err := ask.Parse(body); err != nil {
		return fail(fmt.Sprintf("the question is not valid: --reason is one of %s; the text has 1 to %d characters; at most %d different choices of 1 to %d characters",
			strings.Join(ask.Reasons, ", "), ask.MaxText, ask.MaxChoices, ask.MaxChoice))
	}
	base, key := os.Getenv("STAV_BASE_URL"), os.Getenv("STAV_API_KEY")
	if u, err := url.Parse(base); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || key == "" {
		return fail("STAV_BASE_URL and STAV_API_KEY are not set: this command works only while the connector runs a task")
	}
	client := &http.Client{
		Timeout: askCallTime,
		// Straight to the connector: the question must not go through a proxy or to another host.
		Transport:     &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()

	var failing time.Time // since when the calls fail
	for {
		a, code, err := askOnce(ctx, client, strings.TrimSuffix(base, "/")+"/ask", key, body)
		switch {
		case ctx.Err() != nil:
			return fail("stopped. The question is still open: run the same command again for the answer.")
		case code == http.StatusOK && a.State == ask.Answered:
			fmt.Fprintln(stdout, a.Answer)
			return exitOK
		case code == http.StatusOK && a.State == ask.Waiting:
			failing = time.Time{}
			continue
		case code == http.StatusOK && a.State == ask.TooMany:
			fmt.Fprintln(stderr, "nobody can be asked any more in this task: go on without")
			return exitTooMany
		case a.Error == "no_run":
			return fail("the run is over, or nobody may answer")
		case err == nil && code != http.StatusBadGateway && code != http.StatusServiceUnavailable:
			return fail(fmt.Sprintf("the connector refused the question (%d)", code))
		}
		if failing.IsZero() {
			failing = time.Now()
		}
		if time.Since(failing) >= askPatience {
			return fail("the connector does not answer")
		}
		select {
		case <-ctx.Done():
		case <-time.After(askAgain):
		}
	}
}

type askAnswer struct {
	State  string `json:"state"`
	Answer string `json:"answer"`
	Error  string `json:"error"`
}

var errNoAnswer = errors.New("the connector's answer did not come whole")

func askOnce(ctx context.Context, client *http.Client, url, key string, body []byte) (a askAnswer, code int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return a, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := client.Do(req)
	if err != nil {
		return a, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, ask.MaxBody))
	if err == nil && json.Unmarshal(raw, &a) != nil && resp.StatusCode == http.StatusOK {
		err = errNoAnswer
	}
	if err != nil {
		return askAnswer{}, 0, err
	}
	return a, resp.StatusCode, nil
}
