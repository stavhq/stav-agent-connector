# The harness contract

How the Agent Connector talks to your harness (the agent program that does the work). The harness
can be anything: a coding agent in headless mode, a script, your own program. It needs a small HTTP
service beside it, the **runner**, that speaks the five calls below. The connector ships one:
`stav-agent-connector runner` (§ The runner in the box).

```
Agent Connector ── runs, cancel, tools ──▶ runner ──▶ harness ──▶ your data
       ▲                                                 │
       └────────────── model calls (model proxy) ◀───────┘
```

Three rules:

1. **The harness never holds the Stav key.** It gets a model address and a key that works for one
   run only. The connector puts the Stav key on each call.
2. **The runner and the harness run as another OS user than the connector.** The harness's user
   must not be able to read the connector's files; the setup check tests this.
3. **Everything the runner sends is untrusted.** The connector checks it with plain code. Only the
   checked fields of the answer go to the broker. The rest stays on this machine. Model calls are
   apart from this: they go to Stav as the harness wrote them (§ Model calls).

## Address and token

The connector's settings name the runner: `harness_url` is `http://host:port` or
`unix:///absolute/path`. `harness_token_file` names a file with a shared token (32 to 512
characters from `A-Z a-z 0-9 _ -`); the connector sends it as `Authorization: Bearer <token>` on
every call and the runner refuses a call without it (401). With an `http` address the token is
required. This token is not a Stav key: it only opens the runner.

Every body is JSON. An error answer is `{"error": "<code>"}`.

## The calls

### `GET /v1/status`

```json
{"protocol": 1, "state": "idle", "run_id": null}
```

`state` is `idle` or `running`. `idle` means no process of an earlier run is still alive: the
connector gives a new run only to an idle runner, so a run that will not stop cannot spend the next
run's budget.

### `GET /v1/tools`

```json
{"tools": [{"name": "query", "system": "postgres", "read_only": true},
           {"name": "pod_logs", "system": "logs", "read_only": true}]}
```

Every tool the harness can use, each time from its real configuration. The connector makes an
access code from each one (`PROTOCOL.md` § Access codes): `<system>.read` when `read_only` is
exactly `true`, else `<system>.write`. A system with one other code gets that one (`shell` →
`shell.exec`, `web` → `web.fetch`). A tool it cannot place is **unclassified**, and the agent does
not go online. Tool names never leave this machine. `system` is the part before the dot of the codes
in `definitions/v1.json`. Four that are easy to mix up:

- `errors`: an error tracker, such as Sentry.
- `payments`: a payment service, such as Stripe.
- `cache`: a key-value store, such as Redis.
- `documents`: a document database, such as MongoDB. Not a service for office documents.

These four have a read code only. A tool for one of them that can also write keeps the agent
offline.

One more `system` is not in that list: **`person`**, for a tool that only asks a person through the
connector (§ Asking a person). It gets no access code, whatever `read_only` says.

### `POST /v1/runs`

```json
{"run_id": "<32 hex>", "prompt": "…",
 "model": {"base_url": "http://127.0.0.1:8700/v1", "api_key": "<for this run only>"},
 "max_seconds": 600}
```

The runner starts the harness with this prompt and answers **when it has ended**:

```json
{"status": "finished", "output": "…", "tool_calls": 4, "sub_agents": 0}
```

- `status`: `finished`, `failed` (the harness exited with an error), `timeout` (`max_seconds` was
  over and the runner killed it) or `cancelled`.
- `output`: what the harness answered, at most 1 MiB. Longer output keeps its end.
- `max_seconds` is a last limit for the runner. It is up to 900 s more than the task's minutes, for the time
  a person is asked. The connector keeps the real clock.
- `409 {"error": "busy"}` while a run is alive. `400 {"error": "bad_request"}` for a bad body.
- If the connector drops the connection, the runner ends the run.

The same `run_id` can come a second time, after the first has ended: that is the one repair try
after an answer the connector could not use. Its `prompt` holds what a person answered in the first try.

### `GET /v1/runs/{run_id}`

```json
{"run_id": "<32 hex>", "state": "running", "tool_calls": 2, "sub_agents": 0}
```

`state` is `running` or `ended`. The connector asks every 2 s while a run is alive. `tool_calls` and `sub_agents` are the counts so
far, and only the harness knows them. They are whole numbers and never go down. A runner that cannot
count sends 0; then the `tool_calls` and `sub_agents` limits of a task do nothing. `404` when the
run is not the current or the last one.

### `POST /v1/runs/{run_id}/cancel`

`200 {"ok": true}` at once. The runner stops the harness and every process it started, first
politely, then by force after 5 s. `POST /v1/runs` then answers `cancelled`.

## The answer

The last JSON object in `output` that has the key `outcome` is the answer:

```json
{"outcome": "done", "fields": {"refill_seen": true, "errors": 12}, "report": "any text"}
```

```json
{"outcome": "cannot", "reason": "no_access", "missing": "postgres.read", "report": "any text"}
```

- `fields` must be exactly the form's fields with values the form allows.
- `reason` is one of `no_access`, `not_found`, `does_not_fit`, `unclear`, `needs_approval`,
  `refused`. `missing` is an access code, only with `no_access`; leave it out when not known.
- `report` is optional. It stays on this machine, in `reports/<task id>.json`, for a person to read.
- No other keys.

The prompt the connector makes tells the harness all this, so a harness that passes the prompt to a
model needs nothing more.

## Model calls

`base_url` is the connector's **model proxy**. The harness sends `api_key` as
`Authorization: Bearer …` or `x-api-key`. The proxy:

- answers 401 to any other key and 503 when no run is alive;
- passes on only `POST /v1/chat/completions`, `/v1/messages` and `/v1/responses`, at most 4 at a
  time and 20 MiB each;
- removes the harness's own credentials and adds the Stav key and the run id;
- refuses tools the model provider runs itself (web search, web fetch, file search, code
  interpreter, remote MCP servers), and image, file and document addresses the provider would
  fetch, with 400 `provider_tool_refused`. Functions and other tools the harness runs are fine, and
  so is content sent inside the request. The same holds inside the conversation: an input item or
  content part it does not know, or one that only names something the provider holds
  (`item_reference`), is refused;
- adds a short line, `Session <32 hex>.`, to the system text, the descriptions of the first tools
  and the answer's schema, and replaces `prompt_cache_key`, `session_id` and `user` with values of
  its own. Both are new for each task and stay the same within it. So the provider's prompt cache
  works inside a task, but another caller cannot see from it what the harness sent. The harness does
  nothing for this. The line is blanked where an answer repeats it. Names of tools and schemas can be
  at most 256 bytes. So can a whole tool that has no description of its own, such as `local_shell`,
  and each such type can be there once in front of the first function;
- counts calls, tokens and cost, and answers 402 `task_budget_spent` when the task's budget is
  spent. The run is then stopped. Calls already under way can go a little over;
- stops a task when an answer comes with no cost, because then it cannot keep the cost limit.

Its other refusals: 401 `unauthorized`, 503 `no_run`, 404 `not_found`, 413 `too_large`,
400 `bad_request`, 502 `gateway_unreachable`.

## Asking a person

A harness can ask the people who watch the agent (`WATCH.md` § 6). It is the only way: a prompt on the
harness's own screen reaches nobody.

```
stav-agent-connector ask --reason needs_approval "Reading table payouts takes a lock for about 10 s. May I?"
stav-agent-connector ask --reason needs_answer --choice prod --choice staging "Which database do you mean?"
```

It is for a harness that can run a command. It reads `STAV_BASE_URL` and `STAV_API_KEY`, waits, and
prints the answer. Exit code 0: there is an answer. 3: nobody can be asked any more in this task, go on
without. 1: anything else. A harness with tools of its own makes the same call:

### `POST {base_url}/ask`

With the run's key, as a model call. At most 64 KiB.

```json
{"reason": "needs_answer", "text": "Which database do you mean?", "choices": ["prod", "staging"]}
```

| `reason` | When | Choices when none are given |
|---|---|---|
| `needs_approval` | a person must say yes or no | `yes`, `no` |
| `needs_login` | a person must sign in somewhere on the data side | `done`, `no` |
| `needs_access` | a person must give access on the data side. An answer gives no access by itself | `done`, `no` |
| `needs_answer` | anything else | none: the person writes a line of text |

`text` is 1 to 8,000 characters. `choices`, when given, is 1 to 8 different texts of 1 to 200
characters. Characters are Unicode code points, and a text is not only white space. No other keys.

The call is held for at most 50 s. Then one of:

```json
{"state": "answered", "answer": "staging"}
{"state": "waiting"}
{"state": "too_many"}
```

- **`waiting`: send the same question again**, until there is an answer. The same question is the same
  `reason`, `text` and `choices`. It joins the open question, also after a broken connection.
- **The same question in the same task gets the same answer.** The person is not asked twice. So write
  in the text what it is about.
- One question is open at a time. Another one waits for its turn.
- `too_many`: the task has asked twice already, or under a minute is left to wait. The run goes on.
- The task's clock stands still while a question is open and no model call is under way. Both questions
  together can take 15 minutes. With no answer by then, the run is stopped and the task ends.
- It ends at once when no paired computer may answer (`stav-agent-connector pair --can-answer`). When the last
  one is removed while a question is open, it ends with the next call.
- The question, the answer and who gave it stay in the task's report on this machine.

Refusals: 401 `unauthorized`, 503 `no_run`, 413 `too_large`, 400 `bad_request`, 429 `too_many_calls`
(more than 8 of these calls at once).

The connector's prompt tells the model how to ask, but only when a paired computer may answer. It names the
command. Turn off a question tool that is built into the harness. When the harness has a tool that makes
this call, its description must say that it asks through the Stav Agent Connector.

## The runner in the box

```
stav-agent-connector runner --listen 127.0.0.1:8600 --token-file /etc/stav-runner/token \
  --tools /etc/stav-runner/tools.json -- my-agent --headless
```

Run it as the harness's user. For each run it starts the command after `--`, writes the prompt to
its standard input, and takes its standard output as `output`. The command gets
`STAV_BASE_URL` and `STAV_API_KEY` (the model address and the key for this run), `STAV_RUN_ID`, and
`STAV_COUNTS_FILE`: a file it may write `{"tool_calls": 4, "sub_agents": 0}` to as it works. Every
process the command starts is ended with the run. Its standard error goes to the runner's own log,
unchanged, so that log can hold your data. `--listen` also takes `unix:///path`.
