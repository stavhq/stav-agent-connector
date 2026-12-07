# Agent Connector protocol 3

The contract between the Agent Connector (this program, on the customer's side) and the Agent
Broker (Stav's side). Both are built against this file. If code and this file disagree, the code
is wrong.

This file is kept byte-identical in two places: `stav-agent-connector/PROTOCOL.md` (the canonical
copy) and the Agent Broker's copy. A CI check compares them.

```
coding agent ──MCP──▶ Agent Broker (Stav) ◀──WebSocket, opened by the connector── Agent Connector ──▶ harness
                         check 2, bits,                                             check 1, model proxy,
                         crossing log                                               its own crossing log
```

## Names

- **Sovereign Data Agent**: an agent the customer runs next to its data. A coding agent reaches
  it only through the Agent Broker.
- **Agent Connector**: this program. It runs beside the agent, connects out to Stav, holds the
  agent's Stav key, and makes check 1.
- **Agent Broker**: the part of Stav a coding agent talks to. It makes check 2, counts bits and
  keeps the crossing log.
- **Harness**: the customer's agent program that does the work.
- **Task template**: what a coding agent writes to start a task (§ The task template).
- **Definition**: the signed description of what a task template may hold (`definitions/v1.json`).

## The one rule

**Nothing the connector sends to the broker carries text.** Every value in a connector frame is
a JSON number, a boolean, `null`, a fixed-length hex id, or a string from a closed list: the
definition's lists, or the code index the connector and the broker share. The connector checks
the harness's answer (check 1). The broker checks the connector's frame again (check 2). A frame
that fails a check sends and stores no fields: the broker keeps only its hash, size, type and
refusal code.

Text goes the other way only: the coding agent's task words go through the broker to the
connector. That is the coding agent's own text going to the data side, which is allowed.

## Versions

- Protocol 3 is the first protocol the product accepts. Protocols 1 and 2 were lab versions.
- Definition `1` is the first definition. It has no handles, value lists, scripts, sessions or
  actions. Those come in later definition versions, each signed, each keeping the four promises
  in the definition's `promises` list.
- A pattern in a definition (`name_pattern`, `file_pattern`, …) uses only what Go's RE2 and
  Python's `re` read the same way: anchors `^` and `$`, character classes and `{m,n}`. Both sides
  refuse a definition with a pattern that holds a backslash or a parenthesis, so escapes like
  `\d` and `\w` and `(?…)` syntax can never be read two ways.
- A definition version never changes once signed. Its id in a hello is the SHA-256 of its exact
  file bytes, in lowercase hex.

### How long a release keeps working

A released Agent Connector keeps working with every newer Stav for at least 6 months from its
release date. Working means that Stav still takes, from that release:

- protocol 3 (this file): the handshake, the frames both ways and their checks;
- definition `1`;
- the signed lists at `GET /v1/public/agent-definitions` (§ The bundle);
- the gateway's check of the connector's signature on model calls (§ Model calls);
- `WATCH.md` version 1.

Two things can end it sooner, and the release notes say so when they do:

- a withdrawal of the definition (§ Signing);
- a security fix that cannot be made any other way.

The 6 months count from the first public release. Builds before it were Stav's own tests.

Each release freezes its test vectors in `testdata/released/<version>/`, with `released.json`
giving the release date. Stav runs them on every change, and a folder stays until its release
is more than 6 months old.

## Frames

Every message is one JSON object in one WebSocket text frame, UTF-8. Exact key sets: a missing
or extra key is a refusal. A binary frame is a refusal.

Every JSON document in this protocol (frames, forms, signed envelopes, payloads, definitions) is
read strictly: valid UTF-8 with no byte order mark, exactly one value, no key given twice in any
object, no `NaN` or `Infinity`, and at most 64 nested objects and arrays (the outermost counts
as 1). A lone UTF-16 surrogate escape (`"\ud800"`) reads as U+FFFD, so two keys that differ
only in one are the same key. A document that breaks a rule is not JSON.

- A frame from the connector is at most **16384 bytes**.
- A frame from the broker is at most **131072 bytes**. The broker measures the whole task frame
  before it accepts a task: over the limit is the refusal `template_too_big`.
- A refused connector frame fails the task it names with `connector_invalid`, and the broker
  closes the connection with code 4001. A frame the broker cannot read, or one that names no task
  of this agent in a readable way, fails the task the agent has been given. The connector
  reconnects with jitter (1 to 60 s).
- More than 120 frames in one minute from the connector close the connection with 4001.

Close codes the broker uses:

| Code | Means | The connector |
|---|---|---|
| 1012 | A person rotated the agent's Stav key: the old one is refused and a new one waits. No `error` frame comes before it | reconnects with jitter, with the same credential. The next `welcome` carries the new key (§ Connecting) |
| 4000 | A newer connection for the same agent replaced this one | does not reconnect on this one |
| 4001 | A frame failed check 2 | reconnects with jitter |
| 4003 | The agent is stopped and waits for a person (after a `stop`, or turned off in the portal) | reconnects with jitter; the broker closes again with 4003 until a person turns the agent on |
| 4002 | Not enabled: the workspace's `data_agents` gate or the relay switch is off, the gateway's rules for agent keys are not live, or the broker has no signed list in force | reconnects with jitter, at most once a minute |
| 4004 | Disconnected or removed by a person, or the credential is refused | does not reconnect with this credential; a new enrolment token is needed |

Ids:

- `task_id`: 32 lowercase hex characters, made by the broker, unguessable. It is also the run id
  the connector's model proxy sends as `X-Stav-Run-Id`.

### Connector → broker

Exactly these five types. The first frame on a connection is `hello` or `stop`.

```json
{"type": "hello", "protocol": 3,
 "definitions": {"1": "<64 hex>"},
 "code_index": "<64 hex>",
 "access": ["git.read", "postgres.read"],
 "unclassified": "0",
 "trust": {"keylist_seq": 1, "revocation_seq": 7}}
```

- `definitions`: every definition version the connector supports and has verified, with its
  hash. At least one. The broker offers a coding agent only versions both sides support, whose
  hashes match, and that are not withdrawn.
- `code_index`: the SHA-256 of the connector's code index file, or `null` when it has none.
  While the ids differ, the broker offers no `code` fields.
  A task that uses the code index is not sent while they differ: the broker ends it
  `failed` + `template_refused`.
- `access`: the agent's access codes, sorted, no repeats, each from the definition's
  `access_codes` list. A forbidden code is never sent in a hello: the connector refuses to go
  online with one (§ Access codes).
- `unclassified`: one of the definition's `unclassified_bands`.
- `trust`: the sequence numbers of the newest key list and revocation list the connector has
  verified (§ Signing). Whole numbers, 0 or more.

```json
{"type": "stop", "reason": "forbidden_access"}
```

- Sent instead of a `hello` when the connector will not go online. `reason` is one of
  `forbidden_access` (a tool with a forbidden access code, § Access codes), `unclassified` (a tool
  the connector cannot classify while the agent's `refuse_unclassified` limit is on),
  `setup_check` (a setup check failed: egress, database role or file permissions) or `trust` (a
  good revocation list withdrew the definition version the connector needs, § Rules the connector
  applies).
- The broker records the agent as stopped and closes with 4003. A `stop` carries no task and no
  detail: what failed stays in the connector's own log. People see the reason; a coding agent sees
  only that the agent is offline.
- A stopped agent stays stopped until a person turns it on again. Removing the tool does not turn
  it on: the next `hello` after a person turns it on is checked as usual.

```json
{"type": "accepted", "task_id": "<32 hex>"}
```

```json
{"type": "progress", "task_id": "<32 hex>", "waiting": null,
 "model_calls": 3, "tool_calls": 2, "sub_agents": 0,
 "input_tokens": 5120, "output_tokens": 830, "cost_micro": 4200, "currency": "NOK"}
```

- `waiting`: `null` while the task runs, else one of the definition's `waiting_reasons`: the agent has
  asked a person and waits for the answer (§ Waiting for a person). The question and the answer never
  cross.
- From the first wait on, every `progress` of the task has two more keys, always both:
  `"waits": 1, "waited_s": 0`. Before it, neither.
  - `waits`: 1 to 4. It goes up by one when a wait starts and by one when it ends. So an odd number
    means "waiting now", and `waiting` is not `null` exactly then.
  - `waited_s`: 0 to 900, the whole seconds the task's clock has stood still so far.
- A connector sends `progress` at most once every 10 s, and only when a counter changed. A change of
  `waits` is sent at once.

```json
{"type": "result", "task_id": "<32 hex>", "state": "done",
 "fields": {"refill_seen": true}, "reason": null, "missing": null,
 "budget_part": null, "error_code": null,
 "model_calls": 5, "tool_calls": 4, "sub_agents": 0,
 "input_tokens": 9000, "output_tokens": 1400, "cost_micro": 7700, "currency": "NOK"}
```

Per `state`:

| `state` | `fields` | `reason` | `missing` | `budget_part` | `error_code` |
|---|---|---|---|---|---|
| `done` | the filled form | `null` | `null` | `null` | `null` |
| `cannot` | `null` | one of `cannot_reasons` | an access code that is not forbidden, or `null`, only with `no_access`; else `null` | one of `budget_parts` with `budget`, never `null` then; else `null` | `null` |
| `failed` | `null` | `null` | `null` | `null` | one of `error_codes` |

- The result frame carries no report id. The connector keeps its own report on the data side,
  mapped by `task_id`. The broker mints the report id a coding agent sees.
- `offline` is a `cannot` reason the broker makes; a connector never sends it.
- `waiting_for_person` is never a `result` state: it travels in `progress`.

Counter rules (check 2 refuses a frame that breaks one):

- `model_calls`, `tool_calls`: whole numbers 0 to 100000. `sub_agents`: 0 to 1000.
- `input_tokens`, `output_tokens`: 0 to 1000000000. `cost_micro`: 0 to 1000000000000, in
  millionths of the currency unit.
- `currency`: `EUR`, `USD`, `NOK`, `SEK`, `DKK`, or `null` when no cost is known (then
  `cost_micro` is 0). Once a task has
  a currency, every later frame for it carries the same one.
- Counters never go down within one task, and `waits` and `waited_s` follow the same rule (a frame
  without them counts as 0 and 0). A `progress` frame that arrives late, after a newer one, is not an
  error: when no number in it is above the last one, the broker notes its hash and ignores it. A
  `result` has no `waits`; a wait that was open ends with the task.

### Broker → connector

```json
{"type": "task", "task_id": "<32 hex>", "definition": "1", "template": {}}
{"type": "cancel", "task_id": "<32 hex>"}
```

`template` is the task template (next section), already checked by the broker. The connector
checks it again against **its own** copy of the definition (check 1). A template it refuses ends
the task `failed` + `template_refused`, or `failed` + `needs_refused` for a refused `needs`.

The template in a task frame always has `budget` with all five keys: the broker fills in what the
coding agent left out, and lowers `minutes` when the task waited in the queue.

### One task at a time, and lost connections

- The broker gives an agent one task at a time. It sends the next one after the result.
- **A lost connection does not end a task.** The connector lets it run on. After its next accepted
  `hello` (the broker answers a `hello` only by keeping the connection open) it sends `accepted`
  again, then the latest `progress`, or the `result` when the task has ended. It sends the last
  `result` again after every later `hello` until it accepts another task, because nothing in this
  protocol confirms a result.
- **A repeat is the same bytes.** A frame with the same task and the same SHA-256 as one already
  taken changes nothing and is logged once, on both sides.
- **Only the first refusal closes.** An `accepted`, `progress` or `result` whose exact bytes the
  broker has already refused from this agent changes nothing, is not logged again and leaves the
  connection open.
- The broker sends a `task` frame again, with the same bytes, until it gets `accepted`. A connector
  that has the task already answers `accepted` again, or the `result`. It never starts a task twice.
- **A connector that restarts** has lost its run. It answers for the task it had accepted with
  `failed` + `agent_failed` and the last counters it sent.
- The broker ends a task `failed` + `agent_lost` when the agent has been away for 180 s, or has not
  accepted the task within 180 s.
- A `cancel` frame has no answer of its own. The connector stops the harness and sends
  `failed` + `cancelled`. The broker has already ended the task, so that result only completes its
  counters.
- A frame for a task that has ended, or that the broker does not know, is noted by hash and
  ignored. The connection stays open.

| Ended by time | Who | Outcome |
|---|---|---|
| The template's `minutes`, without the time the clock stood still | the connector | `cannot` + `budget` + `minutes` |
| A person who does not answer | the connector | `cannot`, the reason is in § Waiting for a person |
| `minutes` and the grace, from when the broker took the task, its time in the queue included; moved by waits | the broker | `failed` + `deadline` |
| A harness that stops answering | the connector | `failed` + `agent_timeout` |

### Waiting for a person

- At most 2 waits in a task (`max_per_task`), together at most 900 s long (`max_total_seconds`).
- **The connector's clock** for `minutes` stands still while a wait is open and no model call is under
  way. `waited_s` is that time.
- **The broker's limit.** A task's *own limit* is `minutes` and the grace after the broker took it.
  While a wait is open the broker ends the task 900 s after its own limit. When no wait is open it
  ends it `waited_s` after its own limit, or when the frame that said so came, if that is later.
- **No answer.** When the 900 s are over, or when the connector knows nobody who may answer (at once, or within a minute for an open question),
  the connector ends the task `cannot`: `needs_approval` after `needs_approval`, `no_access` (with no
  `missing`) after `needs_login` and `needs_access`, `unclear` after `needs_answer`. A question that
  nobody may answer opens no wait: the `result` is the only frame about it.
- **A wait the broker has not heard of moves nothing.** When the connection is away from before the wait
  until after the own limit, the broker ends the task `failed` + `deadline`, also when a person has answered.
- A coding agent sees `waiting_for_person` and the reason, at release edges only (§ Outcome
  allowance), never the question, the answer or who gave it.

## Connecting

The connector connects to `wss://<relay host>/agent` (one connection per agent; a newer one
replaces the older, close code 4000). Before any frame above, the relay and the connector run
this handshake. Handshake frames are JSON text frames like the others, at most 16384 bytes.

```json
{"type": "challenge", "nonce": "<base64 of 32 random bytes>"}
```

The relay sends it first. The connector answers within 20 s with one `auth` frame.

**First connect (enrolment):**

```json
{"type": "auth", "mode": "token", "token": "sda_<…>",
 "public_key": "<base64 of the 32-byte Ed25519 public key>",
 "signature": "<base64 of 64 bytes>", "connector_version": "1.2.3"}
```

**Every later connect,** also the one after a rotation:

```json
{"type": "auth", "mode": "key", "agent_id": "<36-character id>",
 "signature": "<base64 of 64 bytes>", "connector_version": "1.2.3"}
```

- `signature` is Ed25519 over `stav-agent-auth-v1`, one zero byte, then the 32 nonce bytes, made
  with the connector's own key. In token mode it proves the connector holds the key it enrols.
  The context keeps this signature apart from every other the key makes (§ Model calls
  has its own).
- `token` is the single-use enrolment token, valid for 1 hour from when it was made or
  re-issued.
- `connector_version` matches `^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`.

```json
{"type": "welcome", "agent_id": "<36-character id>", "team_id": "<36-character id>",
 "api_key": "sk_stav_live_<…>"}
```

- `api_key` is the agent's Stav key. It is always present after a token-mode `auth`. After a
  key-mode `auth` it is present only when a person rotated the key and the new one waits. The
  connector stores it with mode 0600 beside its own key before it sends anything else, and
  never logs it. No other frame ever carries it, and it is shown nowhere else.
- After `welcome` the connector sends `hello` or `stop` (§ Frames) as its next frame.
- A connector that loses the key of its enrolment before storing it needs a new enrolment token.

**A new Stav key (rotation).** A person rotates the key at Stav, and nobody has to be at the
connector.

1. Stav refuses the old key at once and closes the connection with 1012. If the close is lost, the relay
   closes within about 30 s, when it next checks the agent.
2. The connector reconnects with jitter and a key-mode `auth`, and gets the new key in `welcome`.
3. It replaces the old key with the new one and changes nothing else: its own Ed25519 key, the
   agent's id, the paired computers and the task under way stay. Then it sends `hello` or `stop`.
4. If it cannot store the key it sends neither. It closes the connection and reconnects.

Until Stav has taken a `hello` or `stop` on a connection that got the newest key, each new
connection gets another new key, and the one before it is refused. So a key that was lost on the
way is never the agent's key. A `hello` on a connection that got an older one is answered with
`internal`, and the connector reconnects. The agent's spend cap and the amount already spent stay. Model calls made with the old key are refused, so a task under way
can fail.

Only a connector from version 0.2.0 takes `api_key` after a key-mode `auth`. An older one gets
`not_enabled` until it is updated.

```json
{"type": "error", "code": "token_invalid", "message": "<plain words for a person>"}
```

Sent by the relay right before it closes the connection. `code` is one of `token_invalid`
(unknown, used or expired token), `key_rejected` (unknown agent, wrong signature, or an agent
that is not enrolled), `not_enabled` (the workspace's `data_agents` gate or the relay switch is
off, the gateway's rules for agent keys are not live, the broker has no signed list in force, or, at enrolment or after a rotation, the workspace cannot
make the agent's key now: `message` says why, and the token stays unused or the new key still waits), `stopped` (close 4003, § Frames), `removed` (the
agent was removed or disconnected: the credential is refused for good), `protocol` (a bad frame
or a bad order) and `internal`. After `token_invalid`, `key_rejected` or `removed` the connector
does not retry with the same credential.

**Keep-alive.** Both sides send WebSocket pings every 20 s; 60 s without any frame closes the
connection.

## Model calls

The agent's Stav key alone opens nothing. Every model call the connector's proxy sends to Stav's
gateway carries the key, the task and a signature made with the connector's own key:

```
Authorization: Bearer <the agent's Stav key>
X-Stav-Run-Id: <task id>
X-Stav-Agent-Timestamp: <seconds since 1970, UTC>
X-Stav-Agent-Signature: <base64 of 64 bytes>
```

- The timestamp is written as `^[1-9][0-9]{0,11}$`.
- The signature is Ed25519 over `stav-agent-request-v1`, one zero byte, then these four lines, with
  one newline between two lines and none after the last: the task id, the timestamp, the path of
  the call (`/v1/chat/completions`, `/v1/messages` or `/v1/responses`) and the SHA-256 of the exact
  body bytes in lowercase hex.
- The call is a `POST` with no query string, and each of the three `X-Stav-` headers is sent once.

The gateway takes such a key only when the signature verifies with the agent's enrolled public key,
the timestamp is at most 300 seconds from its own clock, the task is one of this agent's that has
been sent and has not ended, and the workspace has Sovereign Data Agents on. Anything else, and
every other path, is `403 agent_task_required`; the answer does not say which check failed. A
run id that is not 1 to 128 printable ASCII characters is `400 invalid_run_id`. When the gateway
cannot check, it answers `503 policy_unavailable` and lets nothing through.

A copy of a call can be sent again inside the 300 seconds, but only the same call, with the key,
while the task is open. The clock of the connector's machine must be right to within 300 seconds.

## The task template

One JSON object. Its keys are listed in the definition's `template.keys`. `task` and `answer` are
required.

| Key | Holds | Rules (definition 1) |
|---|---|---|
| `task` | The coding agent's words | 1 to 4000 characters. `{name}` placeholders name inputs |
| `inputs` | Values for the placeholders | Up to 8, each `{"type", ...field keys, "value"}` with a field type below; the value must be one the field allows |
| `code` | Code names the task is about | Up to 20 strings from the code index |
| `needs` | Access codes the coding agent expects the task to use | Up to 16 codes from the definition's list. A `.write` code, or a code not on the list, is the refusal `needs_refused` |
| `answer` | The form that comes back | 1 to 32 fields (§ Fields) |
| `budget` | Limits for this task | Keys `tokens`, `cost_micro`, `minutes`, `tool_calls`, `sub_agents`; whole numbers ≥ 0. Each at most the agent's `budget_max`; over it is `budget_refused` |

Both sides check a template in this order and stop at the first failure:

1. One JSON object, only the keys above, `task` and `answer` there; then `task`, `inputs` and
   `code`. Else `template_invalid`. An input is a field object (§ Fields, `nullable` included) with
   one more key, `value`. `code` strings are files, symbols or locations of the code index; with no
   code index, `code` must be empty.
2. `needs`: strings from the definition's access codes, no repeats. A code that ends in `.write`, a
   forbidden code, or a code not on the list is `needs_refused`.
3. `answer`: `form_invalid` or `unknown_field_type` (§ Fields).
4. `budget`: an object with only the five keys, whole numbers from 0 to
   9007199254740991, `minutes` ≥ 1. Else
   `budget_refused`. The broker also refuses a value over the agent's `budget_max`.

`template_invalid` is an answer the broker gives a coding agent; the connector ends the task
`needs_refused` for step 2 and `template_refused` for every other step.

In `task`, `{name}` is replaced by the value of the input `name`. Every other brace is plain text.
Lengths are counted in Unicode code points.

Everything except `answer` goes **in**, from the coding agent to the data side. Only `answer`
comes back.

## Fields

A field name matches `^[a-z][a-z0-9_]{0,31}$`. A field is an object with `type`, the keys its
type needs, and optionally `"nullable": true`. No other keys.

| Type | Keys | Possible values |
|---|---|---|
| `bool` | | 2 |
| `int` | `min`, `max`: whole numbers, `-9007199254740991 ≤ min ≤ max ≤ 9007199254740991`, `max - min ≤ 65535` | `max - min + 1` |
| `enum` | `values`: 2 to 16 strings, each `^[a-z][a-z0-9_]{0,31}$`, no repeats | the number of strings |
| `code` | `kind`: `file`, `symbol` or `location` | `file`: files in the code index; `symbol`: symbols; `location`: total lines |

`nullable: true` adds one possible value, `null`. A field with 0 possible values (a `code` field
on an empty index, not nullable) is refused.

A type not in the table is the refusal `unknown_field_type`. Any other broken rule in the form is
`form_invalid`.

Both sides give the same code for a form that breaks more than one rule, in this order:

1. The form must be one JSON object, no key given twice anywhere in it, with 1 to 32 fields, each
   name valid. Else `form_invalid`.
2. A field that is an object whose `type` is a string not in the table: `unknown_field_type`.
3. Any other broken rule: `form_invalid`.

`nullable`, when given, is `true` or `false` (`false` is the same as leaving it out). A whole
number is written without a fraction or an exponent: `1.0` and `1e2` are refused.

### The code index

A JSON file both sides load:

```json
{"repo": "demo-repo", "files": {"billing/wallet.py": 48}, "symbols": ["Wallet", "debit"]}
```

- Exactly these three keys. `repo` is any string.
- `files`: path → line count, 0 or more; all lines together at most 9007199254740991. Paths
  match `^[!-9;-~]{1,200}$` (printable ASCII, no space and no colon), hold no backslash and no part
  between slashes that is exactly `..`. At most 20000 files.
- `symbols`: sorted, no repeats, each `^[A-Za-z_$][A-Za-z0-9_$]{0,199}$`, at most 100000.
- `kind: file` takes a key of `files`; `kind: symbol` an item of `symbols`; `kind: location`
  takes `<path>:<line>` with the path in `files` and `1 ≤ line ≤ files[path]`. The line has one
  spelling: digits only, no sign, no leading zero.
- One path or symbol that breaks a rule refuses the whole file. Whoever makes the index leaves such
  names out.
- Its id is the SHA-256 of the file's exact bytes.

## Bits

Every count below is a whole number of bits, computed **exactly** with integers, never with
floats: for a whole number `P ≥ 1`, `ceil(log2(P))` is `bit_length(P - 1)`. Both sides compute
the same number. The test vectors in `testdata/vectors/bits.json` pin it.

### Form bits

`form_bits = ceil(log2(product of each field's possible values))`.

This is the sum of the fields' `log2` values, rounded up once at the end, never per field. The
broker refuses a form over the agent's `bits_per_task` (`too_many_bits`), and charges it against
`bits_per_hour` when the task starts. A form that with its outcome allowance is over the whole
`bits_per_hour` can never start, and is `too_many_bits` too.

### Outcome allowance

Every task is also charged a fixed outcome allowance when it starts: `ceil(log2(N))` with

```
N = N_end × N_counters × N_time × N_queue × N_waits
```

- `N_end = 1 + (A + 1 + B + (C − 2)) + E`
  - `1`: `done` (its fields are counted in the form bits).
  - `cannot`: `no_access` with one missing code (`A` = the number of access codes that are not
    forbidden) or with none (the `1`), `budget` with one budget part (`B` = the number of `budget_parts`), and the other
    `C − 2` reasons (`C` = the number of `cannot_reasons`).
  - `E` = the number of `error_codes`, each a `failed` outcome.
- `N_counters` = the product of the number of values in each banded counter of the final view
  (`views`: `model_calls`, `tool_calls`, `sub_agents`, `tokens_k`, and `cost.values`).
- `N_time` = the number of release edges up to the longest deadline (below).
- `N_queue = T + 1`: a coding agent can see `waiting_for_agent` end at a release edge. Either
  there was no queue, or the queue ended at one of `T` release edges. `T = N_time`.
- `N_waits = 1 + W + W²`, with `W = R × T × (T + 1) / 2`: each wait has one of `R` waiting reasons
  and starts and ends at one of `T` release edges (start ≤ end). `T = N_time`. Up to two waits.

**Release edges.** A coding agent sees a finished state, the end of the queue, and the start and
end of a wait, only at release edges of the task's elapsed time: 30, 60, 120 and 300 s, then every
300 s, the task's own limit (`minutes × 60 + result_grace_seconds`), and, when a wait moved the end
past it, the own limit plus `max_total_seconds`. Never the own limit plus the real time of a wait. The
longest deadline is `max_minutes × 60 + result_grace_seconds + max_total_seconds`
of waits, where `max_minutes` is the agent's `budget_max.minutes`. `N_time` counts every fixed edge
strictly below that deadline, plus the deadline itself. The own limit is one edge more than `N_time`
counts. The allowance still covers every view: a queue, two waits and an end follow each other, and the
product above counts them as if each could be anywhere. A test counts the views one by one.

### Changes a coding agent can see

A coding agent sees these two change only at 5-minute edges of the clock, and the broker charges
them then:

- **A changed hello**: when the access codes, the unclassified band, the offered definition
  versions or whether the code index matches (so whether `code` fields are offered) differ from
  what it last showed (the first time included), the broker charges `A + 2 + D + 1` bits:
  `A` for the subset of non-forbidden access codes, 2 for the four unclassified bands, `D` = the
  number of definition versions the broker offers, and 1 for whether the code index matches. A
  hello is never refused for bits; the charge only makes later starts `rate_limited`.
- **An online/offline flip** a coding agent can see: 1 bit.

## Access codes

- The list is the definition's `access_codes`: closed and versioned with the definition. A code
  names a kind of system and a mode, never a tool, host or name.
- A code marked `forbidden` writes to, or sends to, a place a coding agent can read (`github.write`,
  `slack.write`, `email.send`, …) or reaches the open web (`web.fetch`, `web.search`). The
  connector refuses to go online while the harness has a tool with a forbidden code, and stays
  offline until a person turns the agent on again.
- Read codes for those places (`github.read`, `slack.read`, …) are allowed. A tool the connector
  cannot prove only reads is counted as the `.write` code, so it keeps the agent offline.
- A model on the data side may add codes to a tool. It never removes one.

## Signing

Stav signs each definition version. The connector verifies it with plain code and keys it holds.

### Keys

- **Root key** (Ed25519): offline. Its public half is compiled into the connector, never
  fetched. It signs the key list.
- **Key list**: the release keys, each with a role:
  - `definition`: signs definition versions. Kept offline.
  - `revocation`: signs the revocation list only. It can withdraw versions; it can never sign a
    definition, never un-withdraw a version, and never lock out the lists that follow a new key
    list (§ Rules the connector applies).
- A key can be replaced or revoked by a new key list with a higher sequence number.

### Signed documents

A signed document is a JSON envelope around the exact bytes that were signed:

```json
{"context": "stav-agent-definition-v1", "key_id": "def-2026-12",
 "payload": "<base64 of the exact bytes>", "signature": "<base64 of 64 bytes>"}
```

- The signature is Ed25519 over `context`, one zero byte, then the payload bytes. The payload is
  never parsed and serialised again before it is checked.
- Contexts: `stav-agent-keylist-v1` (signed by the root), `stav-agent-definition-v1` (signed by a
  `definition` key), `stav-agent-revocation-v1` (signed by a `revocation` key). A document with
  the wrong context, or signed by a key with the wrong role, is refused.
- Base64 is standard base64 with padding. Public keys are 32 bytes, base64.

Key list payload:

```json
{"format": "stav-agent-keylist", "seq": 1, "issued_at": "2026-12-02T10:00:00Z",
 "keys": [{"id": "def-2026-12", "role": "definition", "public_key": "<base64>"},
          {"id": "rev-2026-12", "role": "revocation", "public_key": "<base64>"}]}
```

Revocation list payload:

```json
{"format": "stav-agent-revocation", "seq": 7,
 "issued_at": "2026-12-02T10:00:00Z", "expires_at": "2026-12-16T10:00:00Z",
 "withdrawn": ["0"]}
```

Definition payload: the definition file itself (`definitions/v1.json`). Its `version` must match
the version it is offered as.

Times are UTC, `YYYY-MM-DDTHH:MM:SSZ`: a real date, year 0001 or later, seconds 00 to 59.
Key ids match `^[a-z0-9][a-z0-9-]{0,63}$`. `root` is reserved for the root: a release key in a
key list never has the id `root`.

### The bundle

All signed documents travel in one file, the bundle:

```json
{"format": "stav-agent-bundle",
 "keylist": "<envelope>",
 "revocation": "<envelope>",
 "definitions": {"1": "<envelope>"}}
```

- Each `<envelope>` is a JSON string that holds the envelope's exact bytes.
- It is at most 262144 bytes, a JSON object with exactly these four keys, no key given twice;
  `keylist` and `revocation` are strings and `definitions` is an object. Else `bad_bundle`.

A side checks it in this order:

1. The key list, then the revocation list (§ Check order and error codes). If one fails, its code is
   the answer for the whole bundle, and **nothing in it is taken**: not the other list, not a
   definition.
2. Then each definition version **the side was built with**. Each version gets its own answer, the
   first that is true:
   1. it is in the withdrawn set (the new list's and every remembered one): `withdrawn`. This is
      first, because a withdrawal holds whatever else is wrong with the definition;
   2. the bundle does not have it: `missing`;
   3. its envelope fails a check: that check's code (`bad_envelope` when it is not a string);
   4. its payload is not the same bytes as the definition the side was built with: `other_bytes`;
   5. else it is good.

- A bad, missing or withdrawn definition never makes the two lists bad. Else a withdrawal could
  refuse itself.
- A version the side was not built with is not looked at, whatever it holds.

### Rules the connector applies

| What happens | What the connector does |
|---|---|
| It cannot get a bundle, or the new one is refused as a whole | Keeps the last good lists, and what they allow, until the revocation list expires |
| It has no good list yet, or the one it has is expired | Waits offline, with no `stop`. It goes online by itself when a good list arrives |
| The lists are good, but its definition is `missing`, badly signed or `other_bytes` | Waits offline, with no `stop` |
| A good list withdrew its definition version | Sends `stop` with `trust`. A person must turn the agent on again, and it never offers that version again |

The connector reads the bundle at `GET /v1/public/agent-definitions` on the Stav gateway: when it
starts, each hour, each minute while it has no good list, and after a close with 4002. That route
gives the last bundle the broker accepted, also when it has expired or withdraws a version.

So one damaged or old copy cannot stop an agent. And nobody who only holds back new lists can keep an
agent online after its last list expires.

A signed document is refused when:

- a key list is not signed by the compiled root, or its `seq` is lower than the highest it has
  seen, or the same `seq` arrives with different bytes;
- a revocation list is not signed by a `revocation` key in the key list, has expired, was issued
  more than 31 days before it expires, was issued more than 300 seconds after now, or, under the
  same key list, has a `seq` lower than the highest it has seen (or the same `seq` with different
  bytes);
- a definition it would offer is not signed by a `definition` key in the key list, its
  `version` does not match, or the version has ever been withdrawn.

For the newest revocation list it accepted, a side remembers four things: its `seq`, the SHA-256
of its payload, the `seq` of the key list it was verified under, and every version withdrawn so
far.

- **Withdrawals are sticky.** A version once withdrawn stays withdrawn. The withdrawn set after a
  new list is the new list's `withdrawn` in its order, then each remembered version not already in
  it, in the remembered order; a version that repeats is kept once, where it first appears. A
  version is never dropped, so a list that leaves a version out does not bring it back. A leaked revocation key can withdraw versions and take agents offline;
  it cannot un-withdraw one.
- **The revocation sequence restarts with each key list.** The `seq` rules for a revocation list
  apply only against a list remembered under the same key list `seq`. Under a newer key list the
  sequence starts again (withdrawals still carry over). A remembered list from a key list newer
  than the current one is `seq_older`. Without this, a leaked revocation key could sign `seq`
  9007199254740991 and lock out every later list. The root recovers by publishing a new key list
  without that key; the lists signed under it start a new sequence.

The broker applies the same rules to what it serves and offers. While it has no list in force, or its
own definition is not good under that list, no agent is online and no task is sent. It accepts only protocol 3 hellos
whose definition versions it knows, with matching hashes.

### Check order and error codes

Both sides check in this order and stop at the first failure, so they give the same code.

1. **Envelope.** A JSON object with exactly `context`, `key_id`, `payload`, `signature`, all
   strings, no key given twice. Base64 must be canonical: decoding and encoding again gives the
   same string. The signature is 64 bytes. Else `bad_envelope`.
2. **Context.** It must be the context the step expects. Else `wrong_context`.
3. **Key.** For a key list, `key_id` must be `root` (else `unknown_key`) and the signature must
   verify with one of the compiled root keys (else `bad_signature`). For the others, `key_id`
   must be in the key list (else `unknown_key`) and have the role the context needs (else
   `wrong_role`).
4. **Signature.** Else `bad_signature`.
5. **Payload.** A JSON object, no key given twice, with exactly the keys shown above, the right
   `format`, and valid values (sequence numbers are whole numbers from 0 to 9007199254740991;
   times in the format above; key ids unique and valid; roles `definition` or `revocation`;
   public keys 32 bytes; `withdrawn` holds strings; `expires_at` later than `issued_at`). For a
   definition: a JSON object whose `format` is `stav-agent-definition` and whose `version` is a
   string. Else `bad_payload`.
6. **Sequence** (key list and revocation list). Lower than the highest seen: `seq_older`. The
   same, with other payload bytes (compared by their SHA-256): `seq_reused`. For a revocation
   list, first compare the key list `seq` remembered with it to the current key list's `seq`:
   remembered higher is `seq_older`; equal runs the two checks above; remembered lower skips them
   (the sequence restarts).
7. **Time** (revocation list). `issued_at` later than now + 300 seconds: `not_yet_valid`.
   `expires_at − issued_at` over 31 days: `lifetime_too_long`. Now at or after `expires_at`:
   `expired`.
8. **Version** (definition). Not the expected version: `version_mismatch`. In the withdrawn set
   (the new list's and every remembered one): `withdrawn`.

## The crossing logs

Both sides log every frame that crosses, by the SHA-256 of its exact bytes. The handshake
(`challenge`, `auth`, `welcome`) is never logged: it holds secrets.

**The connector's log** is `crossings.jsonl` in its state directory, one JSON object per line, written
before the frame is sent: `time` (UTC, RFC 3339, whole seconds), `direction`, `type`, `bytes`, `sha256`,
`refusal` (a code or `null`) and `frame` (the exact text, or `null`). `direction` is `out` for a frame
from the data side to the broker and `in` for a frame from the broker to the data side. On the first
write of a new UTC day the file is renamed `crossings-YYYY-MM-DD.jsonl`; files older than 90 days are
deleted.

**The broker's log** has the same `direction`, `bytes` and `sha256` for the same frame. It also logs a
frame it refuses, as hash, size, type and refusal code. A frame whose bytes reached the broker always
has a row, also when the agent is stopped, disconnected or not enabled. The relay hashes a refused
binary or oversize frame only up to 1 MiB; a longer one has a row without `sha256`.

### The export

A person in the workspace downloads the broker's log from the portal as CSV, one piece per UTC
month, oldest first. A piece is never cut short. Its first line names the piece; the second is the
header:

```
# stav crossing log 1; agent=<agent id>; from=<RFC 3339>; to=<RFC 3339>
created_at,direction,frame_type,task_id,bytes,sha256,bits,refusal_code
```

`from` is included and `to` is not. `created_at` is UTC, RFC 3339, with microseconds. An empty
`frame_type` is a frame the broker could not read; an empty `sha256` is a frame it did not hash.
The words of a frame are not in the export.

### Comparing them

`stav-agent-connector crossings compare <piece.csv> [<piece.csv> …]` runs as the connector's own
user. It reads every `crossings*.jsonl` in the state directory and leaves out a half-written last
line. It refuses a piece for another agent than `agent.json` names, or a piece of another format.

The logs are compared as two sets of `(direction, sha256)`. They are not compared row by row: one
side can log a repeat the other does not (§ One task at a time). Only the time both logs cover
counts: from the later of the oldest connector line and the earliest `from`, to the earlier of the
newest connector line and the latest `to`. A frame within 5 minutes of either end is not counted,
because the two clocks differ.

| Found | Answer |
|---|---|
| A broker `out` row whose `sha256` is not in the connector's log | **difference**: the broker logged a frame the connector did not send |
| A connector `out` line whose `sha256` is not in the broker's log | **difference**: a frame left the data side and the broker has no row for it |
| A connector `in` line whose `sha256` is not in the broker's log, unless its `type` is `error` | **difference**: the connector got a frame the broker did not log |
| A connector `in` line with `type` `error` | not counted: the relay's own last word before it closes |
| A broker `in` row (`task` or `cancel`) whose `sha256` is not in the connector's log | not counted, but listed: sent while the agent was away |
| A broker row without `sha256` | not counted, but listed: it cannot be matched |

The answer is printed as a list, one line per frame: time, direction, type and hash. Exit code
0: no difference. 5: a difference. 2: the pieces are wrong (another agent, another format, no
time in common). 1: the logs could not be read.

## Test vectors

Both sides run the same vectors; a CI check keeps the copies identical.

- `testdata/vectors/bits.json`: form bits, outcome allowances and hello-change charges.
- `testdata/vectors/frames.json`: exact frame bytes both ways and task templates, with the answer
  each check must give.
- `testdata/vectors/trust.json`: signed key lists, definitions, revocation lists and bundles, made
  with test keys, with the answer each check must give.
- `testdata/vectors/request.json`: signed model calls, with the gateway's answer: `ok`,
  `bad_timestamp` (not written as above), `clock` (more than 300 seconds off) or `bad_signature`.

A `bundle` case holds the file's text in `bundle`, and in `known` the versions the side was built
with and their SHA-256. `expect.definitions` is the answer for each of them, `ok` or the code.

The test keys in the vectors are derived from public seeds and protect nothing. Real keys are
never in this repository.

- An envelope in `trust.json` is a JSON string holding the envelope's exact bytes; verify those
  bytes, never a re-serialised copy. A form in `bits.json` is given as JSON, not as a string.
- A `revocation` case first verifies its key list (no last seen); a `definition` case first
  verifies its key list and then its revocation list (at `now`, with `last_revocation` when the
  case gives one). Those first steps always pass; `expect` is the answer of the last step.
- `last_revocation` holds `seq`, `sha256`, `keylist_seq` and, optionally, `withdrawn`. An absent
  `withdrawn` is the empty list; an absent `keylist_seq` is 0. A revocation answer's `withdrawn`
  is the whole withdrawn set, remembered versions included.
