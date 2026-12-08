# Watching an agent, version 1

How a person pairs a computer with a Sovereign Data Agent and watches it live. Four programs take
part: the Agent Connector, the Stav relay, the Stav CLI and one page on Stav's portal.

This stream is not part of protocol 3 (`PROTOCOL.md`). Nothing here crosses to a coding agent, and
nothing here goes to the Agent Broker.

- **The relay** lets only a person with the right ticket in, and carries bytes it cannot read.
- **The connector** decides. It keeps its own list of paired computers, and it checks the passkey
  itself. Stav can only take a right away, never give one.
- Both long-lived keys of a pairing are X25519 keys. Nothing said on the stream is written to disk.

Fixed test data is in `testdata/vectors/watch.json`. Go and TypeScript read the same file.

Numbers are in decimal unless they start with `0x`. `b64` is standard base64 with padding, `b64url`
is URL-safe base64 without padding. Both are refused when they are not in the one canonical form.

## 1. The relay: `wss://<relay host>/watch`

A request with an `Origin` header is refused with HTTP 403: neither client is a browser. Control
frames are JSON text frames of at most 4096 bytes. After `welcome` there are only binary frames.

The relay speaks first:

```json
{"type": "challenge", "nonce": "<b64 of 32 random bytes>"}
```

Within 20 s the client sends one of these:

```json
{"type": "connector", "agent_id": "<36 characters>", "signature": "<b64 of 64 bytes>",
 "connector_version": "1.2.3"}
{"type": "viewer", "ticket": "sdw_<43 characters of b64url>"}
```

- `signature` is Ed25519 with the connector's own key (the one from enrolment) over
  `stav-agent-watch-v1`, one zero byte, then the 32 nonce bytes.
- `ticket` comes from Stav's API, works once and for 60 s (§ 8). It is never in an address.

The relay answers `{"type": "welcome"}`, or an `error` and then a close:

```json
{"type": "error", "code": "<code>", "message": "<plain words for a person>"}
```

| code | Close | Who gets it | Meaning |
|---|---|---|---|
| `replaced` | 4000 | both | a newer connection took the place: one connector per agent, one proven view per paired computer |
| `protocol` | 4001 | both | a bad frame, a bad order, too large or too fast |
| `not_enabled` | 4002 | both | the workspace's gate or the relay switch is off |
| `stopped` | 4003 | connector | the agent is stopped, or was never online |
| `refused` | 4004 | connector | unknown agent, wrong signature, removed or disconnected |
| `ticket_invalid` | 4004 | viewer | unknown, used or old ticket |
| `no_answer` | 4005 | viewer | the connector did not answer the first message, see below |
| `too_many` | 4006 | viewer | three other computers watch this agent |
| `ended` | 4007 | viewer | a right, the sign-in, the paired computer or the agent changed |
| `slow` | 4008 | viewer | more than 2 MiB waited in the relay |
| `timeout` | 4009 | viewer | no passkey within 2 minutes |
| `agent_offline` | 4010 | viewer | the connector's connection ended during the view |
| `closed` | 4011 | viewer | the connector closed the channel; `reason` in the error has its code |
| `internal` | 1011 | both | try again later |

**A viewer learns nothing from a channel the connector did not answer.** It gets `welcome` as soon as its
ticket is good, also when there is no connector. When no connector is there, when the connector
closes the channel before its first message (a computer that is not paired, a wrong code), or when
there are too many channels without a passkey, the relay does the same thing: it waits until 10 s
after `welcome` and closes with `no_answer`. Otherwise a program that has only the person's sign-in
could ask, at any moment, if the connector is up. From the connector's first message on, a close
is passed on at once. A viewer that reads nothing for 3 s after its channel was closed may see only a broken
connection or `agent_offline`; its next ticket says why.

The relay sends WebSocket pings every 20 s; 60 s without any frame, pongs included, closes the
connection. The connector does the same. The Stav CLI cannot see pings, so it uses the `alive`
frame (§ 5).

### Binary frames

At most 65,535 bytes of payload. **Viewer ↔ relay:** one binary frame is one Noise message (§ 2).
**Connector ↔ relay:** a 5-byte head, then the payload:

| Byte | Meaning |
|---|---|
| 0 | kind |
| 1–4 | channel, unsigned, big-endian; the relay picks it, never 0, never used twice on one connection |
| 5… | payload |

| Kind | Way | Payload |
|---|---|---|
| `0x01` open | relay → connector | JSON, see below |
| `0x02` data | both | one Noise message |
| `0x03` close | both | empty, or a code of 1 to 32 characters `a-z_` |
| `0x04` proven | connector → relay | empty: this channel passed the passkey. From now on it counts as a view |

```json
{"kind": "watch", "user_id": "…", "device_id": "<36>", "device_public_key": "<b64 of 32 bytes>",
 "may_answer": false}
{"kind": "pair", "user_id": "…"}
```

Both sides ignore an unknown key in `open`, a frame for a channel that is closed, and an unknown
kind. `user_id` is 1 to 128 printable ASCII characters without a space.

A close for a channel does not close the connection.

## 2. The encryption

[Noise](https://noiseprotocol.org/noise.html), revision 34. The viewer is the initiator.

| Kind | Protocol name | Keys |
|---|---|---|
| `pair` | `Noise_XXpsk0_25519_AESGCM_SHA256` | the pairing code (§ 3) is the pre-shared key |
| `watch` | `Noise_KK_25519_AESGCM_SHA256` | both static keys are known from the pairing |

- Each handshake message has an empty payload. Ephemeral keys are new for each handshake.
- **The prologue** is each of these, as a big-endian 2-byte length and then the bytes:
  `stav-agent-watch`, `1`, the kind, the agent id, the workspace id, the user id, the device id
  (zero bytes for `pair`).
- `h` is the handshake hash after the last handshake message (32 bytes).
- For `watch` the connector uses only the `device_public_key` of the `open` frame, and only when that
  key is in its own list, for the same `user_id`. Anything else: close `not_paired`.
- The handshake must be finished 20 s after `open`.
- After it, each Noise message holds one **inner frame**: one JSON object, at most 60,000 bytes.
- A message that does not decrypt, an inner frame that is not a JSON object with a text `t`, or one
  over the size closes the channel with `protocol`.
- **An unknown `t` is skipped, and so is an unknown key in a frame.** So later versions can add
  frames. A change an older side must not skip gets a new version in the prologue.

## 3. Pairing

1. On the data side a person runs `stav-agent-connector pair [--can-answer]`. It makes a code of 26
   characters from `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (130 random bits) and shows it in groups. The
   code is valid for 10 minutes and works once. Only the key made from it is stored, in the state
   folder.
2. On their own computer the person runs `stav agent pair <agent>` and types the code. Case, spaces
   and dashes do not matter; `I` and `L` count as `1`, `O` as `0`.
3. `psk` = HKDF-SHA256(input key = the 26 characters in upper case, no salt,
   info = `stav-agent-watch-v1 pair`, 32 bytes).
4. The two sides do the `pair` handshake. The code is used up when the connector has read the third
   message, also when a later step fails.
5. The CLI opens the passkey page (§ 4) in mode `pair`.
6. The viewer sends:

   ```json
   {"t": "passkey", "computer": "<name, 1–64 characters>", "id": "<b64url>", "alg": -7,
    "public_key": "<b64url of the SPKI DER>", "client_data": "<b64url>", "auth_data": "<b64url>"}
   ```

7. The connector checks it (§ 4), stores the computer, and answers
   `{"t": "paired", "can_answer": false}`, or `{"t": "refused", "code": "<code>"}`, and closes the
   channel.
8. The CLI stores the connector's static key, its own, and the passkey's id. It then tells Stav
   (§ 8). If that fails, the next `watch` tells it again.

The connector keeps at most 50 paired computers, and the pairing after that is refused with
`too_many`.

## 4. The passkey

One passkey for each pairing. The connector checks it. Stav stores nothing about it.

The CLI listens on a free port of `127.0.0.1` and opens
`<portal>/app/agent-passkey#<b64url of this JSON>`:

```json
{"v": 1, "mode": "pair", "h": "<b64url of h>", "port": 53001, "state": "<b64url of 16 bytes>",
 "agent": "<name>", "computer": "<name>"}
{"v": 1, "mode": "watch", "h": "…", "port": 53001, "state": "…", "agent": "…", "id": "<b64url>"}
```

The page reads the part after `#` and clears it at once.

The page uses its own full host name as the relying party id (`rp.id`), never a shorter one.

- **`pair`:** the page makes a passkey: a random 32-byte user id, user verification required,
  no attestation, algorithms −7 (ES256), −8 (EdDSA) and −257 (RS256). Then it shows the **passkey's
  fingerprint**: the first 10 characters, in the alphabet of § 3, of the SHA-256 of the SPKI DER
  (5 bits a character, first bits first). The person types it into the terminal, and the CLI goes
  on only when it fits the key it got back. This stops a program on the same computer from sending
  a key of its own.
- **`watch`:** the person types the **number** (§ 5) into the page. The page asks for the passkey with
  this one `id`, user verification required.

`challenge` (the bytes the passkey signs) is SHA-256 over:

| Mode | Bytes |
|---|---|
| `pair` | `stav-agent-passkey-pair-v1`, one zero byte, `h` |
| `watch` | `stav-agent-passkey-watch-v1`, one zero byte, `h`, the 6 digits of the number in ASCII |

The answer goes back by a normal page navigation, never by a script's request:
`http://127.0.0.1:<port>/passkey?state=<state>&answer=<b64url of JSON>`, or `&error=cancelled` /
`&error=failed`. The JSON has `id`, `client_data` and `auth_data`, with `alg` and `public_key` in mode
`pair`, and `signature` in mode `watch`, all as in the inner frames.

**What the connector checks.** All of them, for every answer:

1. `client_data` is JSON; `type` is `webauthn.create` (pair) or `webauthn.get` (watch); `challenge` is
   ours; `origin` is exactly the connector's `portal_url` setting; `crossOrigin` is missing or false.
2. `auth_data` is at least 37 bytes and starts with the SHA-256 of the portal's host name; the flags
   "user present" (`0x01`) and "user verified" (`0x04`) are both set.
3. pair: the flag `0x40` is set and the credential id inside `auth_data` is `id`; `alg` is one of the
   three and fits the key in `public_key`: P-256, Ed25519, or RSA of 2048 to 4096 bits.
4. watch: `id` is the passkey paired with **this** computer's key, and `signature` over `auth_data`
   followed by the SHA-256 of `client_data` verifies with its stored key: ES256 is ECDSA
   with SHA-256 in ASN.1 DER, RS256 is RSASSA-PKCS1-v1_5 with SHA-256, EdDSA is the 64 bytes.

One try for each handshake. A wrong answer is `refused` with `passkey_refused`, and the channel closes.

## 5. Watching

1. After the `watch` handshake the connector sends `{"t": "number", "number": "042917"}`: 6 random
   digits. The terminal shows them. They are in no address.
2. The viewer sends one of:

   ```json
   {"t": "passkey", "id": "…", "client_data": "…", "auth_data": "…", "signature": "…"}
   {"t": "resume", "secret": "<b64url of 32 bytes>", "after": 118}
   ```

3. The connector sends **nothing else before one of them is right**. Then it sends the `proven` kind to
   the relay and this to the viewer:

   ```json
   {"t": "open", "resume": "<b64url of 32 bytes>", "ends_at": 1796400000, "can_answer": false}
   ```

   Wrong: `{"t": "refused", "code": "passkey_refused" | "resume_refused"}` and a close.
4. Then the steps of the running task so far, and each new step as it happens. When no task runs, these are
   the last task's steps, until the next one starts.
5. After `open` it also sends `{"t": "alive"}` every 30 s. A viewer that hears nothing for 90 s treats
   the connection as broken and resumes.

**It ends** 8 hours after the passkey was used, at `ends_at`, whatever was resumed in between:
`{"t": "bye", "code": "time"}`. The connector counts, not Stav.

**Resume.** After a break the viewer gets a new ticket, does a new handshake, and sends `resume` with the last
`resume` secret. It works once, for the same paired computer, up to 10 minutes after the break and
never after `ends_at`. `after` is the last step it has; 0 for none. Both sides keep the secret in memory only.

**Removal.** The connector reads its list again every 2 s, and before it takes a passkey or a resume.
A computer that is not on it any more: `{"t": "bye", "code": "removed"}`, a close, and its resume
secret is gone.

### Steps

The steps come from the connector's model proxy. They are what the harness sent to the model and
got from it, **not** a tool's raw output. A harness may shorten a result before it sends it, the last
result of a task is missing when no model call follows it, and the steps of calls that run at the
same time are mixed.

```json
{"t": "step", "n": 119, "task": "<task id>", "at": 1796371200, "call": 3, "kind": "text", "text": "…"}
```

`n` starts at 1 when the connector starts and goes up by one for each step. `call` numbers the model
calls of a task from 1; it is missing where none belongs.

| `kind` | Other keys |
|---|---|
| `start` | — a task started |
| `prompt` | `text`: what the harness sent that is not a tool result: instructions and messages |
| `text` | `text`: what the model wrote |
| `tool_call` | `id`, `name`, `text`: the arguments as the model wrote them |
| `tool_result` | `id`, `text`, and `error: true` when the harness said so |
| `usage` | `input_tokens`, `output_tokens`, `cost` (decimal text), `currency`; what is not known is missing |
| `refused` | `text`: the proxy's or the gateway's code; the call gave no answer |
| `end` | `state` as in the result frame; `reason`: why it could not or why it failed, missing for `done` |
| `gap` | `lines`: that many steps were left out here; `n` is the last of them |

- An empty `text` is left out.
- A `text` over 16,384 bytes is sent as more steps with the same keys; each but the last has
  `more: true`. Streamed model text comes as more steps in the same way.
- A harness sends its history again with each call. The connector sends only what is new in that
  call, as well as it can tell.
- Reasoning text a provider gives in clear is a `text` step with `reasoning: true`. Pictures and files are a
  `text` such as `[image]`.
- The connector keeps the running task's steps in memory, at most 4 MiB, oldest dropped first. They
  are gone when the next task starts.

**Slow viewers.** The viewer sends `{"t": "read", "n": 119}` after it has shown a step, at least once
for each 64 KiB. The connector has at most 1 MiB of unread steps for each viewer. Over that it leaves steps out,
before they are encrypted, and sends one `gap` with the count when there is room. A slow viewer
never slows a model call, and never slows another viewer.

### The screen

When the harness runs under `run-harness` (`HARNESS.md` § A harness with a screen), the viewer can
also see its terminal screen, cell by cell. It can only look: nothing a viewer sends reaches the
harness. The screen holds real data, so it goes only to a proven view, and only when the viewer asks.
From connector version 0.4.0; an older connector skips `screen_on`, as it skips every unknown frame (§ 2).

The viewer sends these only after `open`. Before `open` the connector skips them, as it skips a kind it
does not know; they never close the channel.

```json
{"t": "screen_on"}
{"t": "screen_off"}
{"t": "screen_read", "n": 48213}
```

- `screen_on`: the connector sends a snapshot of the screen, then updates as it changes. When no
  launcher is connected (no task runs, or the harness is not under `run-harness`) it sends
  `screen_none` instead, and a snapshot later when one connects.
- `screen_off`: nothing more of the screen is sent. A batch that was half sent is dropped before it is
  encrypted.
- `screen_read`: `n` is the number of bytes of every `screen` and `screen_none` frame this viewer got on
  this channel since `open`, counted as the inner JSON before encryption. The viewer sends it after it
  has drawn a frame, at least once for each 32 KiB. An `n` above what was sent closes the channel with
  `protocol`. An `n` below an earlier one is skipped.

The connector sends:

```json
{"t": "screen", "snap": true, "cols": 120, "rows": 40, "runs": [ … ]}
{"t": "screen", "runs": [ … ]}
{"t": "screen", "runs": [ … ], "cur": {"x": 4, "y": 12, "v": true}}
{"t": "screen_none"}
```

- A **batch** is one or more `screen` frames. The last one has `cur`; the viewer draws then, never
  before. A batch is a snapshot or an update.
- A **snapshot** starts with `snap`, `cols` and `rows`: start from blank cells of that size, then
  write the runs. The connector sends one at `screen_on`, when a new launcher connects, and when the
  size changes.
- An **update** has only the cells that changed since the last batch this viewer got. A batch may
  have no runs: then only the cursor moved.
- The frames of one batch come one after the other among the `screen` frames, but steps, questions and
  other frames may come between them.
- `screen_none`: no launcher is connected. Clear the screen. A later snapshot replaces it.
- `cur`: `x` and `y` from 0, inside the grid; `v` is false when the cursor is hidden.

A **run** is cells of one row, side by side, with one style and one width:

```json
{"y": 3, "x": 10, "w": 1, "fg": 196, "bg": 0, "b": true, "u": true, "r": true, "t": ["o", "k"]}
```

- `y` is the row and `x` the column of the first cell, from 0. `w` is the width of each cell: 1, or 2
  for a wide cell, which also covers the column to its right.
- `fg` and `bg` are colours 0 to 255 (the 256-colour palette); missing is the terminal's own colour.
  `b`, `u` and `r` are bold, underline and reverse; missing is false.
- `t` has the text of each cell: 1 to 64 cells. Each passed the cell character rule of § 7a.
- Writing over one half of a wide cell turns its other half into a blank cell.
- A blank cell is a space of width 1 with no colour, bold, underline or reverse.

The frames are JSON without HTML escapes: `<`, `>` and `&` go as they are. Each is at most 55,904
bytes (`MaxInner` less 4,096), so it always fits one inner frame. A viewer still checks each run
against the grid, and draws the text only as text in a cell: a viewer never sends it to its own
terminal as it came.

The connector keeps the latest screen in memory only. It is in no log, no report, no crossing log and
no file, and it never goes to the Agent Broker.

## 6. Questions

The harness can ask a person (`HARNESS.md` § Asking a person). A question is not a step: it is never
left out for a slow viewer, and somebody who comes later gets it too.

```json
{"t": "ask", "id": "<32 hex>", "task": "<task id>", "reason": "needs_answer", "text": "…",
 "choices": ["prod", "staging"], "ends_at": 1796372100}
{"t": "answer", "id": "<32 hex>", "choice": 1}
{"t": "answer", "id": "<32 hex>", "text": "the one in Oslo"}
{"t": "ask_over", "id": "<32 hex>", "state": "answered", "you": true}
{"t": "answer_refused", "id": "<32 hex>", "code": "not_allowed"}
```

- `ask` goes to every proven view: when the question opens. When one is open already, it comes after the
  steps that were there, at most 5 s after `open`. `choices` is missing when the person
  writes text. `ends_at` is when the wait ends without an answer. `reason` is one of the definition's `waiting_reasons`.
- `open` has one more key, `question`: the id of the open question, missing when there is none. So a
  viewer that resumes knows that the question it showed is over.
- `answer` has `choice` (from 0) for a question with choices, else `text`: 1 to 4,000 characters, not only
  spaces. The harness gets it without the white space around it. The first good answer wins.
- "Characters" are Unicode code points. The largest question (`HARNESS.md`) fits in one inner frame, with
  each character escaped too.
- `ask_over` goes to every view the `ask` went to. `state` is `answered`, `no_answer` (the time was over) or
  `ended` (the task or its run ended first). `you` is true for the view that answered.
- `answer_refused`: `not_allowed` (this view may not answer, see `can_answer` in `open`), `over` (the
  question is not open any more) or `bad_answer`. The view goes on.

**Who may answer.** Two must say yes, and `can_answer` in `open` is both: the data side, when the computer
was paired with `--can-answer`, and Stav, with the ticket. The connector checks its own list again for
each answer.

The question is written by the agent, which reads other people's text. A viewer shows it as such, never
as words of its own.

## 7. Limits

| What | Limit | Where |
|---|---|---|
| Views per agent that passed the passkey | 3; a new one from the same computer replaces the old | relay |
| Channels that have not passed it | 4 per person and agent, 8 per agent (over it: `no_answer`), 2 minutes each | relay |
| Connector → relay | 1 MiB a second, 4 MiB at once; the relay reads slower, it does not close | relay |
| Viewer → relay | 64 KiB a second, 256 KiB at once; over it: `protocol` | relay |
| Waiting bytes per viewer | 2 MiB; over it: `slow` | relay |
| Pairing tickets | 5 an hour per person | Stav's API |
| Watch tickets | 60 an hour per person | Stav's API |
| Paired computers | 10 per person and agent | Stav's API |
| Unread screen bytes per viewer | 256 KiB not yet counted by `screen_read`; over it the connector sends nothing more until it is | connector |
| Screen bytes per viewer | 32 KiB a second, and one snapshot a second | connector |
| Screen bytes per connection | 256 KiB a second for all its viewers together | connector |

**The screen within the limits.** At a screen limit the connector sends nothing more of the screen
and loses nothing that matters: when there is room again it sends one update against what that viewer
last got, so the changes in between come as one. It sends a snapshot instead when the launcher or the
size changed. A batch it started is finished from the screen it started from, never started again,
so a slow viewer still gets whole batches. The window is never passed: a screen frame goes only when
all of it fits in the 256 KiB. The rates are kept frame by frame: one frame may go over a rate,
then nothing more goes until it is back under, and a rate may save up one second of bytes. So over
T seconds a viewer can get 32 KiB × (T + 1) plus one frame. A viewer must not close for that. Steps, questions and every other
frame go before any screen frame, so the screen never holds them up. With the 1 MiB of unread steps, a viewer never has
more than about 1.3 MiB waiting at the relay, under its 2 MiB.

The connector holds the `/watch` connection open only while a computer is paired or a code is valid.
Nothing the harness can change opens or closes it.

When a channel opens, and then each 30 s, the relay asks Stav's API whether it may go on. After 2 minutes without an
answer it closes the channel with `ended`. It closes channels at once when Stav says that the agent,
the workspace or the paired computer was cut off.

When a channel ends the relay writes one log line: agent, workspace, kind, seconds, frames and bytes
each way, and one SHA-256 each way over the Noise messages in order.

## 7a. The launcher socket

`run-harness` (`HARNESS.md`) shows the harness's terminal to the connector over a Unix socket on the
same machine: `screen_socket` in the connector's settings, `--screen` for `run-harness`, the same
path in both. Only `run-harness` writes on it. **The connector writes nothing on the socket, ever**,
so a program on the socket cannot learn whether a person watches.

**The folder.** The socket's folder must exist, belong to the connector's user, and not be writable by
its group or by others. Every folder above it belongs to root or to that user and is writable only by
them, or has the sticky bit. Else the connector does not start, and says what to change.
`run-harness` checks the same before it connects, and checks that the process listening runs as the
folder's owner or as root.

- With the setgid bit on the folder (systemd: `/run/stav-agent-screen`, mode 2750, the connector's user,
  the harness's group), the socket is mode 0660.
- Without it (a Docker volume), the socket is mode 0666. The peer check below is then the gate.
- When the connector starts, it removes an old socket at the path. Anything else there is an error.

**Who may connect.** At once, before it reads a byte, the connector asks the system who connected
(`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). Only `harness_user` may. It takes a connection
only while a run is active.

**Frames.** Each frame is a 4-byte big-endian length, then that many bytes of JSON. The length is 1
to 49,148 (48 KiB less the 4 bytes). First, within 5 s:

```json
{"t": "hello", "p": 1, "run": "<STAV_RUN_ID>"}
```

- `p` is the socket's protocol, a whole number, not the version of the binary. The connector takes the ones it knows
  (1) and refuses a newer one. So an older launcher works with a newer connector.
- `run` must be the run the connector is running now.

Then batches, as in § 5 "The screen":

```json
{"t": "snap", "cols": 120, "rows": 40, "runs": [ … ], "cur": {"x": 0, "y": 0, "v": true}}
{"t": "upd", "runs": [ … ], "cur": {"x": 4, "y": 12, "v": true}}
```

- A `snap` starts from blank cells of its size: 20 to 200 columns, 5 to 60 rows. Another size than before
  is a new grid. An `upd` before the first `snap` closes the connection.
- A batch may span frames: a `snap` or `upd` without `cur` is continued by `upd` frames, and the
  batch ends at the frame that has `cur`. The connector shows the screen only then, never a batch
  half applied.
- `cur` must have `x` and `y`, whole numbers, and `v`, true or false. `x` and `y` are moved onto the
  grid.
- Runs are as in § 5: `y` and `x` on the grid, `w` 1 or 2, and the run must end on the row. `t` has 1 to
  64 strings. `fg` and `bg`, when there, are whole numbers 0 to 255: not a fraction, an exponent,
  null or text. `b`, `u` and `r`, when there, are true or false. A run or `cur` has no other keys.
- A key the connector does not know at the top of a frame is skipped. A `t` it does not know closes
  the connection. So does an object with more than 64 keys, a key twice in one object, or nesting
  deeper than 8.

**The cell character rule.** The connector checks every cell again, whatever the launcher did:

- A cell with any of these code points becomes spaces of its width, with its style: C0 (U+0000 to
  U+001F), DEL and C1 (U+007F to U+009F), U+061C, U+200E, U+200F, U+2028, U+2029, U+202A to U+202E
  and U+2066 to U+2069. So does a cell that is not valid UTF-8. ZWJ (U+200D) is allowed, so emoji
  sequences stay.
- A cell must be one grapheme cluster, at most 32 bytes and 8 code points. Else it becomes U+FFFD,
  with its width.
- An empty cell is a space.
- A wide cell in the last column would end past the grid: it becomes one space of width 1 with its
  style.

`screens` in `testdata/vectors/watch.json` has cases for each rule.

**Anything else closes the connection.** The task goes on, and the launcher connects again.

**Pace.** The connector reads at most 20 frames and 512 KiB in any second. Over that it waits before it
reads on; it never closes for it. `run-harness` keeps the same limits on its side. While a batch is
still being written it merges the next changes into one later update, so a slow connector gets fewer,
larger batches; a batch it took and could not write is followed by a snapshot.

**One connection per run.** A new connection that passes the checks replaces the one before. When the
run ends the connector closes the connection and forgets the screen. While no launcher is
connected, a viewer gets `screen_none`.

Log lines about the socket carry codes and counts only, never screen text.

## 8. Stav's API for the CLI

Only for a person signed in with the Stav CLI. All but `DELETE` answer 404 while the workspace has no
Sovereign Data Agents. `DELETE` always works, so a lost computer can be removed.

| | |
|---|---|
| `GET /api/agents/watchable` | `{"agents": [{"id", "team_id", "slug", "name", "online", "may_answer", "waiting"}]}`. `waiting` is the reason when a task of this person waits for a person and this person may answer, else null. It moves only at a task's release edges (`PROTOCOL.md`), up to 5 minutes late. Agents that wait come first |
| `POST /api/agents/{id}/pairing-ticket` | `{"ticket", "expires_in", "team_id", "user_id"}` |
| `POST /api/agents/{id}/devices` | `{"device_public_key": "<b64>", "name", "can_answer"}` → `{"id", "name", "can_answer", "paired_at"}`. The same key again by the same person gives the same row. A key that was removed is refused for good (`409 device_removed`) |
| `POST /api/agents/{id}/watch-ticket` | `{"device_id"}` → `{"ticket", "expires_in", "team_id", "user_id"}` |
| `DELETE /api/data-agents/{id}/devices/{device_id}` | removes one's own paired computer at Stav |

## 9. What this does not stop

A program that runs as the same user on the person's computer, such as a coding agent, may read the
stored sign-in and the pairing's key. Alone they open nothing: the connector sends nothing before
the passkey. With both, a program can see whether the connector is up at this moment. With the sign-in, it can
also remove the person's own paired computer at Stav, and the person must then pair again. It gets
everything when it can read the terminal or the memory of a
running `watch`; when it can read the code while the person pairs; when it makes the person type its own
number into the page; or when the passkey store answers without the person. So run `watch` and `pair` in a
terminal no coding agent can read, and use Touch ID, Windows Hello or a hardware key.

Stav's portal page is trusted at the moment a passkey is made or used. Stav alone cannot watch: it
has no paired computer's key.
