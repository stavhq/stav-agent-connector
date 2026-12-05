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

The connector holds the `/watch` connection open only while a computer is paired or a code is valid.
Nothing the harness can change opens or closes it.

When a channel opens, and then each 30 s, the relay asks Stav's API whether it may go on. After 2 minutes without an
answer it closes the channel with `ended`. It closes channels at once when Stav says that the agent,
the workspace or the paired computer was cut off.

When a channel ends the relay writes one log line: agent, workspace, kind, seconds, frames and bytes
each way, and one SHA-256 each way over the Noise messages in order.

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
