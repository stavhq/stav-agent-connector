# Stav Agent Connector

The Agent Connector runs next to a Sovereign Data Agent, on the customer's side. It connects out
to Stav's broker, and it makes sure that no frame it sends there carries text: only numbers,
booleans, fixed ids and values from closed lists. A coding agent can give the data agent a task and
get a small, counted answer back, but it never sees the data.

**Model calls are something else.** When your harness calls a model through the connector, the whole
request goes to the Stav gateway (`gateway_url`) and on to the Inference Provider of that model. It
holds what the harness wrote in it, and that can be your data.

**A paired computer is something else too.** You can let a person watch the agent live from their own
computer (§ Let a person watch). What they see can hold your data. It is encrypted from this machine
to that computer, so Stav carries it and cannot read it, and nothing of it goes to the broker or to a
coding agent. Without a paired computer and without a pairing code, that connection does not exist.

The contract between the connector and Stav is [`PROTOCOL.md`](PROTOCOL.md). If the code and that
file disagree, the code is wrong. How the connector talks to your agent program, the **harness**, is
in [`HARNESS.md`](HARNESS.md). How a paired computer watches the agent is in [`WATCH.md`](WATCH.md).

## Status

**The connector enrols, connects and runs tasks, and a person can watch them.** Without `harness_url` it only connects, and
a task fails at once with `agent_unreachable`.

Releases are at <https://github.com/stavhq/stav-agent-connector/releases>: one `.tar.gz` for Linux
x86 (`linux_amd64`), Linux ARM (`linux_arm64`) and macOS ARM (`darwin_arm64`), and `checksums.txt`.
Check a download before you use it:

```bash
V=0.4.0
curl -fsSLO "https://github.com/stavhq/stav-agent-connector/releases/download/v$V/stav-agent-connector_${V}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/stavhq/stav-agent-connector/releases/download/v$V/checksums.txt"
sha256sum -c --ignore-missing checksums.txt    # must print: ... OK
tar -xzf "stav-agent-connector_${V}_linux_amd64.tar.gz" stav-agent-connector
./stav-agent-connector version                  # prints the version
```

The image is `ghcr.io/stavhq/stav-agent-connector:<version>`, for Linux x86 and ARM (§ In a container).
Building from this source works too (§ Install on Linux with systemd).

**The macOS file is not signed by Apple.** Download it with `curl`, as above: a browser marks the
file, and macOS then refuses to open it. Use macOS for tries only.

What works today:

- `enrol`, `run`, `probe`, `pair`, `devices`, `crossings compare`, `runner`, `run-harness`, `ask` and
  `version`;
- the connection to Stav: handshake, hello or stop, keep-alive, reconnect with jitter;
- the setup checks before the agent goes online;
- tasks, one at a time: the checks on the task, the harness's run and one repair run, the checks on
  the answer, the budget, the result;
- the model proxy, so the harness never holds the Stav key. It signs every model call, and the Stav
  gateway takes the agent's key only with that signature and while the task runs;
- the contract both sides share: the protocol, definition 1, the bit counts, the signature checks
  and their test vectors;
- paired computers: a person watches the running task from their own computer, and answers the agent's
  questions when the computer was paired for it;
- the signed lists: the agent is online only while Stav's signed definition is valid (§ The signed
  lists);
- `crossings compare`: checks this machine's crossing log against Stav's own (§ Compare with Stav's
  log). From version 0.3.0.

## Install on Linux with systemd

The connector and the harness (your agent program) must run as **two different OS users**. The
harness's user must not be able to read the connector's files.

1. Install the program and the units. The program comes from a release (§ Status) or from this
   source; the units are in this source either way:

   ```bash
   CGO_ENABLED=0 go build -trimpath -o stav-agent-connector ./cmd/stav-agent-connector   # or the release's file
   sudo install -m 0755 stav-agent-connector /usr/bin/
   sudo install -m 0644 packaging/systemd/*.service packaging/systemd/*.timer /etc/systemd/system/
   sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin stav-agent-connector
   sudo install -d -m 0700 -o stav-agent-connector -g stav-agent-connector /var/lib/stav-agent-connector
   sudo install -d -m 0755 /etc/stav-agent-connector
   sudo install -m 0644 packaging/config.example.json /etc/stav-agent-connector/config.json
   sudo systemctl daemon-reload
   ```

2. Edit `/etc/stav-agent-connector/config.json` (§ Settings). It holds no secrets. If you set
   `postgres_dsn_env`, put that variable in `/etc/stav-agent-connector/probe.env` (owned by root,
   mode 0600).

3. Run the setup checks as the harness's user, here `data-agent`, and keep them running:

   ```bash
   sudo systemctl start stav-agent-connector-probe@data-agent.service
   sudo journalctl -u stav-agent-connector-probe@data-agent.service -n 30
   sudo systemctl enable --now stav-agent-connector-probe@data-agent.timer
   ```

   Give the probe unit the same network limits as your harness, or the result says nothing.

4. Enrol with the token Stav gave you. It works once, for one hour. `enrol` asks for it; paste it and
   press Enter. It is not shown:

   ```bash
   sudo -u stav-agent-connector stav-agent-connector enrol
   ```

   Then start the connector:

   ```bash
   sudo systemctl enable --now stav-agent-connector
   ```

   A script puts the token in the environment variable `STAV_AGENT_TOKEN` and lets sudo pass it on:

   ```bash
   sudo --preserve-env=STAV_AGENT_TOKEN -u stav-agent-connector stav-agent-connector enrol
   ```

   `enrol` then asks nothing. Unset the variable afterwards.

   Do § Set up the harness first, or take `harness_url` and `harness_token_file` out of the
   settings: the agent does not go online before the harness answers.

   `enrol` checks the setup first. If a check fails it does not use the token.

## Set up the harness

[`HARNESS.md`](HARNESS.md) is the contract. Your agent program needs a small HTTP service beside it,
the runner. Use the one in the box, or write your own.

1. Make the shared token. Both users read it, nobody else, and neither can change it:

   ```bash
   sudo groupadd --system stav-runner
   sudo usermod -aG stav-runner stav-agent-connector
   sudo usermod -aG stav-runner data-agent
   sudo install -d -m 0755 /etc/stav-runner
   sudo install -m 0640 -o root -g stav-runner /dev/null /etc/stav-runner/token
   openssl rand -hex 32 | sudo tee /etc/stav-runner/token > /dev/null
   ```

2. List the harness's tools in `/etc/stav-runner/tools.json`, in the form of `GET /v1/tools`. Keep
   the file owned by root: the connector believes it, so a harness that can change it can hide a
   tool.

3. Put your harness's command in the runner unit and start it. The command reads the prompt on its
   standard input and writes its answer to its standard output. A harness with its own terminal
   screen runs under `run-harness` instead (`HARNESS.md` § A harness with a screen):

   ```bash
   sudo systemctl edit stav-agent-connector-runner@data-agent.service   # the unit file shows what to write
   sudo systemctl enable --now stav-agent-connector-runner@data-agent.service
   ```

4. Point the harness's model settings at `STAV_BASE_URL` and `STAV_API_KEY` from its environment.
   The address ends in `/v1`. Some client libraries add `/v1` themselves (Anthropic's does): give
   those the address without it.

The connector's model proxy passes the calls on with the Stav key, counts them, and stops the task
when its budget is spent.

- **Limit the models on the agent's Stav key.** The proxy refuses tools the model provider runs, but
  a model with web search built in needs no tool to search. Leave such models out.
- **Image, document and file addresses are refused** in a model call, because the provider would
  fetch them. Send the content itself.
- **Keep the machine's clock right.** The gateway refuses a model call whose time is more than 5 minutes
  from its own, and the task fails.
- **Every answer must have a cost.** An answer without one, or one that was cut off, stops the task.
- **Give `tool_calls` and `sub_agents` counts** through `STAV_COUNTS_FILE`, or those two limits do
  nothing.
- **The proxy never listens on every address.** When the harness runs in another container, use one
  shared network namespace, or give the connector a fixed private address and set
  `model_proxy_listen` to it.
- **On Linux** the runner also ends processes that left their session. On macOS it cannot find
  those, so use macOS for tries only.

## Let a person watch

`pair` makes a code for one computer. Run it as the connector's own user, while the connector runs:

```bash
sudo -u stav-agent-connector stav-agent-connector pair
```

In a container:

```bash
docker exec -it <name> /usr/bin/stav-agent-connector pair
```

1. The command shows a code. It works once, for 10 minutes. Whoever has it can pair a computer, so
   give it only to the person, and never where a coding agent can read it.
2. On their own computer the person runs `stav agent pair <agent>`, types the code and makes a
   passkey. The command here then shows the name of the paired computer and ends. Ctrl-C ends the
   code.
3. The person runs `stav agent watch <agent>`, and uses the passkey each time.

- **The person also needs the right at Stav.** The computer must be on this machine's list, and
  Stav must let the person in. Stav alone cannot add a computer.
- **`--can-answer`** lets the computer also answer the agent's questions (§ Let the agent ask). Without
  it the computer only watches.
- **`devices`** shows the paired computers: id, name, when, and if it may answer. The ids are this
  connector's own.
- **`devices remove <id>`** removes one. If it is watching, that ends within seconds.
- **A new enrolment removes them all.** At most 50 computers can be paired.
- If you start `run` with `--config` or `--state-dir`, give `pair` and `devices` the same.

What the person sees is what the harness sent to the model and got back, not a tool's raw output. A
view ends 8 hours after the passkey was used. `WATCH.md` § 9 says what this does not stop.

**The terminal screen.** A harness that runs under `run-harness` (`HARNESS.md` § A harness with a
screen) can also show its terminal screen to the person, view only. Set `screen_socket` and
`harness_asks_through_connector` (§ Settings), and give `run-harness` the same path with `--screen`.
The connector makes the socket when it starts, and does not start when it cannot.

- **systemd:** install `packaging/systemd/stav-agent-screen.conf` as
  `/etc/tmpfiles.d/stav-agent-screen.conf`, put the harness's group in it, and run
  `sudo systemd-tmpfiles --create stav-agent-screen.conf`. It makes `/run/stav-agent-screen`, mode
  2750, owned by the connector's user and the harness's group. Use
  `unix:///run/stav-agent-screen/screen.sock`.
- **Docker:** mount one named volume at `/run/stav-agent-screen` in the connector's container and in the
  runner's. The image makes that directory 0711 for uid 65532, and a new volume takes it from the
  image that mounts it first, so start the connector first, or give the new volume owner 65532 and
  mode 0711 yourself before either container starts. Use the same path as above. The connector
  checks the user of every connection, so only `harness_user` gets in.

In `stav agent watch` (Stav CLI 0.1.13 or later), **Tab** switches between the steps and the screen,
and the arrow keys and Page Up / Page Down move a screen larger than the terminal. A question always
switches back to the steps. Before you go back to version 0.3.0, remove `screen_socket` and
`harness_asks_through_connector` from the settings, and start the harness without `run-harness`:
0.3.0 refuses settings it does not know and has no `run-harness`.

## Let the agent ask

Pair at least one computer with `pair --can-answer`. The connector then tells the model how to ask, and
the harness runs this, as its own user, with the settings of its model calls in the environment:

```bash
stav-agent-connector ask --reason needs_answer --choice prod --choice staging "Which database do you mean?"
```

It waits, and prints the answer. Put the program where the harness can run it. A harness that cannot run
commands makes the HTTP call itself ([`HARNESS.md`](HARNESS.md) § Asking a person). A task can ask twice
and wait 15 minutes in all. With no answer it ends. The question, the answer and who gave it go to the
paired computers and into the task's report here. Stav's broker and the coding agent only get the kind of
question and how long it waited. The harness writes the answer into its next model call, as it does with
everything else it reads.

**A "no" is an instruction to the model, not a lock.** The connector tells the model that a "no" wins over
the task and the form. It cannot check that the model obeys. What must never happen without a person, the
harness must not be able to do.

## A new Stav key

A person can rotate the agent's Stav key at Stav while the agent is online. You do nothing here: Stav
refuses the old key, the connector reconnects and gets the new one, and its log says `key_renewed`. The
paired computers, the spend cap and the amount already spent stay. A task that runs at that moment can
fail, because its model calls are refused. The connector must be version 0.2.0 or later.

Enrol again only when Stav gives you a new enrolment token. That makes a new credential and removes the
paired computers.

## After an upgrade

From a version without `pair`: run the setup checks once (§ Install on Linux with systemd, step 3). The
agent waits offline until then, because the older result does not cover the new key file.

## In a container

The image is `ghcr.io/stavhq/stav-agent-connector:<version>` (Linux x86 and ARM), or build the
`Dockerfile` with BuildKit (`docker buildx build`, the default in current Docker). It has no shell and holds only the program, at `/usr/bin/stav-agent-connector`; copy it
from there into the harness's image:

```dockerfile
FROM ghcr.io/stavhq/stav-agent-connector:0.4.0 AS connector
FROM <your harness image>
COPY --from=connector /usr/bin/stav-agent-connector /usr/bin/stav-agent-connector
```

It runs as uid 65532. Mount the settings file, the
state volume and the directory with the probe result. Give `harness_user` as a number, and a
different one from 65532. The probe runs in the harness's container with the same binary. Mount
the state volume there too, read-only, at the same path: the probe must be **refused** by the
file permissions, and a file that is not there proves nothing.

Enrol once, with the same mounts as the connector, before you start it. `enrol` asks for the token, so
the container needs a terminal (`-it`):

```bash
docker run -it --rm <the same mounts> <image> enrol
```

A script passes the token in with `-e STAV_AGENT_TOKEN` and leaves out `-it`.

**On macOS** the connector refuses to run as the harness's user.

## Settings

| Key | Holds |
|---|---|
| `access` | Required. The agent's access codes, from `access_codes` in `definitions/v1.json`. The codes of the harness's own tools are added to them. A tool the connector cannot place, or a forbidden one, keeps the agent off |
| `harness_user` | Required. The OS user, or numeric uid, the harness runs as |
| `probe_result_file` | Required. Where `probe` writes its result. Its directory belongs to the harness's user, and it is outside `state_dir` |
| `state_dir` | The connector's key and the agent's Stav key. Default `/var/lib/stav-agent-connector` |
| `egress_hosts` | More hosts for the probe to try: `host`, `port`, and `read_code` for your own copy of a place a coding agent can read (your GitLab, for example). Without `read_code` the host must be unreachable |
| `postgres_dsn_env` | The **name** of the environment variable that holds the harness's database DSN. Needed with any `postgres.*` or `sql.*` code |
| `code_index_file` | The code index file, if you have one (`PROTOCOL.md` § The code index). Leave out file paths and symbols that break its rules: one such name refuses the whole file |
| `harness_url` | Where the runner is: `http://ip:port` on this machine or a private network, or `unix:///path`. Without it the connector runs no tasks |
| `harness_token_file` | The file with the shared token. Required with an `http` address |
| `model_proxy_listen` | Where the model proxy listens: a loopback or private `ip:port`. Default `127.0.0.1:8700` |
| `model_proxy_url` | The proxy's address as the harness sees it, when that is another one |
| `gateway_url` | Where the signed lists are read and model calls go. Default `https://api.stav.ai` |
| `relay_url` | Default `wss://relay.stav.ai/agent`. It must end in `/agent`: paired computers use the same address with `/watch` |
| `portal_url` | Stav's portal, where a person makes and uses the passkey of a paired computer. Default `https://stav.ai`. Only a passkey from exactly this address is taken |
| `screen_socket` | `unix:///path` of the socket that `run-harness` sends the harness's terminal screen to, for people who watch (`WATCH.md` § 7a). Outside `state_dir`, and needs `harness_url`. Leave it out and nobody sees the screen |
| `harness_asks_through_connector` | Required as `true` with `screen_socket`: your promise that the harness asks every approval, sign-in, question and missing access through `stav-agent-connector ask`, never on its own screen (`HARNESS.md` § A harness with a screen). Without it `run` and `probe` refuse the settings with `harness_declaration_missing` |

`--config` or `STAV_AGENT_CONFIG` names another settings file, `--state-dir` or
`STAV_AGENT_STATE_DIR` another state directory, and `--relay` or `STAV_AGENT_RELAY_URL` another
relay.

## The setup checks

`probe` writes down facts. `run` reads them and decides. When there is no result, or it is older
than 24 hours, the agent stays offline until the next `probe` and then connects by itself. When
the result shows one of these, the agent stops with the reason `setup_check`:

- **Network:** the harness's user reached the open web, the Stav portal, or a place a coding agent
  can read (GitHub, Slack, Jira, …) whose read code is not in `access`.
- **Files:** the harness's user could open the connector's key files (`key.seed`, `stav.key`,
  `watch.key`), or they were not there.
- **PostgreSQL:** the login role, or a role it can switch to, is a superuser, is in
  `pg_read_server_files` or `pg_execute_server_program`, or may use `dblink`, `lo_import`,
  `lo_export`, a foreign-data wrapper or a foreign server.
- **MySQL:** there is no check for MySQL yet, so a `mysql.*` code keeps the agent offline.

A forbidden access code (`web.fetch`, `github.write`, …) also stops it, with the reason
`forbidden_access`. After either stop a person must turn the agent on again in Stav.

**What the checks cannot show.** The probe is run by the harness's own user, so it reports what
that user could do when it ran. It tells hosts apart, not reads from writes: that the harness's
credentials for GitHub or Slack only read is your promise, not something the connector checks.

## The signed lists

Stav signs the definition this connector was built with, and a list of withdrawn versions that is good
for 14 days. The connector reads both from `gateway_url`, so let this machine reach that address and
`relay_url`. It checks every signature itself, with the root key that is compiled into it.

- **No good list, or it ran out:** the agent waits offline and goes online by itself when there is a
  new one.
- **The definition was withdrawn:** the agent stops with the reason `trust`. Install a newer connector,
  then a person turns the agent on again in Stav.

## The files it writes

All in `state_dir`, mode 0600. The harness's user cannot read them. None of them is ever sent.

| File | Holds |
|---|---|
| `crossings.jsonl` | Every frame that crossed between Stav's broker and this machine after the handshake: the time, the direction, the size, the SHA-256 and the exact text. A line is written before its frame is sent. A new file each day, kept 90 days. Read this to check what went to the broker, and so to the coding agent; `crossings compare` checks it against Stav's own log. Model calls are not in it, and neither is what a paired computer sees |
| `reports/<task id>.json` | What the harness was told, everything it wrote, and what it asked a person with the answer, for a person here. **It can hold your data.** Kept 90 days |
| `outbox.json` | The frames of the last task. They are sent again after a reconnect or a restart |
| `signed.json` | The last good signed lists, and every version ever withdrawn. Do not delete it: the connector would forget a withdrawal |
| `watch.key` | The connector's key for paired computers. Made when the first computer connects |
| `devices.json` | The paired computers: name, person, public keys. If it cannot be read, nobody may watch |
| `pairing.json` | While a pairing code is valid: the key made from it, never the code |

The steps a paired computer sees are kept in memory only, and are gone when the next task starts.

The connector's own log holds ids, codes and counts, never a task's words or a field's value.
What your harness writes to its standard error goes to the runner unit's log as it is. It can hold your
data, so keep that log as safe as the data.

## Compare with Stav's log

Stav's broker keeps its own log of the same frames, by the same SHA-256. A person in the workspace
downloads it as CSV from the Messages tab in the Stav portal, one file per month. Then, as the
connector's own user:

```bash
stav-agent-connector crossings compare piece-1.csv piece-2.csv
```

It reads every `crossings*.jsonl`, the older days too, and leaves out a line still being written. It
only reads, so it runs while the service runs. It refuses a file for another agent, a file of another
format, files that leave a month out (download that month too, or compare each run of months on its
own), and files with no time in common with this machine's log.

Only the time both logs cover counts, less 5 minutes at each end, because the two clocks differ. It
lists each frame one side has and the other does not: time, direction, type and hash. A task Stav sent
while the agent was away and a row Stav could not hash are listed but not counted. The relay's last
word before it closes is not counted. The rules are in [`PROTOCOL.md`](PROTOCOL.md) § The crossing logs.

The log's lines do not name the agent. Give each new agent its own state directory: lines an
earlier agent left in the same directory would show as differences.

| Code | Means |
|---|---|
| 0 | No difference |
| 5 | A difference: read the list |
| 2 | The files are wrong: another agent, another format, a month left out, no time in common |
| 1 | A log could not be read |

## Exit codes of `run`

| Code | Means |
|---|---|
| 0 | Stopped by a signal |
| 1 | A local problem: settings, files, not enrolled |
| 2 | Wrong use |
| 3 | Stav refused the credential for good. It is not tried again. Enrol with a new token |
| 4 | Another connector runs with the same credential |

## Layout

```
PROTOCOL.md                 the contract
HARNESS.md                  how the harness is run
WATCH.md                    how a paired computer watches the agent
definitions/v1.json         definition version "1" (its id is the SHA-256 of these exact bytes)
definitions/embed.go        the definition files, embedded byte for byte
internal/strictjson         a JSON reader that refuses repeated keys and loose numbers
internal/definition         reads and checks a definition file
internal/bits               answer forms, form bits, outcome allowance, hello charge
internal/trust              signed envelopes: key list, revocation list, definition; root keys
internal/signed             reads, checks and keeps the signed lists while running
internal/testkeys           test keys from public seeds (tests only)
internal/vectorgen          makes testdata/vectors/*.json and runs them
internal/state              the state directory: keys and ids, modes 0700 and 0600
internal/config             the settings file
internal/probe              the setup checks
internal/frames             the frames sent and read
internal/link               the connection: handshake, close codes, keep-alive, reconnect
internal/backoff            the waits between connections
internal/watch              the second connection: pairing, the passkey check, live views
internal/watchwire          the pairing code, the encryption and the 5-byte head
internal/passkey            the checks on a passkey's answer
internal/feed               the running task's steps, in memory
internal/ask                the questions to a person, and the task's clock
internal/codeindex          the code index file
internal/template           the checks on a task
internal/answer             the checks on an answer's fields
internal/access             access codes from the harness's tool list
internal/harness            the client of the runner
internal/runner             the runner in the box
internal/launcher           run-harness: the harness on a terminal, and its screen to the socket
internal/screen             the launcher socket: the peer check, the cell rules, the latest screen
internal/peercred           who is on the other end of a Unix socket
internal/meter              the model proxy and a task's budget
internal/prompt             what the harness is told
internal/task               one task from its frame to its result, and the outbox
internal/crossinglog        crossings.jsonl, and the compare with Stav's export
internal/report             reports/
cmd/stav-agent-connector    the connector
cmd/stav-agent-sign         the signing tool
signed                      the signed key list and definitions, and the withdrawn versions
packaging                   systemd units and example settings
testdata/vectors            bits.json, frames.json, request.json, trust.json and watch.json, shared with the Stav side
```

## Tests

Go 1.27. Four direct dependencies, all only in the connector:
[`coder/websocket`](https://github.com/coder/websocket) for the connections,
[`jackc/pgx`](https://github.com/jackc/pgx) for the PostgreSQL role check,
[`flynn/noise`](https://github.com/flynn/noise) for the encryption to a paired computer and
[`golang.org/x/term`](https://pkg.go.dev/golang.org/x/term) to hide the enrolment token as it is typed.
The contract packages of `PROTOCOL.md` and the signing tool use the standard library only.

```bash
gofmt -l .                       # prints nothing
go vet ./...
go test ./... -race -count=1
```

`internal/crossinglog` tests the compare with lines from the real log writer and pieces written as
Stav exports them; `TestCrossingsCompare` runs the command on a state directory.

`TestEndToEnd` runs tasks through every part, with a shell script as the harness. It needs `curl`
and is skipped without it.

The vectors are generated, and every expected answer in the generator is worked out by hand
from `PROTOCOL.md`: generation fails if the code disagrees. A test fails if the committed files
differ from what the generator makes. After a deliberate change:

```bash
UPDATE_VECTORS=1 go test ./internal/vectorgen
```

In `trust.json` each envelope is a JSON string holding its exact bytes, so no reader has to
serialise it again.

### The release check

```bash
go test -tags release ./internal/trust
```

It fails while the compiled root key is a placeholder or a test key, or when a file in `signed/` is
not good under it.

## Signing

```bash
go build -o stav-agent-sign ./cmd/stav-agent-sign

stav-agent-sign keygen -out root.seed          # prints the public key only
stav-agent-sign sign-keylist    -key root.seed -in keylist.json -out keylist.env
stav-agent-sign sign-definition -key def.seed -key-id def-2026-12 -in definitions/v1.json -out v1.env
stav-agent-sign sign-revocation -key rev.seed -key-id rev-2026-12 -in revocation.json -out revocation.env
stav-agent-sign bundle          -root <root public key> -signed <folder> -key rev.seed -out bundle.json
stav-agent-sign newer           -root <root public key> -new bundle.json -published old.json
stav-agent-sign verify -root <root public key> -keylist keylist.env \
  -revocation revocation.env -definition v1.env -version 1
```

- A seed file holds a 32-byte Ed25519 seed in base64, written with mode 0600. The tool never
  overwrites a file and never prints a private key or a seed.
- A key list is always signed as key id `root`.
- `bundle` makes the one file a connector and Stav read (`PROTOCOL.md` § The bundle). It signs a new
  revocation list, valid 14 days, and puts it together with the signed files in a folder:
  `keylist.json`, `definition-<version>.json` and `withdrawn.json` (a list of version strings,
  `[]` when there is none). Its sequence number is the time in seconds. It checks the result as a
  connector would, and writes nothing when a check fails.
- The tool refuses to sign a payload the verifier would refuse.

## Keys

Real keys are never in this repository. The root key is kept offline; only its public half is
compiled into the connector. The test keys in the vectors and tests come from public seeds
(`SHA-256("stav-agent-test-key/" + label)`) and protect nothing.

## Releasing

For maintainers. The version is the one line `var version = "N.N.N"` in
`cmd/stav-agent-connector/main.go`; nothing sets it at build time (`version_test.go`). A release needs
a version that has no tag yet.

1. Run the source repository's mirror workflow, so this repository holds the commit to release.
2. Here, run **Actions → Release** on `main` with `dry_run` on. It runs the checks, builds the three
   files, `checksums.txt` and the image for both platforms, and publishes nothing. The files are in the
   run's artifact `release-files`.
3. Run it again with `dry_run` off. It pushes `ghcr.io/stavhq/stav-agent-connector:<version>`, then makes
   the tag `v<version>` and the release with the files. Nothing is published if a check fails.

After the first release, check that the image is public (the package's settings on GitHub).

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
