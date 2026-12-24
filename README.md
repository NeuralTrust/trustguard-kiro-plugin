# TrustGuard for Kiro

AI firewall for the [Kiro](https://kiro.dev) agent (AWS). Kiro agent hooks call
`trustguard-hook.sh`, which maps Kiro hook events to TrustGuard
`POST /v1/evaluate` and returns allow / deny / ask, or a masked tool input.

Same model as the [Cursor plugin](https://github.com/NeuralTrust/trustguard-cursor-plugin)
and the [Codex plugin](https://github.com/NeuralTrust/trustguard-codex-plugin):
one collector key, local hooks, no NeuralTrust account needed on the developer
machine. The runtime is a small bash + Python 3 (stdlib only) script; it needs
only `bash`, `curl` and `python3`, all present on a stock macOS.

## What it protects

| Kiro event | What is evaluated | TrustGuard protocol | Direction | Enforcement |
|---|---|---|---|---|
| `PreToolUse` (`execute_bash` / `execute_pwsh`) | the shell command | `all` | input | `block` → exit 2 (Kiro denies the call). `transform` → command rewritten via `updatedInput` with the masked value |
| `PreToolUse` (`fs_write`, `read_file`, MCP and other tools) | the tool arguments as an MCP `tools/call` | `mcp` | input | `block` → deny. `transform` → masked arguments via `updatedInput`. `ask` → Kiro approval prompt |
| `PostToolUse` | the tool output (incl. MCP results) | `mcp` result | output | `block` (e.g. indirect prompt injection) → the agent is told to treat the output as untrusted **and the session is tainted** |
| `UserPromptSubmit` | the prompt | `llm` | input | **observe + taint** (see Limitations). `block` taints the session; `transform` adds a "do not repeat sensitive values" note to the agent context |

**Session taint.** After a blocked prompt or a blocked tool output, every later
tool call in the same Kiro chat is denied locally, without calling the API.
Start a new chat to continue. Taint markers live in
`~/.trustguard/logs/kiro/taint/`.

**What the person and the model see.** The hook returns one text, and Kiro
decides where it shows it:

| TrustGuard answers | Text |
|---|---|
| `block` | `TrustGuard blocked this action: <reason>`, with the reason TrustGuard gives, or `TrustGuard blocked this action` when it gives none. On a tool output, `TrustGuard blocked this tool result: <reason>` and that the call was already made. On a prompt or a tool output, also that the session is tainted; later denied calls repeat the reason |
| `ask` (tool calls) | `TrustGuard needs your approval: <reason>`, or `A TrustGuard policy needs your approval to continue.` when it gives none |
| `transform` | That sensitive data was detected, and by which control or detector. Nothing on a tool output, unless `transform_action` is `deny` |
| `report` | Nothing |

The reason is `evidence.public_reason` of the first finding that decided and has one,
kept to one printable line of at most 1 KiB. A TrustGuard that does not
send that field yet gets the texts without a reason.

Requests carry `attributes.source.application = "kiro-plugin"`,
`attributes.collector.type = "ide"`, the tool name in `attributes.tool.name`
and the non-content hook fields in `attributes.kiro`. `consumer_id` and
`attributes.user.email` are only sent when set in config (Kiro does not expose
the account e-mail to hooks).

## Limitations

- **Prompts cannot be blocked.** Kiro ignores the exit code of
  `UserPromptSubmit` hooks today ([kirodotdev/Kiro#11050](https://github.com/kirodotdev/Kiro/issues/11050)),
  so a blocked prompt still reaches the model. The plugin compensates with
  session taint: no tool can run in that chat afterwards.
- **Hooks only run in a trusted workspace.** Hooks are per workspace
  (`<workspace>/.kiro/hooks/`); after installing, trust the workspace and run
  **Developer: Reload Window**.
- **Only agent actions are covered.** Commands you type in Kiro's terminal
  yourself do not go through hooks.
- A `PostToolUse` block cannot erase output the tool already produced; it
  warns the agent and taints the session.

## Install

### Local / BYO

```bash
git clone https://github.com/NeuralTrust/trustguard-kiro-plugin.git
cd trustguard-kiro-plugin
make setup-key                                   # data URL + hidden key prompt, writes ~/.trustguard/kiro.json (0600), self-test
make install-local WORKSPACE=/path/to/project    # runtime -> ~/.trustguard/kiro/, hooks -> <project>/.kiro/hooks/
```

Then open the project in Kiro, trust the workspace and run
**Developer: Reload Window**. The three hooks appear in the Kiro *Agent Hooks*
panel as `trustguard-prompt-submit`, `trustguard-pre-tool` and
`trustguard-post-tool`.

Repeat `make install-local WORKSPACE=…` for every project you want protected
(the runtime is shared). Without `make`: `scripts/setup-key.sh` and
`scripts/install.sh /path/to/project`.

### Enterprise (MDM)

1. Deploy `trustguard/trustguard-hook.sh` and `trustguard/trustguard_hook.py`
   to a fixed location (e.g. `~/.trustguard/kiro/`).
2. Drop a managed config with the org Kiro collector key:
   - macOS: `/Library/Application Support/TrustGuard/kiro.json`
   - Linux: `/etc/trustguard/kiro.json`
   - Windows: `%ProgramData%\TrustGuard\kiro.json`

   When the managed file has an `api_key` or a `broker` setting, its
   `data_url`, `api_key`, `fail_mode`, `broker` and `broker_endpoint` cannot
   be overridden by the user file or environment. On devices with the
   TrustSensor endpoint agent no key is needed (see below).
3. Ship the hook files (`scripts/install-hooks.py install …`) into the
   workspaces you manage.

## Configuration

`~/.trustguard/kiro.json` (path overridable with `TRUSTGUARD_KIRO_CONFIG`):

```json
{
  "data_url": "https://<trustguard-data-plane>",
  "api_key": "tgk_…",
  "fail_mode": "closed"
}
```

| Key | Default | Env override | Meaning |
|---|---|---|---|
| `data_url` | — | `TRUSTGUARD_DATA_URL` | TrustGuard data plane (serves `/v1/evaluate`). `base_url` is still read for older configs |
| `api_key` | — | `TRUSTGUARD_API_KEY` | Collector API key (`tgk_…`) |
| `fail_mode` | `open` | `TRUSTGUARD_FAIL_MODE` | `closed` denies every tool call when TrustGuard is unreachable, errors or the config is broken. `setup-key` writes `closed` |
| `transform_action` | `mask` | `TRUSTGUARD_TRANSFORM_ACTION` | On a DLP `transform`: `mask` runs the tool with the masked input, `ask` shows the masked input for approval, `deny` blocks |
| `timeout_ms` | `5000` | `TRUSTGUARD_TIMEOUT_MS` | Per-call timeout |
| `max_content_bytes` | `262144` | | Tool output sent to TrustGuard is clipped to this size |
| `consumer_id` | — | `TRUSTGUARD_CONSUMER_ID` | Sent as `consumer_id` only when set |
| `user_email` | — | | Sent as `attributes.user.email` only when set |
| `events` | all on | | Disable events, e.g. `{"PostToolUse": false}` |
| `skip_tools` | `[]` | | Tool names never sent to TrustGuard |
| `shell_tools` | `["execute_bash","execute_pwsh"]` | | Tools evaluated as shell commands |
| `debug` | `false` | `TRUSTGUARD_DEBUG=1` | Log every call, including the request payload |
| `broker` | `auto` | `TRUSTGUARD_BROKER` | `auto` evaluates through the TrustSensor endpoint agent where it serves the hook; `off` always uses `api_key` |
| `broker_endpoint` | the agent's | `TRUSTGUARD_BROKER_ENDPOINT` | The broker's socket (or pipe) path; for tests |

Precedence, as in the Codex plugin: env > user file > managed file > default
(managed `data_url` / `api_key` / `fail_mode` / `broker` / `broker_endpoint`
are locked).

## With the TrustSensor endpoint agent

Where the TrustSensor endpoint agent runs, the hook evaluates through its
local broker (`/var/run/trustsensor/broker.sock` on macOS,
`/run/trustsensor/broker.sock` on Linux, `\\.\pipe\TrustSensor.Broker` on
Windows) before anything else, as hook type `kiro`. The agent authenticates
the device to TrustGuard and states who ran the hook (the MDM email of the OS
account), so the device needs no `tgk_…` key and no `data_url`. The key is
never sent to the broker; the plugin log is the same as with the key, its
lines marked `"via": "broker"`.

| The broker | The hook |
|---|---|
| Serves the hook | Uses TrustGuard's answer exactly as from `/v1/evaluate`; a TrustGuard error applies `fail_mode` |
| Is absent, or answers `not_configured` | Evaluates with `api_key` as before; without one (or without `data_url`), as without a key |
| Answers `unavailable` | Applies `fail_mode` (it does not fall back to the key) |

The hook uses the socket only if root owns it and its directory; on Windows,
only a pipe the system owns. `"broker": "off"` (or `TRUSTGUARD_BROKER=off`)
always uses the key.

## Uninstall

```bash
make uninstall-local WORKSPACE=/path/to/project   # removes .kiro/hooks/trustguard-*.json
make uninstall-all   WORKSPACE=/path/to/project   # also removes ~/.trustguard/kiro/ and logs
```

Then **Developer: Reload Window** in Kiro. `~/.trustguard/kiro.json` is never
deleted automatically; remove it by hand if you no longer need the key.

## Troubleshooting

- **Plugin log:** `~/.trustguard/logs/kiro/calls.jsonl`. Quiet by default: only
  blocks, denials, taints and errors are written, without content. Set
  `"debug": true` to log every call with its request (this can contain the
  sensitive data TrustGuard is masking, so turn it off afterwards). The API key
  is never logged.
- **Kiro log** (shows whether hooks fired and what they returned):
  `~/Library/Application Support/Kiro/logs/<timestamp>/window*/exthost/kiro.kiroAgent/Kiro Logs.log`
- **Hooks don't fire:** the workspace is not trusted, or the window was not
  reloaded after install. Check that `.kiro/hooks/trustguard-*.json` exist and
  point at an existing `~/.trustguard/kiro/trustguard-hook.sh`.
- **Every tool is denied with "session is tainted":** expected after a block in
  that chat; open a new chat.
- **Every tool is denied with "fail_mode is closed":** TrustGuard is unreachable
  or the config is incomplete. Run `make setup-key` again to re-run the
  self-test.

## Repository layout

| Path | Role |
|---|---|
| [`trustguard/`](./trustguard/) | Hook runtime (`trustguard-hook.sh`, `trustguard_hook.py`) and the Kiro hook templates |
| [`scripts/`](./scripts/) | `install.sh`, `uninstall.sh`, `setup-key.sh`, `install-hooks.py` |
| [`tests/`](./tests/) | Offline test suite against a local TrustGuard mock and a TrustSensor broker mock |

```bash
make test            # offline tests (mock TrustGuard, no key needed)
make lint            # bash -n + py_compile
make install-local   # WORKSPACE=/path/to/project
```

## Verify

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"execute_bash","tool_input":{"command":"echo hi"},"session_id":"s1","cwd":"/tmp"}' \
  | bash ~/.trustguard/kiro/trustguard-hook.sh pre-tool; echo "exit=$?"
```

Exit 0 = allowed, exit 2 = denied (reason on stderr).

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).
