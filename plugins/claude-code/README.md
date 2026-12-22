# Ardur Claude Code Plugin

## Protect files while you work

Add a [Protect section](../../docs/reference/ardur-md-profile.md#protect)
to `ARDUR.md` and rerun setup. For example, `- Never change: .env, release/`
blocks recognized writes to that file and directory. Add `- Never read: .env`
to block direct reads too. Existing tool and budget limits
still apply. If you allow shell commands, tests and builds can execute
code beyond the hook's view. Package installs may execute third-party
code. They and Git fetches and pulls require review with Never read or
Never send data out, unless a rule already blocks the call.

A command like `make test` can run arbitrary steps. If other checks pass,
the pre-hook requests confirmation for uncertain calls by default. The host
may never show a prompt. Add `- If unsure: block` under `## Protect` to
deny these calls on every supported local adapter. Use this for unattended runs.

For a missing `permission_mode`, `default`, `plan` or `acceptEdits`, the
default is to request confirmation. A missing mode gives no assurance
that a person sees the request. The [hook contract](https://code.claude.com/docs/en/hooks#pretooluse-decision-control)
specifies a prompt for an explicit `ask` even though `acceptEdits` ordinarily
auto-approves edits and common file commands. Use `If unsure: block` for
headless runs. In `auto`, `dontAsk`, `bypassPermissions`
or an unrecognized mode, the hook denies uncertain calls. A request uses
one call of the budget and records `protect_ask` and `insufficient_evidence`
before any answer. See the [hook input reference](https://code.claude.com/docs/en/hooks#common-input-fields),
[permission modes](https://code.claude.com/docs/en/permission-modes)
and [limits](../../docs/known-limitations.md#protect-rules).

For a bound child agent, the hook denies uncertain Protect calls before
reserving a tool call. A declined prompt may produce no follow-up event
to release the reservation. The denial records `protect_ask_denied` and
leaves the child free to make its next permitted call.

## What it does

This plugin protects Claude Code at the local tool boundary. `PreToolUse` runs
before a Claude Code tool executes: the adapter loads the active Ardur profile,
maps the tool input to declared telemetry, evaluates the Mission Passport, and
emits a signed receipt. If Ardur denies the call, the hook returns Claude Code's
current `hookSpecificOutput.permissionDecision = "deny"` response.

For the one-screen source-checkout walkthrough, including the no-key evidence
harness and live-Claude demo path, start with
[`docs/guides/claude-code-mvp-quickstart.md`](../../docs/guides/claude-code-mvp-quickstart.md).

On permit, Ardur emits evidence only. It does not return
`permissionDecision=allow`, so Claude Code's normal permission prompts and user
approval flow remain in charge.

## Easiest Setup

Install Ardur with its Python dependencies, then create a plain Markdown
guardrail file:

```bash
cd <ardur-repo>
./scripts/setup-dev.sh --skip-go
source python/.venv/bin/activate
ardur profile init --template read-only --path ARDUR.md
```

`setup-dev.sh` defaults to `python3.13` and creates `python/.venv`. For a manual
install instead, use Python 3.10 or newer (`python/pyproject.toml` enforces this),
run `python -m pip install --upgrade pip` first, then
`python -m pip install -e python/`; macOS system Python 3.9 and its bundled pip
are too old for the PEP 660 editable install.

To see the conservative personal flow before configuring Claude Code, run:

```bash
ardur personal-firewall demo
```

Open `ARDUR.md` in any text editor:

```markdown
# Ardur Guardrails
Mode: read only
Mission: Review this project without changing files or running commands.
Protect folder: .
Max tool calls: 100
Duration: 1d

## Allow
- Read files
- Search files

## Block
- Run shell commands
- Edit files
- Write files
```

Turn protection on:

```bash
ardur protect claude-code --profile ARDUR.md
```

Start Claude Code with the exact command printed by Ardur. It includes
`VIBAP_HOME=...` so the hook can find the active passport and the Python
environment where Ardur is installed. It will look like:

```bash
VIBAP_HOME=/path/to/.vibap claude --plugin-dir /path/to/plugins/claude-code
```

Child delegation is disabled by default. To govern Claude Code child agents,
create a private operator registry:

```json
{
  "schema_version": "ardur.claude_code.child_policies.v1",
  "agent_types": {
    "Explore": {
      "child_agent_id": "claude-code:explore",
      "mission": "Read project evidence needed for the assigned question.",
      "allowed_tools": ["Glob", "Grep", "Read"],
      "resource_scope": ["/path/to/project", "/path/to/project/*"],
      "max_tool_calls": 20,
      "ttl_s": 900
    }
  }
}
```

Then validate and enable exactly one delegation level:

```bash
chmod 600 ./claude-code-child-policies.json
ardur protect claude-code \
  --scope /path/to/project \
  --child-policy-file ./claude-code-child-policies.json
```

The printed launch command includes `ARDUR_CC_CHILD_POLICY_FILE` with the
resolved registry path. Setup rejects symlinks, non-regular or group/world
accessible files, malformed/empty registries, nested `Agent`/`Task` authority,
wildcard child tool authority, parent/child budget conflicts, and profiles that
explicitly forbid `Agent`.
Do not place credentials, prompts, or user data in this registry.

## Low-latency PreToolUse path

`ardur protect claude-code` also tries to build a native PreToolUse daemon
client at `$VIBAP_HOME/claude-code-pre_tool_use` when a local C compiler is
available. The hook wrapper attempts the fast path first, then falls back to
Python handling when no daemon is listening, the native client is missing, or
the daemon response is invalid.

When `ARDUR_CC_CHILD_POLICY_FILE` is set, Ardur deliberately bypasses the
parent-only daemon and uses the binding-aware Python path for every pre-hook.
This avoids trading child reservation and `agent_id` enforcement for latency.

To use the daemon path, start the daemon from the same Python environment where
Ardur is installed before launching Claude Code:

```bash
VIBAP_HOME=/path/to/.vibap python -m vibap.claude_code_daemon
```

By default, the Unix socket lives at:

```text
$VIBAP_HOME/daemon/claude-code-hook-daemon.sock
```

The daemon creates the `daemon/` directory as `0700` and the socket as `0600`.
If the socket path already contains a non-socket file, Ardur fails closed rather
than deleting it.

Operational toggles:

- `ARDUR_CC_HOOK_DAEMON=0` disables daemon-first dispatch.
- `ARDUR_CC_HOOK_DAEMON_SOCKET=/path/to/socket` uses a custom socket path.
- `ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS=5` changes the daemon client timeout.
- `ARDUR_CC_HOOK_STRICT_NATIVE=1` forces the wrapper to use only the native
  client when benchmarking or diagnosing the fast path; do not use it if you
  want Python fallback behavior.

Configured latency targets (not measured release results):

- **In-process compute** (passport validation + scope check + receipt emit,
  no IPC): p95 target **<10ms**. Gated by `test_claude_code_daemon_hot_path_latency_target`.
- **Full native daemon-client path** (native binary exec + Unix-socket
  send/recv + response parse): p95 target **<20ms**; no observed platform timing is claimed here. Gated by `test_claude_code_native_daemon_client_latency_target`.
- **Shell wrapper path**: latency recorded as telemetry only. `/bin/bash`
  startup and workstation scheduler tails can dominate p95 even when the
  native hot path is fast; enforcing a gate here would measure shell overhead,
  not Ardur overhead.

## Built-In Options

- `ardur profile init --template personal-firewall`: workspace-scoped reads
  and edits, no shell or network tools, and a signed 40-action session cap.
  Its defense-in-depth rule checks new text for private-key headers, token
  shapes and secret-like assignments. It skips old edit text. Examples may
  trigger it and real credentials can pass. Replace the old template forbid
  rules and rerun setup to update an existing profile.
- `ardur profile init --template read-only`: safest first run. Allows reading
  and searching only.
- `ardur profile init --template safe-coding`: allows local file edits inside
  the selected folder, but blocks shell commands.
- `ardur protect claude-code --scope . --mode read-only`: same behavior without
  a Markdown profile.
- `ardur protect claude-code --scope . --mode safe-coding`: flag-based setup
  for technical users.
- `ardur protect claude-code --scope . --mode personal-firewall`: the same
  native capability defaults without a Markdown profile; use the profile when
  you also want its secret-like content rule.

The action cap is enforced in governed tool calls. Ardur does not infer a
dollar cost when Claude Code supplies no trusted signed billing telemetry.

Advanced users can still use `ardur issue`, `ARDUR_MISSION_PASSPORT`,
`ARDUR_CC_HOOK_DIR`, and custom Mission Passport fields directly. The Markdown
profile is a friendly layer over the same capabilities, not a replacement.

## What happens when a tool is called

1. `PreToolUse` fires.
2. Ardur maps the Claude Code tool input into declared telemetry.
3. Ardur checks the active Mission Passport: allowed tools, forbidden tools,
   resource scope, cwd, and relevant policy backends. Absolute local scope
   paths are canonicalized so an in-scope symlink that resolves outside is
   denied. This pre-dispatch check cannot distinguish hard-link aliases or
   prevent path replacement before the tool's later filesystem operation.
4. If permitted, Ardur appends a compliant receipt and lets Claude Code continue
   its normal permission flow.
5. If denied, Ardur appends a violation receipt and returns
   `hookSpecificOutput.permissionDecision = "deny"`.
6. `PostToolUse` records the SHA-256 digest of permitted tool responses as a
   chained evidence receipt.
7. For a configured `Agent` call, the blockable pre-hook reserves a strictly
   narrower child grant before dispatch. Unknown agent types, insufficient
   parent budget, missing operation ids, and attenuation failures are denied.
8. `SubagentStart` binds Claude's `agent_id` to one pending opaque reservation.
   Because Claude does not provide the originating `tool_use_id` to this hook,
   concurrent children of the same type are interchangeable only when their
   normalized policies are identical. Any policy ambiguity, missing agent id,
   stop-before-start sequence, or state uncertainty quarantines authority.
9. Bound child `PreToolUse` calls are evaluated against the child grant; there
   is no fallback to the parent passport. `PostToolUse` settles the exact
   operation once. `PostToolUseFailure` hashes the failure evidence and
   quarantines the child so an uncertain effect cannot be replayed.
10. `SubagentStop` closes the exact bound handle and records a signed lifecycle
    receipt. Reports attribute tools to a child only through the opaque
    `agent_id` binding; otherwise they honestly report trace-only coverage.

The durable binding registry stores opaque handles, hashes, policy
fingerprints, states, and expiry timestamps only. It never uses prompt text,
model output, platform event timestamps, transcript paths, or transcript
contents as child identity. Agent dispatch receipt telemetry records only the
agent type and argument hash, never prompt or description text. Private
adapter/proxy state is kept under the trace's mode-0700
`.child-authority/` directory; binding files use mode 0600. Recovery after a
hook-process restart preserves pending/bound/closed/quarantined/expired state
and fails closed on uncertain operations.

The platform contract behind this design is documented by Anthropic's primary
references: [Hooks reference](https://code.claude.com/docs/en/hooks) and
[Subagents](https://code.claude.com/docs/en/sub-agents). `PreToolUse` can block;
`SubagentStart`, `SubagentStop`, and post hooks are evidence/reconciliation
points after the relevant platform event.

## Which inputs count as resources

For absolute POSIX project roots, native scope checks use the original
tool inputs. The receipt and other policies still get the complete mapped
arguments. In particular, `path:pattern` and `notebook_path#cell_id` remain
display targets. Readers and runtime evidence correlation use the same
strings as before.

| Built-in | Target | Data or controls | Unknown or conservatively scanned |
| --- | --- | --- | --- |
| Read | file_path | offset, limit, pages | other fields |
| Write | file_path | content | other fields |
| Edit | file_path | old_string, new_string, replace_all | other fields |
| NotebookEdit | notebook_path | new_source, cell_id, cell_type, edit_mode | other fields |
| Grep | path or working directory, glob filter prefix | pattern, output_mode, -i, -n, -A, -B, -C, context, multiline, type, offset, head_limit | other fields |
| Glob | path or working directory, pattern prefix | wildcard suffix | other fields |
| Bash | command operands | literal echo or printf output, timeout, run_in_background | description, other command forms and options |
| WebFetch | url | offset | prompt and other fields |
| WebSearch | query, allowed_domains, blocked_domains | mode | other fields |
| Task, Agent | subagent_type, agent_type or type | model, run_in_background | prompt, description, name, resume, team_name, mode, isolation and other fields |
| MCP and unmapped tools | uri or name when present, resource-shaped arguments including url | none assumed | every argument |

For recognised forms the generic scan skips the generated display `target`,
Write `content`, Edit `old_string` and `new_string`, NotebookEdit `new_source`,
Grep `pattern` and literal `echo` or `printf` output. Glob `pattern` and Grep
`glob` skip that scan only after their own selector check. Payload exemptions
apply only to strings. Controls, caller-supplied `target` and unknown fields
still go through the scan, including nested values. Web and delegation tools
retain their existing checks.

Relative paths start at the reported working directory, or the signed
directory if omitted. With a restricted scope, a search without a path
requires a verifiable, in-scope directory. The hook trims path and selector
edges using JavaScript trim rules and preserves the working directory.
Leading `~`, `~/`, `~user/`, `$HOME` and `${HOME}` can expand. Unknown account
names stay relative. A resolved home path outside the grant is denied.
Names such as `app/[slug]/page.tsx` and `routes/$slug.tsx` stay literal. The hook accepts links to in-project
targets. A parent step such as `sub/../notes.txt` needs an existing directory
`sub` and agreement between the lexical and physical destinations.

Glob and Grep selector checks are **best effort**. They check the fixed
prefix and matching directory steps. Listing a final link name does not
read its target. Recursive filters can miss linked trees. An incomplete
walk or multiply linked file keeps the original scan.
See [local hook limits](../../docs/known-limitations.md#local-hook-resource-checks).

Recognised forms include a single `cat` or `head` operand, optionally after
one successful `cd`. For example, `cd sub && cat ../notes.txt` requires a
reported working directory, an existing unaliased directory and no inherited
CDPATH. The shell scan checks unquoted `~` and `~user` and unquoted or
double-quoted `$HOME` and `${HOME}`, with or without a path suffix.
Simple `echo` and `printf` output is allowed. Assignment words such as
`dd if=~/x` can be missed. The hook never executes a command to infer its effects.

## Where receipts live

Receipts are written to:

```text
$ARDUR_CC_HOOK_DIR/<trace_id>/receipts.jsonl
```

When `ARDUR_CC_HOOK_DIR` is not set, receipts go under the Ardur home at
`<Ardur home>/claude-code-hook/<trace_id>/receipts.jsonl`. The Ardur home is
`VIBAP_HOME` if set, then `ARDUR_HOME` if set, then an existing `.vibap` folder
in the current directory, then `~/.vibap`. `ardur protect claude-code` uses the
home given by `--home`, `VIBAP_HOME` or `ARDUR_HOME` if one is set, and otherwise
creates the project's `.vibap`. It prints a launch command that sets `VIBAP_HOME`
to that home, so with no override a protected project's receipts are under
`<project>/.vibap/claude-code-hook/`.

Subagent lifecycle observations for the same trace are also written to:

```text
$ARDUR_CC_HOOK_DIR/<trace_id>/subagents.jsonl
```

## Verify a receipt chain

The launch command sets `VIBAP_HOME` only for Claude Code. In the shell where
you verify, set it to the same home first:

```bash
export VIBAP_HOME=/path/to/.vibap
ardur verify --chain-only \
  --receipt-public-key "$VIBAP_HOME/keys/passport_public.pem" \
  "$VIBAP_HOME/claude-code-hook/<trace_id>/receipts.jsonl"
```

## Boundaries

This plugin captures at the **tool-call boundary**. For each Claude Code tool
call that reaches the installed hook (`Read`, `Edit`, `Write`, `Bash`,
`WebFetch`, `WebSearch`, `Agent`, MCP tools), Ardur signs and chains a receipt
of its decision before the call runs, when the receipt can be created. If that
receipt cannot be created or appended, for example because the signing key is
missing or the journal is unavailable, invalid or full, the call is denied and
that denial can leave no receipt.

After a permitted call finishes, Ardur adds a second receipt with a digest of
the result. Claude Code does not let a post-call hook block, so if that second
receipt cannot be written, the call has already run and its post-call receipt
is missing.

What is **not** captured today:

- **Side effects of shell commands.** A `Bash("rm foo")` is recorded as the
  command string; the actual `unlink` syscall is invisible.
- **Subprocess trees** spawned by a tool call (e.g. by `Bash("./run.sh")`).
- **Network connections** initiated by tool-spawned processes.
- **Filesystem changes** outside the typed file tools.
- **Provider-side reasoning, hidden state, server-side tool calls** — out
  of scope by definition for any local tool.

These effects are outside this plugin. On Linux, the separate kernel lane and
`ardur run`, both Preview, observe or enforce some of them; see the
[support levels](../../docs/support-levels.md). See
[`docs/coverage-map.md`](../../docs/coverage-map.md) for the full per-tool audit.

Other notes:

- Ardur is not a sandbox. Use it with Claude Code's normal permissions and OS
  filesystem controls.
- Codex and Claude Desktop are not first-class in this RC. They remain separate
  next-cycle integrations.

## Troubleshooting

**"ardur: no active mission passport found"**

Run:

```bash
ardur protect claude-code --profile ARDUR.md
```

**Plugin validation fails**

Run:

```bash
claude plugin validate plugins/claude-code
```

The plugin should contain `.claude-plugin/plugin.json` and `hooks/hooks.json`.

**Receipts are not appearing**

Confirm `python3` is on PATH for Claude Code and that
the `claude-code-hook` folder under your Ardur home (see
[Where receipts live](#where-receipts-live)) is writable.
