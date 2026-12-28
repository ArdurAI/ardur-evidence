# `ARDUR.md` Profile Format

The `ARDUR.md` profile is a plain-Markdown guardrail file that compiles into
the same Mission Passport the protocol path uses. It is the friendly layer
for non-technical users; nothing about a Markdown profile is missing from
the underlying capability set.

Source: [`python/vibap/ardur_profile.py`](../../python/vibap/ardur_profile.py).

## Why Markdown

Mission Passports carry strict, signed claims. Most local users are not
trying to author JWTs. The Markdown profile is a small, forgiving format
that compiles deterministically into a Mission Passport at
`ardur protect claude-code` time.

## Minimal Example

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

## Top-Level Keys

Each appears as a `Key: value` line at the top of the file. Keys are
case-insensitive and may contain spaces. Multiple aliases are accepted for
the same key.

| Key | Aliases | Compiles to | Notes |
|---|---|---|---|
| `Mode` | — | `mode` | Free-form label, e.g. `read only`, `safe coding` |
| `Mission` | — | `mission` | The mission text the agent is bound to |
| `Protect folder` | `Scope`, `Folder` | `scope` | Path the agent is allowed to operate inside |
| `Max tool calls` | — | `max_tool_calls` | Integer |
| `Duration` | `Duration seconds`, `Max duration seconds` | `max_duration_s` | Accepts `30s`, `5m`, `2h`, `1d`, or a bare integer (seconds) |
| `Allowed tools` | `Allow tools` | `allowed_tools` | Comma- or semicolon-separated tool names. Adds to the `## Allow` section |
| `Forbidden tools` | `Blocked tools`, `Block tools` | `forbidden_tools` | Comma- or semicolon-separated tool names |

## Sections

Sections start with a Markdown heading (`#`, `##`, `###`, etc.). The heading
text is normalised (lowercased, whitespace collapsed) and matched
case-insensitively. Bulleted list items (`-` or `*`) within a section
contribute to the corresponding allow/block list.
Except for the stricter `## Protect` rules below, a known section name works
at any heading level. An unknown heading starting with `##` or more hashes
ends the section.

Inside a section, a single `#` line with an unknown name is ambiguous.
If a list item in a list section or policy text in a Cedar section follows
before the next heading, setup stops and reports the first such `#` line
by number. Settings still apply and do not trigger this error. A document
title before the first section is fine. Use a one-line `<!-- comment -->`
for a note or a `## ` heading for a new section.

| Heading | Aliases | Adds entries to |
|---|---|---|
| `## Allow` | `Allowed`, `What AI can do`, `What the AI can do` | `allowed_tools` |
| `## Block` | `Blocked`, `What AI cannot do`, `What the AI cannot do` | `forbidden_tools` |
| `## Allowed tools` | `Advanced allowed tools` | `allowed_tools` (raw, no alias expansion) |
| `## Forbidden tools` | `Blocked tools`, `Advanced forbidden tools` | `forbidden_tools` (raw) |

Outside known sections, settings still apply and ordinary prose is ignored.

The parser ignores one-line HTML comments. A comment line starts with
`<!--` after at most three ASCII spaces and ends with `-->`. Only spaces
and tabs may follow the closing marker. A comment line containing `--!>`
is refused. The parser refuses a comment that spans lines and reports the
opening line number. It also refuses a line ending in `-->` without
`<!--` on that line, except inside a Cedar string or `//` comment.
A line cannot mix a setting and a comment. Only Cedar
policy text and forbid-rule items may contain `<!--` as ordinary text.
A forbid-rule item may contain `<!--` as text only when no comment ending
follows it on the same line; to match both markers, use two rules.

Inside Cedar policy text, a line that is a complete one-line comment is
skipped and an opener at the start of a line without a closer is refused,
like anywhere else. Other comment markers later in a line are kept as text.
Do not use HTML comments to disable part of a Cedar policy.

## Protect

Want to edit code but keep release files untouched? Add these lines to
your profile and run setup again to activate them.

```markdown
## Protect
- Never change: .env, release/
- Never read: private/
- Never delete files
- Never send data out
- Never publish
```

Copy the [complete example](../../examples/missions/ARDUR.md)
into your project to try it. Keep just the rules you need. Use one bullet
per rule and separate paths with commas. Unknown rules, missing paths and
paths outside the protected folder stop setup. Use the exact heading
`## Protect`. Inside that section, a line starting with `#` must be an exact
known section heading, such as `## Block`. Remove unused bullets.

- Paths start at **Protect folder**. An absolute path inside it works too.
  A folder covers its contents. Use `*` for part of a name, `?` for one
  character and `**` for any number of folders. For example,
  `Never change: **/*.lock` covers lock files at any depth.
- **Never change** blocks recognized writes, edits and replacements. Add
  **Never read** separately to block direct reads. Searching inside a
  private folder is blocked. A broad search can require confirmation.
  Bare `rg PATTERN` searches the current tree and asks if it could reach
  a Never read path. So does `grep -r PATTERN .`. Implicit recursive
  `grep -r PATTERN` can still be denied. Prefer `rg PATTERN src/` when
  only that folder is needed. Listing
  names alone does not establish that file contents were read.
- **Never delete files** blocks recognized deletions and asks about
  possible removals by `patch`, `git apply`, `git reset --hard`, `git stash pop`,
  merges and other working-tree rewrites.
- **Never send data out** blocks recognized shell transfers including
  `curl`, `wget`, `ssh`, `scp`, `sftp`, `nc`, `ncat`, `socat`, `telnet`, `ftp`,
  remote-style `rsync` operands and `git push`. It also checks explicit
  URLs on selected clients. It cannot see connections made inside scripts,
  tests, builds, plugins or other processes. See the
  [coverage list and limits](../known-limitations.md#protect-rules).
- **Never publish** covers common pushes, package releases and pull
  request merges.
- Rules can only restrict tools you already allow. A blocked shell stays
  blocked. If you allow it, familiar commands like `git status` and
  `pytest` can run. With **Never change**, broad rewrites like `git restore`,
  `git pull` and `patch` need review. A formatter like `black src/` can
  run when its operands are clear of restrictions. In recognized check
  modes, **Never change** checks explicit targets and outputs without
  treating every file under an input folder as a write. **Never read**
  can still require review when a search may include protected files.
  Prefer `git diff -- src/` over an unrestricted diff. See the
  [limits of project settings and working directory tracking](../known-limitations.md#protect-rules).
  With **Never read** or **Never send data out**, package installs,
  `git fetch` and `git pull` ask for review because they may contact
  remotes. Installation can run third-party code. Without either rule,
  other protections still apply, including checks for working-tree rewrites.

The optional bullet `- If unsure: block` denies uncertain calls on all
supported local adapters. Choose it for unattended work. The default,
`- If unsure: ask`, requests confirmation on the interactive pre-hook
when other checks pass. That includes unknown tools. A request does
not guarantee a human will see it, especially if the host omits
`permission_mode`. Missing mode, `default`, `plan` and `acceptEdits` use
`ask`. Claude Code's [permission modes](https://code.claude.com/docs/en/permission-modes)
describe automatic edits and common file commands as baseline approvals.
The [PreToolUse contract](https://code.claude.com/docs/en/hooks#pretooluse-decision-control)
specifies an explicit prompt for a hook's `ask`. The mode itself has no
documented override for that prompt. A [host or mod](https://code.claude.com/docs/en/permissions#precedence-among-rules-hooks-and-mods)
may still answer or skip it. Use `If unsure: block` for headless runs.
The hook denies uncertain calls in `auto`, `dontAsk`, `bypassPermissions` and
unrecognized modes. Other local adapters deny when they cannot ask.

For a bound child agent, the hook denies uncertain Protect calls before
reserving a tool call. A declined prompt may produce no follow-up event
to release the reservation. The denial records `protect_ask_denied` and
leaves the child free to make its next permitted call.

Setup adds the validated rules to the signed passport as `hook_protect`
for local pre-call hooks. The claim is absent without rules. The hook uses
the signed folder and rules until you run setup again. Other integrations
do not automatically enforce them.

### Listed MCP tools

An exact `mcp__server__tool` in `## Allowed tools` trusts that server and
tool name. With Protect enabled, the hook checks nested keys and values
that contain a slash, start with a dot or tilde, or name an existing entry.
In prose it checks individual path-like words and visible URLs.
Local read forms of `read`, `get`, `list`, `search` and `fetch` check Never
read. Other names, including `read_write_file`, also check Never change.
Never send data out blocks visible remote URLs. **Never send data out and
Never publish cannot be enforced on listed MCP tools** because Ardur
cannot see what the server does. Only list servers you trust.

## Friendly Tool Aliases

Items inside the `## Allow` and `## Block` sections are expanded through a
small alias table so non-technical users can write what they mean:

| Friendly phrase | Expands to |
|---|---|
| `Read files`, `Read` | `Read` |
| `Search files`, `Search` | `Glob`, `Grep` |
| `Edit files`, `Edit` | `Edit`, `MultiEdit` |
| `Write files`, `Write` | `Write` |
| `Run shell commands`, `Shell commands`, `Run commands`, `Bash` | `Bash` |

Items that don't match an alias pass through verbatim — so an advanced user
can still write `- WebFetch` and have it land as a Claude Code tool name in
the compiled Mission Passport.

The `## Allowed tools` and `## Forbidden tools` sections **do not** apply
alias expansion. Use them when you want exact tool names.

## Compilation Rules

`load_ardur_profile()` returns an `ArdurProfile` with these effective
values, which `ardur protect claude-code` then folds into the Mission
Passport:

- `mode`, `mission`, `scope`: trimmed strings, or `None` if absent.
- `allowed_tools`: deduped union of (alias-expanded `## Allow` items) ∪
  (`Allowed tools` key value) ∪ (`## Allowed tools` section items).
- `forbidden_tools`: same union for the block side.
- `max_tool_calls`: integer or `None`.
- `max_duration_s`: integer seconds. `30s`/`5m`/`2h`/`1d` shorthand is
  decoded against multipliers `{s:1, m:60, h:3600, d:86400}`.
  The profile's `Duration` sets the default passport lifetime. For a budget
  longer than 30 days, pass `--ttl-s` with a positive lifetime no greater
  than 2,592,000 seconds. A longer budget cannot extend passport expiry.

## Built-In Templates

`ardur profile init --template TEMPLATE` writes one of:

- `read-only` — allow Read + Search; block shell, edit, write. Default for
  new users.
- `safe-coding` — allow Read, Search, Edit, Write inside the protected
  folder; block shell commands.
- `personal-firewall` — allow Read, Search, Edit, Write; block shell commands
  and external network tools. Its `personal_secret_like_content` rule checks
  proposed text for private-key headers, token shapes and secret-like
  assignments. It skips replaced text and removed patch lines. This is
  defense in depth. Examples can trigger it and real credentials can pass.
  See [known limitations](../known-limitations.md). To update an existing
  profile, replace the old template forbid rules with
  `- personal_secret_like_content: forbid_when secret_like_content true`
  under `## Forbid Rules` and rerun setup. Keep any custom rules you need.

The old reader silently ignored section content below an unrecognized
`#` line. This included rules and Cedar policy uncommented as the old
`safe-coding` template instructed. A note above the bullets in Allow or
Block could leave the mode's default list in effect. If you created a
profile from the `safe-coding` template, re-run setup and follow the message.
The new template uses one-line HTML comments. Remove the markers around
the rule you want. The optional Cedar rule blocks the Write tool.

Template source is in
[`python/vibap/ardur_profile.py`](../../python/vibap/ardur_profile.py)
under `PROFILE_TEMPLATES`.

## Where the Compiled Passport Lives

After `ardur protect claude-code --profile ARDUR.md`:

- Before the launch command, setup shows the tools, rule counts, forbid rule
  IDs, Cedar policy presence and mission limits in `Loaded policy` (`loaded_policy` in JSON).
  Tool names in the summary replace control and quote characters with `?`
  and fit within 64 characters, including a final `…` when shortened.
  When Cedar is available, setup checks the syntax of any loaded policy.
  JSON includes `cedar_policy_checked` and, only when checked, `cedar_policy_parses`.
  If the engine is missing or a profile policy fails to parse, setup warns
  and still succeeds, but the hook denies every call under that policy.
  The summary omits conditions and policy text. The separate JSON `claims`
  object still includes the full policy details.
- The compiled Mission Passport is written to `<home>/active_mission.jwt`.
- The Claude Code plugin reads `VIBAP_HOME` from the launch environment to
  find the active passport.
- Receipts land under `$ARDUR_CC_HOOK_DIR/<trace_id>/receipts.jsonl`.
  Without that override, the hook uses the selected home (for example,
  when the user home is selected, receipts land at
  `~/.vibap/claude-code-hook/<trace_id>/receipts.jsonl`).

Protect uses `--home`, then `VIBAP_HOME`, then `ARDUR_HOME`, and otherwise
creates or reuses the project's `.vibap`. The launch command sets
`VIBAP_HOME` to that location. Other commands using the shared default
honor the same environment variables, reuse `$CWD/.vibap` only if it
already exists, and otherwise use `$HOME/.vibap`. An existing project
directory stays selected even if a write fails.

New signing keys report their path and public SPKI fingerprint on stderr.
Both doctor commands warn when multiple key directories exist. Compare
their fingerprints before selecting a home. Changing homes does not
migrate keys or receipts.

See [`../guides/ardur-personal-hub.md`](../guides/ardur-personal-hub.md) for
the end-to-end walkthrough and
[`../../plugins/claude-code/README.md`](../../plugins/claude-code/README.md)
for receipt verification.
