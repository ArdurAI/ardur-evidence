"""Optional local-hook restrictions. Only the signed profile supplies rules."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .ardur_profile import ProtectProfileError
from .hook_scope import (
    HookScope,
    OutsideScope,
    _REMOTE_URL,
    _local,
    _resolve,
    expand_path,
    listed_mcp,
    mcp_resources,
    path_input,
)
from .policy_backend import PolicyDecision

CHANGE = "Never change"
READ = "Never read"
DELETE = "Never delete files"
SEND = "Never send data out"
PUBLISH = "Never publish"
BLOCK_UNSURE = "If unsure: block"
_SEARCH_LIMIT = 4096
_WITH_ARGUMENT = {rule.casefold(): rule for rule in (CHANGE, READ, "If unsure")}
_STANDALONE = {rule.casefold(): rule for rule in (DELETE, SEND, PUBLISH)}


def protect_rule_name(item: str) -> str | None:
    """Recognize reserved bullet forms even before validating their arguments."""
    name, sep, _ = item.partition(":")
    return (_WITH_ARGUMENT if sep else _STANDALONE).get(name.strip().casefold())


def parse_rule(item: str | None) -> list[str]:
    rule = protect_rule_name(item or "")
    paths = (item or "").partition(":")[2]
    if rule == "If unsure":
        if paths.strip() in {"ask", "block"}:
            return [f"If unsure: {paths.strip()}"]
    elif rule in (CHANGE, READ):
        values = [p.strip() for p in paths.split(",")]
        if all(values):
            return [f"{rule}: {p}" for p in values]
    elif rule:
        return [rule]
    raise ProtectProfileError(
        "Invalid Protect rule. Use a listed bullet and supply any required paths."
    )


def _prefix(path: Path) -> Path:
    prefix = Path()
    for part in path.parts:
        if any(c in part for c in "*?[{"):
            break
        prefix /= part
    return prefix


def _relative(value: str, root: Path) -> Path:
    path = Path(expand_path(value, pattern=True))
    if (
        not value.isprintable()
        or "\\" in value
        or ".." in path.parts
        or "://" in value
        or "{" in value
        or "}" in value
        or value.count("[") != value.count("]")
    ):
        raise ValueError
    relative = (root / path).relative_to(root)
    _resolve(root / _prefix(relative)).relative_to(root)
    return relative


def compile_rules(items: list[str], root: Path) -> list[str]:
    """Bind absolute names to the selected scope before issuing the passport."""
    rules = []
    try:
        for item in items:
            for line in parse_rule(item):
                name, sep, value = line.partition(": ")
                if sep and name in (READ, CHANGE):
                    relative = _relative(value, root)
                    line = f"{name}: {relative}" + ("/" if value.endswith("/") else "")
                rules.append(line)
    except (OSError, OutsideScope, RuntimeError, ValueError) as exc:
        raise ProtectProfileError(
            "Protect paths must be valid and inside the protected folder"
        ) from exc
    if BLOCK_UNSURE in rules and "If unsure: ask" in rules:
        raise ProtectProfileError("Conflicting Protect settings for If unsure.")
    return list(dict.fromkeys(rules))


def _matches(value: str, pattern: str) -> bool:
    # Both normalization and case folding can change the number of
    # characters consumed by ? or a bracket expression.
    for name, glob in ((value, pattern), (value.casefold(), pattern.casefold())):
        if fnmatch.fnmatchcase(name, glob):
            return True
        for form in ("NFC", "NFD"):
            if fnmatch.fnmatchcase(
                unicodedata.normalize(form, name), unicodedata.normalize(form, glob)
            ):
                return True
    return False


def _overlap(pattern: Path, target: Path, *, descendants: bool) -> bool:
    """Match a path or its ancestors. For searches also detect possible children."""
    parts = pattern.parts
    states = {0}
    for segment in (*target.parts, None):
        for i in range(len(parts)):
            if i in states and parts[i] == "**":
                states.add(i + 1)
        if len(parts) in states:
            return True
        if segment is None:
            return descendants and bool(states)
        states = {
            i if parts[i] == "**" else i + 1
            for i in states
            if _matches(segment, parts[i])
        }
    return False


class Block(Exception):
    """Only safe, user-facing reasons belong here."""


@dataclass
class Rules:
    root: Path
    cwd: Path
    adapter: str
    lines: list[str]
    prompt: str = ""
    previous: Path | None = None

    def ask(self, reason: str = "") -> None:
        self.prompt = (
            self.prompt or reason or f"{self.lines[0]} — command effects unclear"
        )[:160]

    def forbid(self, rule: str) -> None:
        if rule in self.lines:
            raise Block(rule)

    def check(
        self,
        value: str,
        action: str,
        *,
        search: bool = False,
        leaf: str = "",
        implicit_tree: bool = False,
    ) -> Path:
        value = expand_path(path_input(value, self.adapter))
        target = self.cwd / value
        lexical = Path(os.path.normpath(target))
        physical = _resolve(target)
        for line in self.lines:
            name, _, pattern = line.partition(": ")
            if name != action:
                continue
            spec = Path(pattern)
            prefix = _prefix(spec)
            resolved = _resolve(self.root / prefix).relative_to(self.root)
            patterns = (spec, resolved / spec.relative_to(prefix))
            try:
                paths = (
                    lexical.relative_to(self.root),
                    physical.relative_to(self.root),
                )
                if any(
                    _overlap(p, t, descendants=False) for p in patterns for t in paths
                ):
                    raise Block(line)
                if search and any(
                    _overlap(p, t, descendants=True) for p in patterns for t in paths
                ):
                    # A positive filename filter can exclude a known file.
                    # A folder can always contain another matching name.
                    if (
                        leaf
                        and spec == prefix
                        and (self.root / spec).is_file()
                        and not any(_matches(p.name, leaf) for p in patterns)
                    ):
                        continue
                    if implicit_tree:
                        raise Block(f"{line} — recursive search defaults to this tree")
                    self.ask(f"{line} — search may include this path")
            except ValueError:
                raise Block(f"{line} — outside protected folder") from None
        # The scope projection can fall back to the generic scanner. Here
        # ambiguity (including a multiply linked inode) must always block.
        try:
            return _local(value, str(self.cwd), [str(self.root / "*")])
        except Exception as exc:
            rule = next(
                (s for s in self.lines if s.startswith(action + ":")), self.lines[0]
            )
            raise Block(f"{rule} — cannot verify path") from exc

    def _search_links(self, base: Path, action: str = READ) -> None:
        """A disjoint spelling alone cannot exclude aliases in the search tree."""
        rule = next((s for s in self.lines if s.startswith(action + ":")), None)
        if not rule or self.prompt or not base.is_dir():
            return
        try:
            self._walk_links(base, rule, action)
        except Block as exc:
            # A link below the root is only a possible target.
            self.ask(f"{exc} — search may follow this link")
        except (OSError, RuntimeError, ValueError, OutsideScope):
            self.ask(f"{rule} — cannot verify linked paths")

    def _walk_links(self, base: Path, rule: str, action: str) -> None:
        pending = [base]
        seen = set()
        remaining = _SEARCH_LIMIT
        while pending and not self.prompt:
            directory = pending.pop()
            info = directory.stat()
            identity = info.st_dev, info.st_ino
            if identity in seen:
                continue
            seen.add(identity)
            with os.scandir(directory) as entries:
                for entry in entries:
                    if remaining == 0:
                        self.ask(f"{rule} — search exceeds {_SEARCH_LIMIT:,} entries")
                        return
                    remaining -= 1
                    path = Path(entry.path)
                    if entry.is_symlink():
                        try:
                            path = path.resolve(strict=True)
                        except FileNotFoundError:
                            if action == CHANGE:
                                self.ask(f"{rule} — unresolved output link")
                            continue  # Dangling links expose no contents.
                        is_dir = stat.S_ISDIR(path.stat().st_mode)
                        # Never trim a name supplied by the filesystem.
                        if path_input(str(path), self.adapter) != str(path):
                            raise ValueError
                        self.check(str(path), action, search=is_dir)
                        if self.prompt:
                            return
                    else:
                        if entry.is_file() and entry.stat().st_nlink > 1:
                            self.ask(f"{rule} — cannot exclude linked paths")
                            return
                        is_dir = entry.is_dir()
                    if is_dir:
                        pending.append(path)

    def search(self, args: Mapping[str, Any], tool: str) -> None:
        root = args.get("path") or "."
        base = self.check(root, READ)
        leaf = ""
        glob = tool == "glob"
        # Only a selector actually understood by this built-in can narrow a search.
        selector = args.get(
            {"glob": "pattern", "grep_search": "include"}.get(tool, "glob"), ""
        )
        if selector:
            selector = expand_path(path_input(selector, self.adapter))
            path = Path(selector)
            if ".." in path.parts:
                raise ValueError
            if not any(c in selector for c in "{}![]\\|,"):
                if glob or "/" in selector:
                    base /= _prefix(path)
                if path.name != "**":
                    leaf = path.name
        self.check(str(base), READ, search=True, leaf=leaf)
        self._search_links(base)

    def tree(self, value: str, action: str) -> Path:
        base = self.check(value, action, search=True)
        self._search_links(base, action)
        return base

    def mcp(self, tool: str, args: Mapping[str, Any]) -> None:
        """An exact grant trusts the server's verb, never its path arguments."""
        # Only unambiguous local read forms qualify. Mixed verbs, unknown
        # suffixes and remote operations all retain the change check.
        read_only = re.fullmatch(
            r"(?:read|get|list|search|fetch)"
            r"(?:[_.-](?:local|files?|dir|director(?:y|ies)|paths?|text|contents?|"
            r"data|metadata|lines|entries|tree))*",
            tool.lower(),
        )
        for value in mcp_resources(args, self.cwd):
            if _REMOTE_URL.match(value.strip()):
                self.forbid(SEND)
                continue
            path = path_input(value, self.adapter)
            if path != value or any(c in path for c in "*?[{"):
                self.ask()
            if path.startswith(("$", "~")) and not path.startswith(
                ("~/", "$HOME/", "${HOME}/")
            ):
                self.ask()
            self.tree(path, READ)
            if not read_only:
                self.tree(path, CHANGE)

    def patch(self, args: Mapping[str, Any]) -> None:
        patch = args.get("command") or args.get("patch") or args.get("input")
        if not isinstance(patch, str):
            raise ValueError
        if not patch.strip().startswith(
            "*** Begin Patch"
        ) or not patch.strip().endswith("*** End Patch"):
            raise ValueError
        count = 0
        for line in patch.splitlines():
            line = line.strip()
            if not line.startswith("***") or line in (
                "*** Begin Patch",
                "*** End Patch",
                "*** End of File",
            ):
                continue
            match = re.fullmatch(
                r"\*\*\* (Add File|Update File|Delete File|Move to): (.+)", line
            )
            if not match:
                raise ValueError
            kind, target = match.groups()
            if kind == "Delete File":
                self.forbid(DELETE)
            self.check(target.strip(), CHANGE)
            count += 1
        if not count:
            raise ValueError

    def evaluate(self, name: str, args: Mapping[str, Any]) -> None:
        key = name.lower().replace("-", "_")
        if self.adapter == "claude" and name in {"Agent", "Task"}:
            # Delegation has its own reservation and child-binding policy.
            return
        if self.adapter == "claude" and name not in {
            "Bash",
            "Read",
            "Glob",
            "Grep",
            "Edit",
            "MultiEdit",
            "Write",
            "NotebookEdit",
            "WebSearch",
            "WebFetch",
        }:
            self.ask("Protect — unrecognized tool")
            if name == "NotebookRead" and "notebook_path" in args:
                self.check(args["notebook_path"], READ)
            return
        shell = key in {"bash", "shell", "run_shell_command", "shell_command"}
        if shell or key == "apply_patch":
            bases = {
                self.check(args[field], "")
                for field in ("cwd", "directory", "workdir")
                if field in args
            }
            if len(bases) > 1:
                raise ValueError
            if bases:
                self.cwd = bases.pop()
        if shell:
            from .protect_shell import classify

            classify(self, args["command"])
        elif key in {"glob", "grep", "grep_search"}:
            if not isinstance(args.get("pattern"), str):
                raise ValueError
            self.search(args, key)
        elif key == "apply_patch":
            self.patch(args)
        elif key in {"web_fetch", "web_search", "webfetch", "websearch"}:
            self.forbid(SEND)
        elif key in {"list_files", "list_directory"}:
            self.check(args.get("dir_path") or args.get("path") or ".", READ)
        elif key in {
            "read",
            "read_file",
            "readfile",
            "write",
            "write_file",
            "edit",
            "edit_file",
            "multiedit",
            "notebookedit",
            "replace",
            "delete_file",
        }:
            if key == "delete_file":
                self.forbid(DELETE)
            action = READ if key.startswith("read") else CHANGE
            fields = [
                k
                for k in ("file_path", "path", "notebook_path", "filename")
                if k in args
            ]
            if not fields:
                raise ValueError
            for field in fields:
                self.check(args[field], action)
        else:
            self.ask("Protect — unrecognized tool")


def map_listed_mcp(
    claims: Mapping[str, Any], event: Mapping[str, Any], arguments: dict[str, Any]
) -> bool:
    """Map only an explicitly granted invocation with one argument object."""
    name = event.get("tool_name")
    if not isinstance(name, str):
        return False
    fields = [
        event[k]
        for k in ("tool_args", "tool_input", "args", "arguments", "parameters")
        if k in event
    ]
    if len(fields) != 1 or not isinstance(fields[0], Mapping):
        return False
    if not listed_mcp(claims, name, fields[0]):
        return False
    if "hook_protect" not in claims and (
        event.get("tool_source_class", "built_in") != "built_in"
        or "mcp_context" in event
        or "extension" in event
    ):
        # These events may lack a trusted hook scope for URL projection.
        return False
    arguments.update(
        action_class="invoke",
        resource_family="external_tool",
        content_class="user_input",
        side_effect_class="state_change",
        visibility="tool_boundary_only",
        budget_delta=5,
    )
    return True


def protect_decision(
    claims: Mapping[str, Any],
    name: str,
    hook: HookScope | None,
    *,
    permission_mode: object = None,
    bound_child: bool = False,
) -> PolicyDecision:
    """Return a separate outcome so a prompt can never override a denial."""
    try:
        if not hook:
            raise ValueError
        root = Path(claims["cwd"])
        lines = claims["hook_protect"]
        if (
            not isinstance(lines, list)
            or not lines
            or not root.is_absolute()
            or not root.is_dir()
            or compile_rules(lines, root) != lines
        ):
            raise ValueError
        cwd = root if hook.host_cwd is None else Path(hook.host_cwd)
        if not cwd.is_absolute():
            raise ValueError
        rules = Rules(root, cwd, hook.adapter, lines)
        if tool := listed_mcp(claims, name, hook.raw):
            rules.mcp(tool, hook.raw)
        else:
            rules.evaluate(name, hook.raw)
        if rules.prompt:
            if BLOCK_UNSURE in lines:
                reason = BLOCK_UNSURE
            elif bound_child:
                # A declined prompt has no guaranteed settlement event.
                # Never lease the operation or skip the child grant check.
                reason = "cannot confirm approval for a bound child"
            elif hook.adapter != "claude":
                reason = "ask unavailable here"
            elif permission_mode not in (None, "default", "plan", "acceptEdits"):
                mode = (
                    permission_mode
                    if permission_mode in ("auto", "dontAsk", "bypassPermissions")
                    else "unknown"
                )
                reason = f"{mode} permission mode cannot guarantee a human prompt"
            else:
                return PolicyDecision(
                    "protect_ask", "Protect", "Abstain", (rules.prompt,)
                )
            return PolicyDecision(
                "protect_ask_denied",
                "Protect",
                "Deny",
                (rules.prompt + " — " + reason + ", denied",),
            )
    except Block as exc:
        return PolicyDecision("protect", "Protect", "Deny", (str(exc)[:160],))
    except Exception:
        return PolicyDecision(
            "protect", "Protect", "Deny", ("Protect — cannot verify call",)
        )
    return PolicyDecision("protect", "Protect", "Allow", ("within Protect rules",))




def evaluate_host_policy(
    event: Any,
    claims: Mapping[str, Any],
    hook_scope: HookScope | None,
    *,
    session_state: Mapping[str, Any],
) -> tuple[str, list[PolicyDecision]]:
    """Apply the shared backend chain and the host's optional Protect checks."""
    from .claude_code_hook import _evaluate_composed_policy
    from .policy_backend import compose_decisions

    _, decisions = _evaluate_composed_policy(
        event, dict(claims), session_state=session_state, hook_scope=hook_scope
    )
    if "hook_protect" in claims:
        decisions.insert(0, protect_decision(claims, event.tool_name, hook_scope))
    final, _ = compose_decisions(decisions)
    return final, decisions
