"""Plain Markdown Ardur profile parsing for non-technical local setup."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


FRIENDLY_TOOL_ALIASES = {
    "read files": ["Read"],
    "read": ["Read"],
    "search files": ["Glob", "Grep"],
    "search": ["Glob", "Grep"],
    "edit files": ["Edit", "MultiEdit"],
    "edit": ["Edit", "MultiEdit"],
    "write files": ["Write"],
    "write": ["Write"],
    "run shell commands": ["Bash"],
    "shell commands": ["Bash"],
    "run commands": ["Bash"],
    "bash": ["Bash"],
    "external network access": ["WebFetch", "WebSearch"],
    "external network": ["WebFetch", "WebSearch"],
    "network access": ["WebFetch", "WebSearch"],
}

PROFILE_TEMPLATES = {
    "read-only": """# Ardur Guardrails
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
""",
    "safe-coding": """# Ardur Guardrails
Mode: safe coding
Mission: Help with coding inside this project, but do not run shell commands.
Protect folder: .
Max tool calls: 250
Duration: 1d

## Allow
- Read files
- Search files
- Edit files
- Write files

## Block
- Run shell commands

## Forbid Rules
# Uncomment to activate — syntax:  rule_id: forbid_when <predicate> <value>
# - block_sensitive: forbid_when target_matches ^/etc/
# - block_credentials: forbid_when arg_contains password, api_key

## Cedar Policy
# Uncomment to activate — write Cedar policy language below
# permit(
#   principal == User::"agent",
#   action == Action::"read_file",
#   resource is Resource
# ) when { resource.path like "/data/*" };
""",
    "personal-firewall": """# Ardur Personal Action Firewall
Mode: personal firewall
Mission: Help inside this project while keeping risky actions local and reviewable.
Protect folder: .
Max tool calls: 40
Duration: 4h

## Allow
- Read files
- Search files
- Edit files
- Write files

## Block
- Run shell commands
- External network access

## Forbid Rules
- personal_secret_like_argument: forbid_when arg_contains api_key=, api-key=, access_token=, authorization: bearer, password=, BEGIN PRIVATE KEY, AKIA, ghp_, github_pat_, xoxb-
""",
}


class InvalidProfilePathError(ValueError):
    """Raised when a profile path is empty, whitespace-only, or escapes intended scope."""


def _validate_profile_parent_path(target: Path) -> None:
    """Fail before mkdir can turn parent-path failures into profile collisions."""

    for parent in (target.parent, *target.parent.parents):
        try:
            parent.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise OSError("could not inspect Ardur profile parent path") from exc
        if not parent.is_dir():
            raise NotADirectoryError("Ardur profile parent path is not a directory")
        return


def _validate_profile_path(target: Path) -> None:
    """Reject empty, whitespace-only, or traversal-escaping profile paths.

    Runs before any filesystem operation so that invalid inputs cannot create
    files with whitespace names or directory structures outside intended scope.
    """

    # Normalize the raw parts the caller supplied. We must NOT call resolve()
    # first because resolve() on a non-existent relative path anchors to cwd and
    # can mask the caller's intent; we inspect the literal path string instead.
    parts = target.parts

    # Reject empty path. Path("") has parts == ("",) on POSIX; treat that and a
    # genuinely empty parts tuple both as invalid.
    if not parts or all(part == "" for part in parts):
        raise InvalidProfilePathError("Ardur profile path is empty")

    # Reject whitespace-only paths and whitespace-only path components.
    # Path("   ") has parts == ("   ",); Path(" foo/ARDUR.md") has leading space.
    if all(part.strip() == "" for part in parts):
        raise InvalidProfilePathError("Ardur profile path must not be whitespace-only")

    for part in parts:
        if part != "" and part.strip() == "":
            raise InvalidProfilePathError(
                "Ardur profile path must not contain whitespace-only components"
            )
        # Catch leading/trailing whitespace in a non-empty component.
        if part != part.strip():
            raise InvalidProfilePathError(
                "Ardur profile path components must not have leading or trailing whitespace"
            )

    # Reject relative path traversal that escapes the current working directory.
    # ``..`` components in a relative path can create directories outside the
    # intended scope before the profile write fails; reject them up front.
    if not target.is_absolute():
        depth = 0
        for part in parts:
            if part == "..":
                depth -= 1
                if depth < 0:
                    raise InvalidProfilePathError(
                        "Ardur profile relative path must not escape the current directory"
                    )
            elif part not in ("", "."):
                depth += 1


_SCALAR_KEYS = {
    "mode": "mode",
    "mission": "mission",
    "protect folder": "scope",
    "scope": "scope",
    "folder": "scope",
    "max tool calls": "max_tool_calls",
    "max duration seconds": "max_duration_s",
    "duration seconds": "max_duration_s",
    "duration": "max_duration_s",
}


@dataclass(frozen=True)
class ArdurProfile:
    mode: str | None = None
    mission: str | None = None
    scope: str | None = None
    allowed_tools: list[str] = field(default_factory=list)
    forbidden_tools: list[str] = field(default_factory=list)
    max_tool_calls: int | None = None
    max_duration_s: int | None = None
    forbid_rules: list[dict[str, Any]] = field(default_factory=list)
    cedar_policy: str | None = None
    protect: list[str] = field(default_factory=list)
    protect_root: Path | None = None


# Only exact section headers can end Protect. A misspelled rule with a
# leading hash must not turn the remaining restrictions into ignored prose.
_PROTECT_HEADINGS = {
    "## Protect",
    "## Allow",
    "## Allowed",
    "## What AI can do",
    "## What the AI can do",
    "## Block",
    "## Blocked",
    "## What AI cannot do",
    "## What the AI cannot do",
    "## Allowed tools",
    "## Advanced allowed tools",
    "## Forbidden tools",
    "## Blocked tools",
    "## Advanced forbidden tools",
    "## Forbid Rules",
    "## Compliance Rules",
    "## Block Rules",
    "## Cedar Policy",
    "## Advanced Cedar Policy",
}


class ProtectProfileError(ValueError):
    """Safe to show without exposing the offending line."""


class ProtectScopeError(ValueError):
    """The selected folder cannot be used for protection."""


def resolve_protect_scope(scope: str | Path, *, base: Path | None = None) -> Path:
    """Validate the original components before following links, then pin one root."""
    if isinstance(scope, str) and not scope.strip():
        raise ProtectScopeError
    try:
        folder = Path(scope).expanduser()
        if base is not None:
            folder = base / folder
        # New directories are valid. A dangling link or non-directory
        # anywhere in the supplied path must not turn into a new scope.
        for part in (folder, *folder.parents):
            if part.is_symlink() and not part.exists():
                raise ProtectScopeError
            if part.exists() and not part.is_dir():
                raise ProtectScopeError
        return folder.resolve()
    except (RuntimeError, OSError) as exc:
        raise ProtectScopeError from exc


def load_ardur_profile(
    path: str | Path, *, scope: str | Path | None = None
) -> ArdurProfile:
    from .hook_protect import compile_rules, parse_rule, protect_rule_name

    source = Path(path).expanduser()
    values: dict[str, Any] = {}
    lists: dict[str, list[str]] = {
        "allow": [],
        "block": [],
        "allowed_tools": [],
        "forbidden_tools": [],
        "forbid_rules": [],
    }
    protect = []
    cedar_lines: list[str] = []
    section = ""

    lines = source.read_text(encoding="utf-8").splitlines()
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or (
            line.startswith("<!--") and (section != "protect" or line.endswith("-->"))
        ):
            continue
        if line.startswith("#"):
            # Allow descriptive titles, but never treat a near miss as a section.
            if line != "## Protect" and (
                re.match(r"#{2,}\s*protect(?:ed)?\b", line, re.I)
                or re.fullmatch(r"#\s*protect(?:ed)?[\s:#]*", line, re.I)
            ):
                raise ProtectProfileError(
                    f"Line {line_number}: Use the exact heading '## Protect'."
                )
            if section == "protect" and line not in _PROTECT_HEADINGS:
                raise ProtectProfileError(
                    "Expected an exact section heading or a Protect bullet."
                )
            section = _normalize_key(line.lstrip("#").strip())
            continue
        if section == "protect":
            protect.extend(parse_rule(_list_item(line)))
            continue
        if ":" in line and not line.startswith(("-", "*")):
            key, value = line.split(":", 1)
            normalized = _normalize_key(key)
            value = value.strip()
            if normalized in _SCALAR_KEYS:
                values[_SCALAR_KEYS[normalized]] = value
                continue
            if normalized in {"allowed tools", "allow tools"}:
                lists["allowed_tools"].extend(_split_inline_list(value))
                continue
            if normalized in {"forbidden tools", "blocked tools", "block tools"}:
                lists["forbidden_tools"].extend(_split_inline_list(value))
                continue
        item = _list_item(line)
        if item is None:
            if section in {"cedar policy", "advanced cedar policy"}:
                cedar_lines.append(raw_line)
            continue
        if protect_rule_name(item):
            raise ProtectProfileError(
                f"Line {line_number}: Protect rules must be under '## Protect'."
            )
        if section in {"allow", "allowed", "what ai can do", "what the ai can do"}:
            lists["allow"].append(item)
        elif section in {
            "block",
            "blocked",
            "what ai cannot do",
            "what the ai cannot do",
        }:
            lists["block"].append(item)
        elif section in {"allowed tools", "advanced allowed tools"}:
            lists["allowed_tools"].append(item)
        elif section in {
            "forbidden tools",
            "blocked tools",
            "advanced forbidden tools",
        }:
            lists["forbidden_tools"].append(item)
        elif section in {"forbid rules", "compliance rules", "block rules"}:
            lists["forbid_rules"].append(item)

    parsed_forbid_rules = _parse_forbid_rule_items(lists["forbid_rules"])
    cedar_policy = "\n".join(cedar_lines) if cedar_lines else None

    root = None
    if protect:
        root = (
            resolve_protect_scope(scope)
            if scope is not None
            else resolve_protect_scope(values.get("scope") or ".", base=source.parent)
        )
        protect = compile_rules(protect, root)
    return ArdurProfile(
        protect_root=root,
        protect=protect,
        mode=_string_or_none(values.get("mode")),
        mission=_string_or_none(values.get("mission")),
        scope=_string_or_none(values.get("scope")),
        allowed_tools=_dedupe(
            _expand_tool_items(lists["allow"]) + lists["allowed_tools"]
        ),
        forbidden_tools=_dedupe(
            _expand_tool_items(lists["block"]) + lists["forbidden_tools"]
        ),
        max_tool_calls=_int_or_none(values.get("max_tool_calls")),
        max_duration_s=_int_or_none(values.get("max_duration_s")),
        forbid_rules=parsed_forbid_rules,
        cedar_policy=cedar_policy,
    )


def write_profile_template(
    path: str | Path,
    *,
    template: str,
    force: bool = False,
) -> Path:
    if template not in PROFILE_TEMPLATES:
        raise ValueError(f"unknown Ardur profile template: {template}")
    target = Path(path).expanduser()
    # Validate path shape before ANY filesystem operation so that empty,
    # whitespace-only, or traversal-escaping inputs cannot create artifacts.
    _validate_profile_path(target)
    if target.exists() and target.is_dir():
        raise IsADirectoryError(f"{target} is a directory; choose a Markdown file path")
    # Reject non-regular files (devices, FIFOs, sockets) that exist but are
    # neither directories nor regular files.  Suggesting --force for these
    # would be destructive and misleading.
    if target.exists() and not target.is_file():
        raise InvalidProfilePathError(
            "profile path exists but is not a regular file; "
            "choose a writable Markdown file path such as ARDUR.md"
        )
    if target.exists() and not force:
        raise FileExistsError(f"{target} already exists; use --force to replace it")
    _validate_profile_parent_path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(PROFILE_TEMPLATES[template], encoding="utf-8")
    return target


def _parse_forbid_rule_items(items: list[str]) -> list[dict[str, Any]]:
    """Parse profile forbid-rule lines into backend-compatible rule dicts.

    Each line looks like:  ``rule_id: forbid_when key1 val1, key2 val2``
    Keys in the ``forbid_when`` block map directly to ForbidRulesBackend
    predicate keys (tool_name, target_matches, arg_contains, principal,
    action_class, tool_name_in).
    """
    rules: list[dict[str, Any]] = []
    for item in items:
        if ":" not in item:
            continue
        rule_id, rest = item.split(":", 1)
        rule_id = rule_id.strip()
        rest = rest.strip()
        if not rest.startswith("forbid_when "):
            continue
        predicates_str = rest[len("forbid_when ") :]
        forbid_when: dict[str, Any] = {}
        current_key = ""
        current_val_parts: list[str] = []
        for token in predicates_str.split():
            if token in (
                "tool_name",
                "tool_name_in",
                "arg_contains",
                "target_matches",
                "principal",
                "action_class",
            ):
                if current_key and current_val_parts:
                    _set_predicate(
                        forbid_when, current_key, " ".join(current_val_parts)
                    )
                current_key = token
                current_val_parts = []
            else:
                current_val_parts.append(token)
        if current_key and current_val_parts:
            _set_predicate(forbid_when, current_key, " ".join(current_val_parts))
        if forbid_when:
            rules.append({"id": rule_id, "forbid_when": forbid_when})
    return rules


def _set_predicate(dst: dict[str, Any], key: str, raw: str) -> None:
    if key in {"tool_name_in", "arg_contains"}:
        dst[key] = [v.strip() for v in raw.split(",") if v.strip()]
    else:
        dst[key] = raw.rstrip(",")


def _normalize_key(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def _list_item(line: str) -> str | None:
    if line.startswith(("- ", "* ")):
        return line[2:].strip()
    return None


def _split_inline_list(value: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,;]", value) if part.strip()]


def _expand_tool_items(items: list[str]) -> list[str]:
    expanded: list[str] = []
    for item in items:
        key = _normalize_key(item)
        expanded.extend(FRIENDLY_TOOL_ALIASES.get(key, [item]))
    return expanded


def _dedupe(items: list[str]) -> list[str]:
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            result.append(item)
            seen.add(item)
    return result


def _string_or_none(value: Any) -> str | None:
    text = str(value or "").strip()
    return text or None


def _int_or_none(value: Any) -> int | None:
    if value in (None, ""):
        return None
    text = str(value).strip().lower()
    match = re.fullmatch(r"(\d+)\s*([smhd])?", text)
    if not match:
        return int(text)
    amount = int(match.group(1))
    unit = match.group(2) or "s"
    multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return amount * multipliers[unit]
