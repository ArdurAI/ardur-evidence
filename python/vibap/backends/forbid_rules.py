"""Pattern-based forbid-rules backend — the "compliance team" layer.

Simple, auditable alternative to Cedar when the policy author just wants
to list prohibited patterns. Declarative, no DSL to learn, easy for a
compliance team to maintain.

Rule shape (in policy_spec.data_inline):

    [
      {"id": "no_credentials", "forbid_when": {"arg_contains": ["password", "ssn", "credit_card"]}},
      {"id": "no_deletion",    "forbid_when": {"tool_name": "delete_file"}},
      {"id": "no_payroll",     "forbid_when": {"target_matches": "^/hr/.*"}}
    ]

Evaluation: iterate rules. If any rule matches the current request,
return Deny with the matched rule id in reasons. Otherwise Abstain
(the default — compliance team hasn't said anything about this action).

This intentionally does NOT model permits — compliance teams usually
write prohibitions, not grants. "Permits" come from the operator's
native claims or from Cedar.

Supported predicate keys:
    tool_name       : exact match
    tool_name_in    : list; matches any
    arg_contains    : list; any string present anywhere in serialized arguments
    secret_like_content : check literal file payloads for credential markers
    target_matches  : regex on target string
    principal       : exact match
    action_class    : exact match (from context)
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any, Mapping

from vibap.policy_backend import PolicyDecision, register_backend


BACKEND_NAME = "forbid_rules"


class ForbidRulesIntegrityError(ValueError):
    """Raised when the declared policy_sha256 does not match the rules
    content. Fail-closed under Ardur's composition discipline."""


def _canonical_source(rules: list[dict[str, Any]]) -> str:
    """Canonical JSON for hashing. Sort keys + compact separators."""
    return json.dumps(rules, sort_keys=True, separators=(",", ":"))


def _verify_sha256(rules: list[dict[str, Any]], declared: str) -> None:
    if not declared:
        raise ForbidRulesIntegrityError(
            "policy_spec missing required policy_sha256 field"
        )
    source = _canonical_source(rules)
    actual = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if actual.lower() != declared.lower():
        raise ForbidRulesIntegrityError(
            f"forbid_rules policy_sha256 mismatch: "
            f"declared={declared[:16]}... actual={actual[:16]}..."
        )


def _arg_haystack(arguments: dict[str, Any]) -> str:
    """Serialize arguments into a searchable string for `arg_contains`."""
    try:
        return json.dumps(arguments, sort_keys=True, default=str).lower()
    except Exception:
        return str(arguments).lower()


_KEY_HEADER = re.compile(
    r"\bBEGIN (?:[A-Z0-9-]+ ){0,4}PRIVATE KEY\b"
    r"|\bPuTTY-User-Key-File\b"
)
_TOKEN = re.compile(
    r"\b(?:(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"
    r"|gh[opusr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])"
    r"|github_pat_[A-Za-z0-9_]{82}|npm_[A-Za-z0-9]{36}"
    r"|AIza[A-Za-z0-9_-]{35}|glpat-[A-Za-z0-9_-]{20}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}|[sr]k_live_[A-Za-z0-9]{8,}"
    r"|sk-[A-Za-z0-9_-]{16,})"
)
_SECRET_NAME = re.compile(
    r"key|token|secret|passw|pwd|credential|auth|private|bearer", re.I
)
_ASSIGNMENT = re.compile(
    r"""\b([a-zA-Z_][\w.-]{0,127})['"]?[ \t]*([=:])[ \t]*"""
    r"""(?:(['"])([^\s'"]+)\3|['"]?([A-Za-z0-9+/_.=:-]+))"""
)
_PUBLIC_VALUE = re.compile(
    r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
    r"|(?:sha(?:1|224|256|384|512)|md5|blake2[bs]?)[-:][0-9a-f]{32,}"
    r"|sha(?:256|384|512)-[a-z0-9+/]+=*",
    re.I,
)
_DOTTED_NAME = re.compile(r"[a-z_][a-z_-]*\d*(?:\.[a-z_][a-z_-]*\d*)+")
_PATH = re.compile(r"/?[\w.]+(?:/[\w.]+)*/?")


def _public_value(value: str) -> bool:
    if value.startswith("eyJ"):
        return False
    if _PUBLIC_VALUE.fullmatch(value) or _DOTTED_NAME.fullmatch(value):
        return True
    if "/" in value and _PATH.fullmatch(value):
        # Unpadded encoded values can contain a slash but no '+' or '='.
        return not any(
            sum(c.isupper() for c in part) >= 2 and any(c.islower() for c in part)
            for part in value.split("/")
        )
    return False


def _credential(name: str, value: str, *, literal: bool = False) -> bool:
    if not _SECRET_NAME.search(name) or _public_value(value):
        return False
    # Retain the template's short, explicit credential assignments.
    if literal and name.lower() in {"api_key", "api-key", "access_token", "password"}:
        return True
    if len(value) < 20:
        return False
    probabilities = (n / len(value) for n in Counter(value).values())
    return -sum(p * math.log2(p) for p in probabilities) >= 3.5


def _secret_text(text: str) -> bool:
    if _KEY_HEADER.search(text) or _TOKEN.search(text):
        return True
    if re.search(r"\bauthorization:\s*bearer\b", text, re.I):
        return True
    if re.search(r'"kty"\s*:', text) and re.search(r'"d"\s*:', text):
        return True
    return any(
        _credential(m[1], m[4] or m[5], literal=m[2] == "=" and bool(m[3]))
        for m in _ASSIGNMENT.finditer(text)
    )


def _secret_like_content(arguments: Mapping[str, Any], tool_name: str = "") -> bool:
    """Inspect proposed text only. Never include a match in a denial reason."""
    tool = tool_name.lower().replace("-", "_")
    fields = {"old_string"}
    if tool == "apply_patch":
        patch = (
            arguments.get("command") or arguments.get("patch") or arguments.get("input")
        )
        if isinstance(patch, str) and _secret_text(
            "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+"))
        ):
            return True
    elif tool in {"bash", "shell", "shell_command", "run_shell_command"}:
        command = arguments.get("command")
        if isinstance(command, str) and (
            _KEY_HEADER.search(command) or _TOKEN.search(command)
        ):
            return True
    else:
        fields.update({"content", "new_string", "new_source", "edits"})
        if tool in {"edit", "multiedit", "edit_file", "replace"}:
            fields.remove("old_string")

    mcp = tool.startswith("mcp__")
    pending = [arguments]
    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, Mapping):
            if mcp and "kty" in item and "d" in item:
                return True
            for field, value in item.items():
                if mcp and isinstance(value, str) and _credential(field, value):
                    return True
                if mcp or field in fields:
                    pending.append(value)
        elif isinstance(item, str) and _secret_text(item):
            return True
    return False


def _rule_matches(
    rule: dict[str, Any],
    *,
    tool_name: str,
    arguments: dict[str, Any],
    principal: str,
    target: str,
    context: dict[str, Any],
) -> tuple[bool, str]:
    """Apply a single rule. Returns (matched, reason_snippet)."""
    when = rule.get("forbid_when") or {}
    if not when:
        # No predicate → never matches; harmless but pointless rule.
        return False, "empty forbid_when"

    # tool_name exact
    expected_tool = when.get("tool_name")
    if expected_tool is not None and tool_name != expected_tool:
        return False, ""

    # tool_name_in list
    expected_tools = when.get("tool_name_in")
    if expected_tools is not None:
        if tool_name not in expected_tools:
            return False, ""

    # arg_contains — any substring present in serialized args
    arg_patterns = when.get("arg_contains")
    if arg_patterns is not None:
        hay = _arg_haystack(arguments)
        matched_pattern = None
        for p in arg_patterns:
            if str(p).lower() in hay:
                matched_pattern = p
                break
        if matched_pattern is None:
            return False, ""
        match_reason = f"arg_contains:{matched_pattern}"
    else:
        match_reason = ""

    if "secret_like_content" in when:
        if when["secret_like_content"] != "true":
            return True, "invalid secret_like_content"
        hook = context.get("hook_scope")
        payload = hook.raw if hook is not None else arguments
        if not _secret_like_content(payload, tool_name):
            return False, ""
        match_reason = "secret_like_content"

    # target_matches regex
    target_regex = when.get("target_matches")
    if target_regex is not None:
        try:
            if not re.search(target_regex, target):
                return False, ""
            match_reason = match_reason or f"target_matches:{target_regex}"
        except re.error as exc:
            # Bad regex → rule is broken; fail-closed by matching (safer to
            # over-deny than under-deny on a malformed compliance rule).
            return True, f"invalid regex `{target_regex}`: {exc}"

    # principal exact
    expected_principal = when.get("principal")
    if expected_principal is not None and principal != expected_principal:
        return False, ""

    # action_class exact (read from context)
    expected_action = when.get("action_class")
    if expected_action is not None:
        ctx_action = str(context.get("action_class") or "")
        if ctx_action != expected_action:
            return False, ""

    # All predicates that were set passed. Rule matches.
    rule_id = str(rule.get("id") or "unnamed_rule")
    return True, match_reason or rule_id


@dataclass
class ForbidRulesBackend:
    """Stateless pattern-based forbid-rules evaluator."""

    name: str = BACKEND_NAME

    def evaluate(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        principal: str,
        target: str,
        context: dict[str, Any],
        policy_spec: dict[str, Any],
    ) -> PolicyDecision:
        label = str(policy_spec.get("label", ""))
        rules = policy_spec.get("data_inline") or []
        declared_sha = str(policy_spec.get("policy_sha256", ""))

        if not isinstance(rules, list):
            return PolicyDecision(
                backend=self.name, label=label, decision="Deny",
                reasons=(
                    f"data_inline must be a list of rules; "
                    f"got {type(rules).__name__}",
                ),
                eval_ms=0.0,
            )

        try:
            _verify_sha256(rules, declared_sha)
        except ForbidRulesIntegrityError as exc:
            return PolicyDecision(
                backend=self.name, label=label, decision="Deny",
                reasons=(f"integrity: {exc}",), eval_ms=0.0,
            )

        t0 = time.perf_counter()
        matched_ids: list[str] = []
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            matched, reason_snippet = _rule_matches(
                rule,
                tool_name=tool_name,
                arguments=arguments,
                principal=principal,
                target=target,
                context=context,
            )
            if matched:
                rule_id = str(rule.get("id") or "unnamed_rule")
                matched_ids.append(f"{rule_id}({reason_snippet})")
                # Short-circuit: once any rule matches, Deny. Other rules
                # are not evaluated (doesn't matter — already Deny).
                break
        ms = (time.perf_counter() - t0) * 1000.0

        if matched_ids:
            return PolicyDecision(
                backend=self.name, label=label, decision="Deny",
                reasons=tuple(matched_ids), eval_ms=ms,
            )
        return PolicyDecision(
            backend=self.name, label=label, decision="Abstain",
            reasons=(), eval_ms=ms,
        )


def register() -> None:
    """Register the ForbidRulesBackend in the module-level registry."""
    register_backend(ForbidRulesBackend())


# Auto-register on import.
register()
