"""Tests for the Ardur Claude Code hook adapter."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import jwt

from cryptography.hazmat.primitives.asymmetric import ec

from vibap.claude_code_hook import (
    ChainState,
    append_receipt,
    load_active_passport,
    MissionLoadError,
    previous_receipt_hash,
    _summarize_child_receipts_unverified,
)
from vibap.offline_verification import verify_offline_path
from vibap.passport import (
    MissionPassport,
    generate_keypair,
    issue_passport,
)


_FAKE_DAEMON_ACCEPT_TIMEOUT_S = 10.0
_TEST_DAEMON_TIMEOUT_MS = "1000"


def _issue_test_passport(tmp_path: Path) -> tuple[str, ec.EllipticCurvePrivateKey]:
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="test mission",
        allowed_tools=["Read"],
        forbidden_tools=["Bash"],
        resource_scope=["/tmp/*"],
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    return token, private_key


def _deny_reason(output: dict) -> str:
    hook_output = output["hookSpecificOutput"]
    assert hook_output["hookEventName"] == "PreToolUse"
    assert hook_output["permissionDecision"] == "deny"
    return hook_output["permissionDecisionReason"]


def _pre_hook_input(
    *, tool_name: str, tool_input: dict[str, Any], suffix: str
) -> dict[str, Any]:
    return {
        "session_id": "personal-firewall-test",
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_use_id": f"tool-{suffix}",
        "tool_input": tool_input,
    }


def test_direct_hook_enforces_cumulative_signed_tool_call_budget(tmp_path, monkeypatch):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.claude_code_report import build_claude_code_report

    keys = tmp_path / "keys"
    private_key, _public_key = generate_keypair(keys_dir=keys)
    mission = MissionPassport(
        agent_id="personal-budget",
        mission="enforce one governed action",
        allowed_tools=["Read"],
        resource_scope=[str(tmp_path), f"{tmp_path}/*"],
        cwd=str(tmp_path),
        max_tool_calls=1,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=600)
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "personal-budget")

    first = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "one.txt")},
            suffix="one",
        ),
        keys_dir=keys,
    )
    second = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "two.txt")},
            suffix="two",
        ),
        keys_dir=keys,
    )

    assert first["continue"] is True
    assert "budget exceeded: 1/1 tool calls used" in _deny_reason(second)
    report = build_claude_code_report(chain_dir=chain_dir, keys_dir=keys)
    assert report["totals"]["verdicts"] == {"compliant": 1, "violation": 1}
    assert report["chains"][0]["actions"][0]["budget_remaining"] == {"tool_calls": 0}
    assert report["chains"][0]["actions"][1]["explanation"] == (
        "blocked because the signed session action budget is exhausted"
    )


def test_multiedit_receipt_and_edit_share_filesystem_write_limit(tmp_path, monkeypatch):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.receipt import verify_chain

    private_key, public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="editor",
        mission="Allow one file edit",
        allowed_tools=["MultiEdit", "Edit"],
        resource_scope=["src/*"],
        max_tool_calls_per_class={"filesystem_write": 1},
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private_key))
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    path = "src/main.py"
    edit = {"old_string": "foo", "new_string": "bar"}
    first = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="MultiEdit",
            tool_input={"file_path": path, "edits": [edit]},
            suffix="multi",
        ),
        keys_dir=tmp_path,
    )
    (journal,) = chain_dir.rglob("receipts.jsonl")
    tokens = journal.read_text(encoding="utf-8").splitlines()
    (claim,) = verify_chain(tokens, public_key)
    assert claim["target"] == path
    assert claim["side_effect_class"] == "filesystem_write"
    assert claim["budget_delta"]["amount"] == 1
    assert first["continue"] is True

    second = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Edit", tool_input={"file_path": path, **edit}, suffix="single"
        ),
        keys_dir=tmp_path,
    )
    reason = _deny_reason(second)
    assert "per-class budget exhausted for 'filesystem_write': 1/1" in reason


def _forbid_policy(rule_id: str, **predicates: str) -> dict[str, Any]:
    rules = [{"id": rule_id, "forbid_when": predicates}]
    canonical = json.dumps(rules, sort_keys=True, separators=(",", ":"))
    return {
        "backend": "forbid_rules",
        "label": "profile-forbid-rules",
        "policy_inline": "",
        "policy_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "data_inline": rules,
    }


def _tool_hook(tmp_path, monkeypatch, *, mode=None, **limits):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.receipt import verify_chain

    private_key, public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="tester",
        cwd=str(tmp_path),
        resource_scope=[str(tmp_path), f"{tmp_path}/*"] if mode else ["**"],
        **(mode or {"mission": "Check tool descriptions", "allowed_tools": ["*"]}),
        **limits,
    )
    chains = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private_key))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chains))

    def call(tool, **inputs):
        event = _pre_hook_input(tool_name=tool, tool_input=inputs, suffix=tool)
        event["cwd"] = str(tmp_path)
        return handle_pre_tool_use(event, keys_dir=tmp_path)

    def receipts():
        (journal,) = chains.rglob("receipts.jsonl")
        tokens = journal.read_text(encoding="utf-8").splitlines()
        return verify_chain(tokens, public_key)

    return call, receipts


def test_network_reads_do_not_permit_process_launch(tmp_path, monkeypatch):
    call, _ = _tool_hook(
        tmp_path, monkeypatch, allowed_side_effect_classes=["none", "network_read"]
    )
    reason = _deny_reason(call("Bash", command="echo test"))
    assert "side_effect_class 'process_launch' not in allowed" in reason


@pytest.mark.parametrize("effects", [["none", "network_read"], ["none"]])
def test_session_helpers_need_no_network_read(tmp_path, monkeypatch, effects):
    call, _ = _tool_hook(tmp_path, monkeypatch, allowed_side_effect_classes=effects)
    for tool in ("AskUserQuestion", "TaskCreate"):
        assert call(tool)["continue"] is True


def _missing_description(tool):
    return (
        f"tool '{tool}' has no Ardur description in this version; "
        "update Ardur, or remove the tool from the session"
    )


@pytest.mark.parametrize("tool", ["PowerShell", "Monitor"])
@pytest.mark.parametrize("effects", [[], ["none", "network_read"]])
def test_undescribed_commands_are_refused(tmp_path, monkeypatch, tool, effects):
    call, _ = _tool_hook(tmp_path, monkeypatch, allowed_side_effect_classes=effects)
    reason = _deny_reason(call(tool, command="cat private/key"))
    assert reason == f"ardur: blocked - {_missing_description(tool)}"


@pytest.mark.parametrize("tool", ["REPL", "Workflow", "CronCreate", "SomeFutureTool"])
def test_wildcard_refuses_undescribed_tool(tmp_path, monkeypatch, tool):
    call, _ = _tool_hook(tmp_path, monkeypatch)
    assert _deny_reason(call(tool)) == f"ardur: blocked - {_missing_description(tool)}"


def test_explicit_tool_name_does_not_supply_a_description(tmp_path, monkeypatch):
    mode = {"mission": "Check tool descriptions", "allowed_tools": ["REPL"]}
    call, receipts = _tool_hook(tmp_path, monkeypatch, mode=mode)
    expected = (
        _missing_description("REPL") + " (naming it in the mission is not enough)"
    )
    assert _deny_reason(call("REPL")) == f"ardur: blocked - {expected}"
    assert receipts()[0]["reason"] == expected


def test_refusal_cleans_tool_name(tmp_path, monkeypatch):
    call, receipts = _tool_hook(tmp_path, monkeypatch)
    name = "A\nB\x1bC\x00D'E\"F"
    expected = _missing_description("A?B?C?D?E?F")
    assert _deny_reason(call(name)) == f"ardur: blocked - {expected}"
    assert receipts()[0]["reason"] == expected


@pytest.mark.parametrize("name", ["a\tb.txt", "a\nb.txt", "a\\b.txt"])
def test_unreadable_project_path_reason(tmp_path, monkeypatch, name):
    mode = {"mission": "Read project files", "allowed_tools": ["Read"]}
    call, receipts = _tool_hook(tmp_path, monkeypatch, mode=mode)
    reason = (
        "Ardur's folder check cannot read this path "
        "(for example a tab, a newline or a backslash in it)"
    )
    output = call("Read", file_path=str(tmp_path / name))
    assert _deny_reason(output) == f"ardur: blocked - {reason}"
    (claim,) = receipts()
    assert claim["verdict"] == "violation"
    assert claim["reason"] == reason


def test_refusals_report_governance_observations(tmp_path, monkeypatch):
    from vibap.claude_code_report import build_claude_code_report
    from vibap.posture_index import build_posture_index

    mode = {"mission": "Work here", "allowed_tools": ["*"]}
    call, receipts = _tool_hook(tmp_path, monkeypatch, mode=mode)
    assert call("Read", file_path="notes.txt")["continue"] is True
    outside = str(tmp_path.parent / "outside.txt")
    assert "resource_scope" in _deny_reason(call("Write", file_path=outside))
    tools = ["PowerShell", "Monitor"]
    for tool in tools:
        reason = _deny_reason(call(tool))
        assert reason == f"ardur: blocked - {_missing_description(tool)}"
    for tool, claim in zip(tools, receipts()[2:], strict=True):
        assert claim["tool"] == tool
        assert claim["verdict"] == "violation"
        assert claim["target"] == "<unknown>"
        assert claim["action_class"] == "observe"
        assert claim["resource_family"] == "governance"
        assert claim["side_effect_class"] == "none"
        assert claim["reason"] == _missing_description(tool)
        assert claim["budget_delta"]["amount"] == 0

    chains = tmp_path / "chains"
    report = build_claude_code_report(chain_dir=chains, keys_dir=tmp_path)
    chain = report["chains"][0]
    for counts in (report["totals"], chain):
        assert counts["verdicts"] == {"compliant": 1, "violation": 3}
        assert "invoke" not in counts["action_classes"]
        assert "network_read" not in counts["side_effect_classes"]
    for tool, item in zip(tools, chain["actions"][2:], strict=True):
        assert item["request"]["tool"] == tool
        assert item["policies"] == [{"backend": "native", "decision": "Deny"}]
        assert item["explanation"] == "blocked by configured policy (policy_denied)"

    posture = build_posture_index(receipts=chains, keys_dir=tmp_path)
    assert posture["summary"]["policy_verdict_counts"] == {
        "allow": 1,
        "deny": 3,
        "unknown": 0,
    }


def test_builtin_modes_refuse_undescribed_tool(tmp_path, monkeypatch):
    from vibap.cli import CLAUDE_CODE_PROTECT_MODES

    for name, mode in CLAUDE_CODE_PROTECT_MODES.items():
        call, _ = _tool_hook(tmp_path / name, monkeypatch, mode=mode)
        assert _deny_reason(call("SomeFutureTool", file_path="notes.txt"))


def test_unknown_refusal_preserves_budget_and_mcp_access(tmp_path, monkeypatch):
    call, receipts = _tool_hook(tmp_path, monkeypatch, max_tool_calls=1)
    assert "has no Ardur description" in _deny_reason(call("REPL"))
    assert call("mcp__x__y")["continue"] is True
    assert "budget exceeded" in _deny_reason(call("Read", file_path="notes.txt"))
    refused, allowed, _ = receipts()
    assert refused["verdict"] == "violation"
    assert refused["reason"] == _missing_description("REPL")
    assert refused["public_denial_reason"] == "policy_denied"
    assert refused["policy_decisions"] == [
        {"backend": "native", "decision": "Deny", "reason": refused["reason"]}
    ]
    assert refused["budget_delta"]["amount"] == 0
    assert refused["budget_remaining"] == {"tool_calls": 1}
    assert allowed["side_effect_class"] == "network_read"
    assert allowed["budget_remaining"] == {"tool_calls": 0}


def _hook_with_child(tmp_path, monkeypatch, limit=4):
    from vibap.claude_code_hook import handle_subagent_start

    policy = tmp_path / "child-policies.json"
    _write_child_policy_registry(
        policy,
        agent_type="Explore",
        allowed_tools=["Read"],
        resource_scope=[f"{tmp_path}/*"],
        max_tool_calls=2,
    )
    monkeypatch.setenv("ARDUR_CC_CHILD_POLICY_FILE", str(policy))
    call, receipts = _tool_hook(
        tmp_path,
        monkeypatch,
        mode={"mission": "Delegate reads", "allowed_tools": ["Agent", "Read"]},
        max_tool_calls=limit,
        delegation_allowed=True,
        max_delegation_depth=1,
    )
    assert call("Agent", subagent_type="Explore")["continue"] is True
    child = {
        "session_id": "personal-firewall-test",
        "agent_id": "child",
        "agent_type": "Explore",
    }
    handle_subagent_start(
        {**child, "hook_event_name": "SubagentStart"}, keys_dir=tmp_path
    )
    binding = receipts()[-1]["measurements"]["claude_code"]["authority_binding"]
    assert binding["binding_state"] == "bound"
    return call, receipts, child


@pytest.mark.parametrize("limit", [3, 4])
def test_unknown_refusal_includes_child_reservation(tmp_path, monkeypatch, limit):
    from vibap.claude_code_hook import handle_subagent_stop

    call, receipts, child = _hook_with_child(tmp_path, monkeypatch, limit)
    assert "has no Ardur description" in _deny_reason(call("REPL"))
    handle_subagent_stop(
        {**child, "hook_event_name": "SubagentStop"}, keys_dir=tmp_path
    )
    assert "has no Ardur description" in _deny_reason(call("REPL"))
    dispatch, _, live, stop, closed = receipts()
    assert dispatch["budget_delta"]["reserved_total"] == 2
    binding = stop["measurements"]["claude_code"]["authority_binding"]
    assert binding["binding_state"] == "closed"
    for refused in (live, closed):
        assert refused["grant_id"] == dispatch["grant_id"]
        delta = refused["budget_delta"]
        assert delta["amount"] == 0
        assert delta["reserved_total"] == 2
        assert refused["budget_remaining"] == {"tool_calls": limit - 3}


def test_unknown_refusal_uses_bound_child_budget(tmp_path, monkeypatch):
    from vibap.claude_code_hook import handle_pre_tool_use

    _, receipts, child = _hook_with_child(tmp_path, monkeypatch)
    for tool in ("REPL", "Write"):
        inputs = {"file_path": str(tmp_path / "notes.txt")} if tool == "Write" else {}
        event = _pre_hook_input(tool_name=tool, tool_input=inputs, suffix=tool)
        reason = _deny_reason(handle_pre_tool_use({**event, **child}, keys_dir=tmp_path))
        if tool == "REPL":
            assert reason == f"ardur: blocked - {_missing_description(tool)}"
    dispatch, start, refused, ordinary = receipts()
    binding = start["measurements"]["claude_code"]["authority_binding"]
    assert refused["actor"] == ordinary["actor"] == "claude-code:Explore"
    assert refused["grant_id"] == ordinary["grant_id"] == binding["child_grant_id"]
    assert refused["grant_id"] != dispatch["grant_id"]
    assert refused["measurements"]["claude_code"]["authority_binding"] == (
        ordinary["measurements"]["claude_code"]["authority_binding"]
    )
    assert refused["budget_remaining"] == ordinary["budget_remaining"]
    assert refused["budget_remaining"] == {"tool_calls": 2}
    for field in ("amount", "used_total", "reserved_total"):
        assert refused["budget_delta"][field] == ordinary["budget_delta"][field] == 0


@pytest.mark.parametrize("fault", ["missing", "empty", "malformed", "unknown"])
def test_unknown_refusal_with_bad_child_binding(tmp_path, monkeypatch, fault):
    from vibap.claude_code_children import CHILD_BINDING_FILENAME
    from vibap.claude_code_hook import handle_pre_tool_use

    _, receipts, child = _hook_with_child(tmp_path, monkeypatch)
    (path,) = (tmp_path / "chains").rglob(CHILD_BINDING_FILENAME)
    if fault == "missing":
        path.unlink()
    elif fault == "unknown":
        state = json.loads(path.read_text())
        (record,) = state["reservations"].values()
        record["handle"] = "ardur_child_" + "z" * 43
        path.write_text(json.dumps(state))
    else:
        path.write_text("" if fault == "empty" else "{")
    event = _pre_hook_input(tool_name="REPL", tool_input={}, suffix="child")
    output = handle_pre_tool_use({**event, **child}, keys_dir=tmp_path)
    assert _deny_reason(output) == f"ardur: blocked - {_missing_description('REPL')}"
    dispatch, _, refused = receipts()
    assert refused["actor"] == dispatch["actor"]
    assert refused["grant_id"] == dispatch["grant_id"]
    assert refused["reason"] == _missing_description("REPL")
    assert refused["budget_delta"]["amount"] == 0


def test_unknown_tool_precedes_child_resolution_and_policy(tmp_path, monkeypatch):
    from unittest.mock import Mock

    from vibap import claude_code_children, claude_code_hook

    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected child or policy work for an undescribed tool")

    call, receipts, _ = _hook_with_child(tmp_path, monkeypatch)
    runtime = claude_code_children.ClaudeChildRuntime
    broken_binding = Mock(side_effect=RuntimeError("child lookup failed"))
    monkeypatch.setattr(runtime, "resolve_child", broken_binding)
    monkeypatch.setattr(runtime, "authorize_child_tool", unexpected)
    monkeypatch.setattr(claude_code_hook, "_evaluate_composed_policy", unexpected)
    assert "has no Ardur description" in _deny_reason(call("Workflow"))
    event = _pre_hook_input(tool_name="Workflow", tool_input={}, suffix="child")
    event["agent_id"] = "child"
    result = claude_code_hook.handle_pre_tool_use(event, keys_dir=tmp_path)
    assert "has no Ardur description" in _deny_reason(result)
    broken_binding.assert_called_once_with(session_id=event["session_id"], agent_id="child")
    assert receipts()[-1]["grant_id"] == receipts()[0]["grant_id"]


def test_unknown_tool_post_events_record_observations(tmp_path, monkeypatch):
    from vibap.claude_code_hook import (
        handle_post_tool_use,
        handle_post_tool_use_failure,
    )

    _, receipts = _tool_hook(tmp_path, monkeypatch)
    event = _pre_hook_input(tool_name="REPL", tool_input={}, suffix="post")
    event.update(hook_event_name="PostToolUse", tool_response={"result": "ok"})
    assert handle_post_tool_use(event, keys_dir=tmp_path)["continue"] is True
    event.update(hook_event_name="PostToolUseFailure", error="cancelled")
    failure = handle_post_tool_use_failure(event, keys_dir=tmp_path)
    assert failure["hookSpecificOutput"]["hookEventName"] == "PostToolUseFailure"
    post, failed = receipts()
    assert post["reason"] == "post-call observation"
    assert failed["reason"] == "post-call failure observation"
    assert post["result_hash"] and failed["result_hash"]


def _edit_hook(tmp_path, monkeypatch, policy):
    from vibap.claude_code_hook import handle_pre_tool_use

    project = tmp_path / "project"
    project.mkdir()
    (project / "secrets").mkdir()
    keys = tmp_path / "keys"
    private_key, _ = generate_keypair(keys_dir=keys)
    mission = MissionPassport(
        agent_id="editor",
        mission="Edit project files",
        allowed_tools=["Read", "Edit", "MultiEdit", "Write"],
        resource_scope=[str(project), f"{project}/*"],
        cwd=str(project),
        additional_policies=[policy],
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private_key))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))

    def call(tool_name: str, path: str) -> dict[str, Any]:
        edit = {"old_string": "foo", "new_string": "bar"}
        changes = {"edits": [edit]} if tool_name == "MultiEdit" else edit
        return handle_pre_tool_use(
            _pre_hook_input(
                tool_name=tool_name,
                tool_input={"file_path": str(project / path), **changes},
                suffix=f"{tool_name}-{Path(path).name}",
            ),
            keys_dir=keys,
        )

    return call


def test_multiedit_and_edit_respect_target_matches(tmp_path, monkeypatch):
    policy = _forbid_policy("no_secrets", target_matches="secrets/")
    call = _edit_hook(tmp_path, monkeypatch, policy)

    for tool in ("Edit", "MultiEdit"):
        assert "no_secrets" in _deny_reason(call(tool, "secrets/keys.txt"))
    assert call("MultiEdit", "notes.txt")["continue"] is True


def test_multiedit_and_edit_respect_cedar_filesystem_write(tmp_path, monkeypatch):
    pytest.importorskip("cedarpy")
    source = (
        "forbid(principal, action, resource) when "
        '{ context.side_effect_class == "filesystem_write" };'
    )
    policy = {
        "backend": "cedar",
        "policy_inline": source,
        "policy_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
    }
    call = _edit_hook(tmp_path, monkeypatch, policy)

    for tool in ("Edit", "MultiEdit"):
        assert "matched:" in _deny_reason(call(tool, "notes.txt"))


def test_multiedit_respects_write_action_class(tmp_path, monkeypatch):
    policy = _forbid_policy("no_writes", action_class="write")
    call = _edit_hook(tmp_path, monkeypatch, policy)

    assert "no_writes" in _deny_reason(call("MultiEdit", "notes.txt"))


@pytest.mark.parametrize(
    "tool,field,relative_path",
    [
        ("NotebookRead", "notebook_path", "notes.ipynb"),
        ("LS", "path", "reports"),
    ],
)
def test_path_reads_respect_target_matches(
    tmp_path, monkeypatch, tool, field, relative_path
):
    from vibap.claude_code_hook import handle_pre_tool_use

    project = tmp_path / "project"
    (project / "secrets").mkdir(parents=True)
    private_key, _ = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="reader",
        mission="Read project files",
        allowed_tools=[tool],
        resource_scope=[str(project), f"{project}/*"],
        cwd=str(project),
        additional_policies=[_forbid_policy("no_secrets", target_matches="secrets/")],
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private_key))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))

    def call(directory: Path) -> dict[str, Any]:
        return handle_pre_tool_use(
            _pre_hook_input(
                tool_name=tool,
                tool_input={field: str(directory / relative_path)},
                suffix=directory.name,
            ),
            keys_dir=tmp_path,
        )

    denied = call(project / "secrets")
    assert "hookSpecificOutput" in denied, denied
    assert "no_secrets" in _deny_reason(denied)
    assert call(project)["continue"] is True


def test_none_only_mission_permits_todowrite_and_denies_write_and_websearch(
    tmp_path, monkeypatch
):
    from vibap.claude_code_hook import handle_pre_tool_use

    private_key, _ = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="editor",
        mission="Update the task list locally",
        allowed_tools=["TodoWrite", "Write", "WebSearch"],
        allowed_side_effect_classes=["none"],
        resource_scope=[str(tmp_path), f"{tmp_path}/*"],
        cwd=str(tmp_path),
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private_key))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    todo = handle_pre_tool_use(
        _pre_hook_input(tool_name="TodoWrite", tool_input={"todos": []}, suffix="todo"),
        keys_dir=tmp_path,
    )
    assert todo.get("continue") is True, todo
    write = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Write",
            tool_input={"file_path": str(tmp_path / "notes.txt"), "content": "notes"},
            suffix="write",
        ),
        keys_dir=tmp_path,
    )
    assert "side_effect_class 'filesystem_write' not in allowed" in _deny_reason(write)
    search = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="WebSearch", tool_input={"query": "notes"}, suffix="search"
        ),
        keys_dir=tmp_path,
    )
    assert "side_effect_class 'network_read' not in allowed" in _deny_reason(search)


def test_direct_hook_denies_workspace_symlink_escape_and_signs_violation(
    tmp_path, monkeypatch
):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.claude_code_report import build_claude_code_report

    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "escape").symlink_to(outside, target_is_directory=True)
    keys = tmp_path / "keys"
    private_key, _public_key = generate_keypair(keys_dir=keys)
    mission = MissionPassport(
        agent_id="personal-scope",
        mission="keep writes inside the configured workspace",
        allowed_tools=["Write"],
        resource_scope=[str(workspace), f"{workspace}/*"],
        cwd=str(workspace),
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=600)
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "personal-scope")

    output = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Write",
            tool_input={
                "file_path": str(workspace / "escape" / "stolen.txt"),
                "content": "must stay local\n",
            },
            suffix="symlink-escape",
        ),
        keys_dir=keys,
    )

    assert "resolves outside resource_scope" in _deny_reason(output)
    assert not (outside / "stolen.txt").exists()
    report = build_claude_code_report(chain_dir=chain_dir, keys_dir=keys)
    assert report["totals"]["verdicts"] == {"violation": 1}
    assert report["chains"][0]["actions"][0]["policies"] == [
        {"backend": "native", "decision": "Deny"}
    ]


def test_direct_hook_denies_resource_when_signed_scope_is_empty(tmp_path, monkeypatch):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.claude_code_report import build_claude_code_report

    keys = tmp_path / "keys"
    private_key, _public_key = generate_keypair(keys_dir=keys)
    mission = MissionPassport(
        agent_id="missing-scope",
        mission="do not infer resource authority",
        allowed_tools=["Write"],
        resource_scope=[],
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=600)
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "missing-scope")

    output = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Write",
            tool_input={
                "file_path": str(tmp_path / "would-have-been-unrestricted.txt"),
                "content": "blocked\n",
            },
            suffix="missing-scope",
        ),
        keys_dir=keys,
    )

    assert "resource_scope is missing or empty" in _deny_reason(output)
    report = build_claude_code_report(chain_dir=chain_dir, keys_dir=keys)
    assert report["totals"]["verdicts"] == {"violation": 1}
    assert report["chains"][0]["actions"][0]["policies"] == [
        {"backend": "native", "decision": "Deny"}
    ]


def test_direct_hook_composes_signed_forbid_rules_policy(tmp_path, monkeypatch):
    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.claude_code_report import build_claude_code_report

    rules = [
        {
            "id": "personal_secret_like_argument",
            "forbid_when": {"arg_contains": ["api_key="]},
        }
    ]
    canonical = json.dumps(rules, sort_keys=True, separators=(",", ":"))
    policy = {
        "backend": "forbid_rules",
        "label": "profile-forbid-rules",
        "policy_inline": "",
        "policy_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "data_inline": rules,
    }
    keys = tmp_path / "keys"
    private_key, _public_key = generate_keypair(keys_dir=keys)
    mission = MissionPassport(
        agent_id="personal-secret",
        mission="deny secret-like action arguments",
        allowed_tools=["Write"],
        resource_scope=[str(tmp_path), f"{tmp_path}/*"],
        cwd=str(tmp_path),
        max_tool_calls=10,
        max_duration_s=600,
        additional_policies=[policy],
    )
    token = issue_passport(mission, private_key, ttl_s=600)
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "personal-secret")

    output = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Write",
            tool_input={
                "file_path": str(tmp_path / "config.txt"),
                "content": "api_key=synthetic-value",
            },
            suffix="secret",
        ),
        keys_dir=keys,
    )

    assert "personal_secret_like_argument" in _deny_reason(output)
    report = build_claude_code_report(chain_dir=chain_dir, keys_dir=keys)
    assert report["chains"][0]["actions"][0]["policies"] == [
        {"backend": "native", "decision": "Allow"},
        {
            "backend": "forbid_rules",
            "decision": "Deny",
            "rule_id": "personal_secret_like_argument",
        },
    ]
    assert report["chains"][0]["actions"][0]["applied_rule"] == (
        "personal_secret_like_argument"
    )


def test_direct_hook_fails_closed_for_malformed_additional_policies_claim(
    tmp_path, monkeypatch
):
    from vibap.claude_code_hook import handle_pre_tool_use

    token = _issue_wildcard_test_passport(
        tmp_path,
        extra_claims={"additional_policies": "not-a-policy-list"},
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    monkeypatch.setenv("ARDUR_TRACE_ID", "malformed-policies")

    output = handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "README.md")},
            suffix="malformed-policy",
        ),
        keys_dir=tmp_path,
    )

    assert "unknown policy backend: invalid_additional_policies" in _deny_reason(output)


@pytest.mark.parametrize(
    "bad_tool_input",
    [
        "not_a_dict_string",
        12345,
        ["a", "list"],
        True,
    ],
)
def test_pre_tool_use_tolerates_non_dict_tool_input(
    tmp_path, monkeypatch, bad_tool_input
):
    """A non-dict ``tool_input`` must not crash the hook handler.

    Claude Code may emit any JSON value for ``tool_input`` under malformed or
    adversarial conditions. The hook must coerce it to an empty dict (fail
    safe) rather than raising ``ValueError`` from ``dict(non_dict)``. A crash
    here propagates as exit code 1 with a raw traceback on stderr, violating
    the project's empty-stderr / structured-output contract. Regression test
    for the bare ``dict(x or {})`` coercion replaced by an isinstance guard.
    """
    from vibap.claude_code_hook import handle_pre_tool_use

    token = _issue_wildcard_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    monkeypatch.setenv("ARDUR_TRACE_ID", "non-dict-tool-input")

    output = handle_pre_tool_use(
        {
            "session_id": "non-dict-tool-input",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-non-dict-input",
            "tool_input": bad_tool_input,
        },
        keys_dir=tmp_path,
    )

    # Must return a valid hook-protocol dict, not raise. With a wildcard
    # passport allowing Read, an empty (coerced) tool_input is permitted,
    # so the expected shape is {"continue": True, ...}. The regression is
    # the absence of a ValueError crash, not the specific decision.
    assert isinstance(output, dict)
    if "hookSpecificOutput" in output:
        hook_specific = output["hookSpecificOutput"]
        assert hook_specific.get("hookEventName") == "PreToolUse"
        assert hook_specific.get("permissionDecision") == "deny"
    else:
        assert output.get("continue") is True


def test_post_tool_use_tolerates_non_dict_tool_input_and_response(
    tmp_path, monkeypatch
):
    """PostToolUse must tolerate non-dict ``tool_input`` / ``tool_response``."""
    from vibap.claude_code_hook import handle_post_tool_use

    token = _issue_wildcard_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    monkeypatch.setenv("ARDUR_TRACE_ID", "non-dict-post")

    output = handle_post_tool_use(
        {
            "session_id": "non-dict-post",
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_use_id": "tool-non-dict-post",
            "tool_input": "not_a_dict",
            "tool_response": 42,
        },
        keys_dir=tmp_path,
    )

    # PostToolUse returns {"continue": True} on non-blocking paths; it must
    # not raise regardless of tool_input / tool_response shape.
    assert isinstance(output, dict)


def test_direct_hook_fails_closed_for_oversized_budget_chain(tmp_path, monkeypatch):
    from vibap import claude_code_hook as hook

    token = _issue_wildcard_test_passport(tmp_path)
    chain_dir = tmp_path / "chains"
    receipt_file = chain_dir / "oversized-budget-chain" / "receipts.jsonl"
    receipt_file.parent.mkdir(parents=True)
    receipt_file.write_bytes(b"x" * 17)
    monkeypatch.setattr(hook, "HOOK_STATE_MAX_BYTES", 16)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "oversized-budget-chain")

    output = hook.handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "README.md")},
            suffix="oversized-chain",
        ),
        keys_dir=tmp_path,
    )

    assert _deny_reason(output) == (
        "ardur: blocked - signed receipt chain is unavailable or invalid"
    )


def test_direct_hook_reuses_verified_state_and_detects_same_size_tamper(
    tmp_path, monkeypatch
):
    from vibap import claude_code_hook as hook
    from vibap import receipt

    token = _issue_wildcard_test_passport(tmp_path)
    chain_dir = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))
    monkeypatch.setenv("ARDUR_TRACE_ID", "cached-budget-chain")

    first = hook.handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "one.txt")},
            suffix="cached-one",
        ),
        keys_dir=tmp_path,
    )
    assert first["continue"] is True

    verify_calls = 0
    original_verify_chain = receipt.verify_chain

    def counted_verify_chain(*args, **kwargs):
        nonlocal verify_calls
        verify_calls += 1
        return original_verify_chain(*args, **kwargs)

    monkeypatch.setattr(receipt, "verify_chain", counted_verify_chain)
    second = hook.handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "two.txt")},
            suffix="cached-two",
        ),
        keys_dir=tmp_path,
    )
    assert second["continue"] is True
    assert verify_calls == 0

    receipt_file = chain_dir / "cached-budget-chain" / "receipts.jsonl"
    raw = receipt_file.read_bytes()
    replacement = b"f" if raw[:1] != b"f" else b"e"
    receipt_file.write_bytes(replacement + raw[1:])

    tampered = hook.handle_pre_tool_use(
        _pre_hook_input(
            tool_name="Read",
            tool_input={"file_path": str(tmp_path / "three.txt")},
            suffix="cached-three",
        ),
        keys_dir=tmp_path,
    )
    assert _deny_reason(tampered) == (
        "ardur: blocked - signed receipt chain is unavailable or invalid"
    )
    assert verify_calls == 1


def _issue_wildcard_test_passport(
    tmp_path: Path,
    *,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="test Claude Code trace path containment",
        allowed_tools=["*"],
        forbidden_tools=[],
        resource_scope=["**"],
        max_tool_calls=20,
        max_duration_s=600,
    )
    claims = dict(extra_claims or {})
    jti_override = claims.pop("jti", None)
    token = issue_passport(
        mission,
        private_key,
        ttl_s=3600,
        extra_claims=claims,
    )
    if not isinstance(jti_override, str):
        return token
    payload = jwt.decode(token, options={"verify_signature": False})
    payload["jti"] = jti_override
    return jwt.encode(payload, private_key, algorithm="ES256")


def _write_child_policy_registry(
    path: Path,
    *,
    agent_type: str,
    allowed_tools: list[str],
    resource_scope: list[str],
    max_tool_calls: int = 2,
) -> None:
    path.write_text(
        json.dumps(
            {
                "schema_version": "ardur.claude_code.child_policies.v1",
                "agent_types": {
                    agent_type: {
                        "child_agent_id": f"claude-code:{agent_type}",
                        "mission": f"perform bounded {agent_type} work",
                        "allowed_tools": allowed_tools,
                        "resource_scope": resource_scope,
                        "max_tool_calls": max_tool_calls,
                        "ttl_s": 120,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)


def _exercise_receipt_lock_and_subagent_sinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    token: str,
) -> Path:
    chain_dir = tmp_path / "chain"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(chain_dir))

    from vibap.claude_code_hook import (
        handle_post_tool_use,
        handle_pre_tool_use,
        handle_subagent_start,
    )

    pre_output = handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_read_1",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
        },
        keys_dir=tmp_path,
    )
    assert pre_output["continue"] is True

    post_output = handle_post_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_read_1",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
            "tool_response": {"content": "hello"},
        },
        keys_dir=tmp_path,
    )
    assert post_output == {"continue": True}

    start_output = handle_subagent_start(
        {
            "session_id": "sess-1",
            "hook_event_name": "SubagentStart",
            "agent_id": "agent-child-1",
            "agent_type": "Explore",
        },
        keys_dir=tmp_path,
    )
    assert start_output["hookSpecificOutput"]["hookEventName"] == "SubagentStart"
    return chain_dir


def _assert_chain_artifacts_are_single_nested_trace(chain_dir: Path) -> Path:
    receipts = list(chain_dir.rglob("receipts.jsonl"))
    locks = list(chain_dir.rglob(".lock"))
    registries = list(chain_dir.rglob("subagents.jsonl"))
    assert len(receipts) == 1
    assert len(locks) == 1
    assert len(registries) == 1

    trace_dir = receipts[0].parent
    assert trace_dir.resolve().parent == chain_dir.resolve()
    assert locks[0].parent == trace_dir
    assert registries[0].parent == trace_dir
    assert (chain_dir / "receipts.jsonl").exists() is False
    assert (chain_dir / ".lock").exists() is False
    assert (chain_dir / "subagents.jsonl").exists() is False
    assert len(receipts[0].read_text(encoding="utf-8").splitlines()) == 3
    assert len(registries[0].read_text(encoding="utf-8").splitlines()) == 1
    return trace_dir


def test_loads_passport_from_env_var_path(tmp_path, monkeypatch):
    token, _ = _issue_test_passport(tmp_path)
    passport_file = tmp_path / "active.jwt"
    passport_file.write_text(token, encoding="utf-8")
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", str(passport_file))
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))

    claims = load_active_passport(keys_dir=tmp_path)
    assert claims["sub"] == "alice"
    assert claims["mission"] == "test mission"


def test_loads_passport_from_literal_jwt_in_env_var(tmp_path, monkeypatch):
    token, _ = _issue_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))

    claims = load_active_passport(keys_dir=tmp_path)
    assert claims["sub"] == "alice"


def test_returns_error_when_no_passport_anywhere(tmp_path, monkeypatch):
    # Pre-generate the keypair so the missing-keys path is not the failure
    # mode being tested; the failure being tested here is "no passport".
    generate_keypair(keys_dir=tmp_path)
    monkeypatch.delenv("ARDUR_MISSION_PASSPORT", raising=False)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))

    with pytest.raises(MissionLoadError) as exc_info:
        load_active_passport(keys_dir=tmp_path)
    assert "no active mission passport" in str(exc_info.value).lower()


def test_returns_error_on_signature_mismatch(tmp_path, monkeypatch):
    token, _ = _issue_test_passport(tmp_path)
    # Pre-generate a DIFFERENT keypair under other_keys so load_public_key
    # returns a non-matching public key. (VIBAP_HOME is not load-bearing
    # here because the passport is delivered as a literal JWT via the env
    # var; only keys_dir affects which public key verify_passport sees.)
    other_keys = tmp_path / "other"
    other_keys.mkdir()
    generate_keypair(keys_dir=other_keys)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(other_keys))

    with pytest.raises(MissionLoadError) as exc_info:
        load_active_passport(keys_dir=other_keys)
    assert (
        "signature" in str(exc_info.value).lower()
        or "verify" in str(exc_info.value).lower()
    )


def test_empty_vibap_home_falls_back_to_default_home(tmp_path, monkeypatch):
    # VIBAP_HOME="" must NOT be interpreted as "use cwd"; the loader should
    # treat it the same as unset and fall through to DEFAULT_HOME.
    generate_keypair(keys_dir=tmp_path)
    monkeypatch.delenv("ARDUR_MISSION_PASSPORT", raising=False)
    monkeypatch.setenv("VIBAP_HOME", "")  # explicit empty string
    # Other tests may materialize the process-level default under the repo
    # CWD. Give this fallback assertion an empty default home of its own.
    monkeypatch.setattr(
        "vibap.claude_code_hook.DEFAULT_HOME", tmp_path / "default-home"
    )

    with pytest.raises(MissionLoadError) as exc_info:
        load_active_passport(keys_dir=tmp_path)
    # The error here is "no passport" (the loader didn't crash on empty
    # string and didn't find a passport in CWD/.vibap).
    assert "no active mission passport" in str(exc_info.value).lower()


def test_jwt_heuristic_does_not_misclassify_path_starting_with_ey(
    tmp_path, monkeypatch
):
    # A path-like value starting with "ey" but not "eyJ" must be treated
    # as a path, not a literal JWT. Without keys we expect either a
    # missing-keys MissionLoadError or a no-passport MissionLoadError —
    # never an "all candidate passports failed verification" error
    # (which would mean the loader tried to decode the path as a JWT).
    generate_keypair(keys_dir=tmp_path)
    fake_path = tmp_path / "eya_relative_file.json"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", str(fake_path))
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))

    with pytest.raises(MissionLoadError) as exc_info:
        load_active_passport(keys_dir=tmp_path)
    msg = str(exc_info.value).lower()
    assert "no active mission passport" in msg
    assert "failed verification" not in msg


def test_empty_chain_returns_none(tmp_path):
    state = ChainState(chain_dir=tmp_path, trace_id="trace-1")
    assert previous_receipt_hash(state) is None


def test_single_entry_returns_its_hash(tmp_path):
    state = ChainState(chain_dir=tmp_path, trace_id="trace-1")
    fake_jwt = "fake.signed.jwt"
    append_receipt(state, fake_jwt)
    expected = "sha-256:" + hashlib.sha256(fake_jwt.encode("utf-8")).hexdigest()
    assert previous_receipt_hash(state) == expected


def test_multi_entry_returns_last_hash(tmp_path):
    state = ChainState(chain_dir=tmp_path, trace_id="trace-1")
    append_receipt(state, "first.jwt.x")
    append_receipt(state, "second.jwt.y")
    append_receipt(state, "third.jwt.z")
    expected = "sha-256:" + hashlib.sha256("third.jwt.z".encode("utf-8")).hexdigest()
    assert previous_receipt_hash(state) == expected


def test_chain_per_trace_does_not_collide(tmp_path):
    state_a = ChainState(chain_dir=tmp_path, trace_id="trace-a")
    state_b = ChainState(chain_dir=tmp_path, trace_id="trace-b")
    append_receipt(state_a, "a-only.jwt")
    append_receipt(state_b, "b-only.jwt")
    assert (
        previous_receipt_hash(state_a)
        == "sha-256:" + hashlib.sha256("a-only.jwt".encode()).hexdigest()
    )
    assert (
        previous_receipt_hash(state_b)
        == "sha-256:" + hashlib.sha256("b-only.jwt".encode()).hexdigest()
    )


def test_child_receipt_summary_streams_chain_file(tmp_path, monkeypatch):
    state = ChainState(chain_dir=tmp_path, trace_id="trace-stream")
    state.trace_dir.mkdir(parents=True)

    def unsigned_jwt(claims: dict[str, Any]) -> str:
        def encode(segment: dict[str, Any]) -> str:
            encoded = base64.urlsafe_b64encode(
                json.dumps(segment, sort_keys=True, separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            return encoded.rstrip(b"=").decode("ascii")

        return f"{encode({'alg': 'none', 'typ': 'JWT'})}.{encode(claims)}."

    matching = unsigned_jwt(
        {
            "tool": "Read",
            "verdict": "compliant",
            "measurements": {
                "claude_code": {
                    "claude_agent_id": "agent-child-1",
                    "transcript_path": "/tmp/child-transcript.jsonl",
                }
            },
        }
    )
    ignored_lifecycle = unsigned_jwt(
        {
            "tool": "SubagentStop",
            "measurements": {"claude_code": {"claude_agent_id": "agent-child-1"}},
        }
    )
    state.file.write_text(f"{matching}\n{ignored_lifecycle}\n", encoding="utf-8")

    original_read_text = Path.read_text

    def fail_read_text(self, *args, **kwargs):
        if self == state.file:
            raise AssertionError("child receipt summary must stream the chain file")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_read_text)

    summary = _summarize_child_receipts_unverified(
        state=state,
        agent_id="agent-child-1",
    )

    assert summary == {"receipt_count": 1, "tools": {"Read": 1}, "violations": 0}


@pytest.mark.parametrize(
    "bad_trace_id",
    [".", "..", "bad/trace", r"bad\trace", "/tmp/absolute-out", "bad trace"],
)
def test_unsafe_env_trace_ids_do_not_escape_or_collapse_chain_paths_across_hook_sinks(
    tmp_path,
    monkeypatch,
    bad_trace_id: str,
):
    token = _issue_wildcard_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_TRACE_ID", bad_trace_id)

    chain_dir = _exercise_receipt_lock_and_subagent_sinks(tmp_path, monkeypatch, token)

    assert not (tmp_path / "receipts.jsonl").exists()
    assert not (tmp_path / ".lock").exists()
    assert not (tmp_path / "subagents.jsonl").exists()
    trace_dir = _assert_chain_artifacts_are_single_nested_trace(chain_dir)
    assert trace_dir.name != bad_trace_id
    assert "/" not in trace_dir.name
    assert "\\" not in trace_dir.name


def test_unsafe_passport_jti_fallback_material_is_contained_and_single_segment(
    tmp_path, monkeypatch
):
    cases = {
        "dotdot": "../passport-out",
        "slash": "bad/trace",
        "backslash": r"bad\trace",
        "absolute": str(tmp_path / "absolute-out"),
        "space": "bad trace",
    }
    for name, bad_jti in cases.items():
        case_dir = tmp_path / name
        case_dir.mkdir()
        token = _issue_wildcard_test_passport(case_dir, extra_claims={"jti": bad_jti})
        monkeypatch.delenv("ARDUR_TRACE_ID", raising=False)

        chain_dir = _exercise_receipt_lock_and_subagent_sinks(
            case_dir, monkeypatch, token
        )

        assert not (case_dir / "receipts.jsonl").exists()
        assert not (case_dir / ".lock").exists()
        assert not (case_dir / "subagents.jsonl").exists()
        trace_dir = _assert_chain_artifacts_are_single_nested_trace(chain_dir)
        assert trace_dir.name.startswith("trace-")
        assert "/" not in trace_dir.name
        assert "\\" not in trace_dir.name
        assert trace_dir.name not in {
            ".",
            "..",
            "bad",
            "trace",
            "passport-out",
            "absolute-out",
        }


def test_safe_dot_containing_env_trace_id_is_preserved_as_single_segment(
    tmp_path, monkeypatch
):
    token = _issue_wildcard_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_TRACE_ID", "trace.v1-alpha_2")

    chain_dir = _exercise_receipt_lock_and_subagent_sinks(tmp_path, monkeypatch, token)

    trace_dir = _assert_chain_artifacts_are_single_nested_trace(chain_dir)
    assert trace_dir.name == "trace.v1-alpha_2"


def test_resolve_chain_state_rejects_path_material_before_artifact_creation(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    from vibap.claude_code_hook import resolve_chain_state

    unsafe_trace_ids = [
        ".",
        "..",
        "bad/trace",
        r"bad\trace",
        str(tmp_path / "absolute-out"),
        "bad trace",
    ]
    for trace_id in unsafe_trace_ids:
        with pytest.raises(ValueError):
            resolve_chain_state(trace_id=trace_id)

    assert not (tmp_path / "receipts.jsonl").exists()
    assert not (tmp_path / ".lock").exists()
    assert not (tmp_path / "subagents.jsonl").exists()
    assert not (tmp_path / "chain").exists()


def test_allow_path_returns_continue_true_and_chains_receipt(tmp_path, monkeypatch):
    token, _ = _issue_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    from vibap.claude_code_hook import handle_pre_tool_use

    hook_input = {
        "session_id": "sess-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/x.txt"},
    }
    output = handle_pre_tool_use(hook_input, keys_dir=tmp_path)

    assert output["continue"] is True
    assert "receipt" in output["systemMessage"].lower()

    # Receipt was appended to the chain.
    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = receipts[0].read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1

    # First receipt in a fresh chain must have parent_receipt_hash=None
    # (signals "root receipt"). Inspect the JWT claims without verifying
    # the signature — the test isn't asserting receipt validity here, just
    # the chain semantics.
    import jwt as pyjwt

    claims = pyjwt.decode(lines[0].strip(), options={"verify_signature": False})
    assert claims.get("parent_receipt_hash") is None

    # C1: content-class telemetry fields are backfilled into the signed
    # receipt payload. content_class and content_provenance survive from the
    # mapper; instruction_bearing is the bool from the mapper.
    assert claims.get("content_class") == "user_input"
    assert claims.get("content_provenance") == {"source": "claude_code_tool_input"}
    assert claims.get("instruction_bearing") is False

    # C2: step_id carries the ":pre" phase suffix to disambiguate from
    # the Post receipt for the same call.
    assert claims.get("step_id", "").endswith(":pre")

    # C3: the signed receipt preserves the actual backend decision reason,
    # rather than falling back to a synthetic hook-level summary.
    assert claims.get("policy_decisions") == [
        {"backend": "native", "decision": "Allow", "reason": "within scope"}
    ]


def test_wildcard_parent_still_denies_agent_without_child_policy(tmp_path, monkeypatch):
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="observe subagent launch",
        allowed_tools=["*"],
        forbidden_tools=[],
        resource_scope=["**"],
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    from vibap.claude_code_hook import handle_pre_tool_use
    from vibap.claude_code_report import build_claude_code_report

    output = handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Agent",
            "tool_use_id": "agent-without-child-policy",
            "tool_input": {
                "agent_type": "general-purpose",
                "description": "Read README title",
                "prompt": "Use Read to inspect README.md",
            },
        },
        keys_dir=tmp_path,
    )

    assert "child policy" in _deny_reason(output).lower()
    report = build_claude_code_report(
        home=tmp_path,
        chain_dir=tmp_path / "chain",
        keys_dir=tmp_path,
        verify_expiry=False,
    )
    assert report["totals"]["dispatch_count"] == 1
    assert report["totals"]["verdicts"] == {"violation": 1}
    assert report["totals"]["dispatch_launch_count"] == 1
    assert report["totals"]["dispatch_observation_count"] == 0
    assert report["totals"]["dispatch_receipt_count"] == 1
    assert report["totals"]["tools"] == {"Agent": 1}
    assert report["totals"]["side_effect_classes"] == {"subagent_launch": 1}


def test_empty_claude_code_report_includes_local_next_steps(tmp_path):
    from vibap.claude_code_report import build_claude_code_report

    report = build_claude_code_report(
        home=tmp_path,
        chain_dir=tmp_path / "missing-chain",
        keys_dir=tmp_path / "keys",
        verify_expiry=False,
    )

    assert report["chain_count"] == 0
    assert report["receipt_count"] == 0
    assert report["home"] == "<CLAUDE_CODE_HOME>"
    assert report["chain_dir"] == "<ARDUR_CLAUDE_CODE_CHAIN>"
    assert report["keys_dir"] == "<ARDUR_KEYS>"
    report_text = json.dumps(report, sort_keys=True)
    assert str(tmp_path) not in report_text
    assert "<ABSOLUTE_PATH:" not in report_text
    steps = report["next_steps"]
    assert [step["action"] for step in steps] == [
        "configure_claude_code_protection",
        "run_claude_code_with_plugin",
        "rerun_receipt_report",
    ]
    rendered_steps = repr(steps)
    assert "ardur protect claude-code" in rendered_steps
    assert "claude --plugin-dir" in rendered_steps
    assert "ardur claude-code-report" in rendered_steps
    assert "<your-project>" in rendered_steps
    assert "<ardur-home>" in rendered_steps
    assert "<claude-code-plugin>" in rendered_steps
    assert str(tmp_path) not in rendered_steps


def test_empty_claude_code_report_human_output_prints_next_steps(tmp_path, capsys):
    import argparse

    from vibap.cli import cmd_claude_code_report

    exit_code = cmd_claude_code_report(
        argparse.Namespace(
            home=tmp_path,
            chain_dir=tmp_path / "missing-chain",
            keys_dir=tmp_path / "keys",
            verify_expiry=False,
            json=False,
        )
    )

    assert exit_code == 0
    output = capsys.readouterr().out
    assert "Ardur Claude Code receipt report: 0 receipts across 0 chains" in output
    assert "Next steps:" in output
    assert "ardur protect claude-code" in output
    assert "claude --plugin-dir" in output
    assert "ardur claude-code-report" in output
    next_steps_output = output.split("Next steps:", 1)[1]
    assert str(tmp_path) not in output
    assert "<ABSOLUTE_PATH:" not in output
    assert str(tmp_path) not in next_steps_output


def test_subagent_lifecycle_receipts_and_report_exact_bound_attribution(
    tmp_path, monkeypatch
):
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="observe child lifecycle",
        allowed_tools=["Agent", "Read"],
        forbidden_tools=[],
        resource_scope=["**"],
        max_tool_calls=20,
        max_duration_s=600,
        delegation_allowed=True,
        max_delegation_depth=1,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    policy_file = tmp_path / "child-policies.json"
    _write_child_policy_registry(
        policy_file,
        agent_type="Explore",
        allowed_tools=["Read"],
        resource_scope=["**"],
    )
    monkeypatch.setenv("ARDUR_CC_CHILD_POLICY_FILE", str(policy_file))

    child_transcript = tmp_path / "subagents" / "agent-child-1.jsonl"
    child_transcript.parent.mkdir()
    child_transcript.write_text('{"tool_use_id":"toolu_read_1"}\n', encoding="utf-8")
    parent_transcript = tmp_path / "parent.jsonl"
    parent_transcript.write_text("{}\n", encoding="utf-8")

    from vibap.claude_code_hook import (
        handle_pre_tool_use,
        handle_post_tool_use,
        handle_subagent_start,
        handle_subagent_stop,
    )
    from vibap.claude_code_report import build_claude_code_report

    dispatch_output = handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Agent",
            "tool_use_id": "toolu_agent_1",
            "tool_input": {
                "subagent_type": "Explore",
                "description": "bounded read",
                "prompt": "read the requested file",
            },
        },
        keys_dir=tmp_path,
    )
    assert dispatch_output["continue"] is True

    start_output = handle_subagent_start(
        {
            "session_id": "sess-1",
            "transcript_path": str(parent_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "SubagentStart",
            "agent_id": "agent-child-1",
            "agent_type": "Explore",
        },
        keys_dir=tmp_path,
    )
    assert start_output["hookSpecificOutput"]["hookEventName"] == "SubagentStart"
    assert "ardur_child_" in start_output["hookSpecificOutput"]["additionalContext"]

    handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "transcript_path": str(child_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "PreToolUse",
            "agent_id": "agent-child-1",
            "tool_name": "Read",
            "tool_use_id": "toolu_read_1",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
        },
        keys_dir=tmp_path,
    )
    handle_post_tool_use(
        {
            "session_id": "sess-1",
            "transcript_path": str(child_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "PostToolUse",
            "agent_id": "agent-child-1",
            "tool_name": "Read",
            "tool_use_id": "toolu_read_1",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
            "tool_response": {"content": "hello"},
        },
        keys_dir=tmp_path,
    )
    stop_output = handle_subagent_stop(
        {
            "session_id": "sess-1",
            "transcript_path": str(parent_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "SubagentStop",
            "agent_id": "agent-child-1",
            "agent_type": "Explore",
            "agent_transcript_path": str(child_transcript),
            "last_assistant_message": "done",
        },
        keys_dir=tmp_path,
    )
    assert stop_output == {"continue": True}

    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = [
        line.strip()
        for line in receipts[0].read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 5
    report = verify_offline_path(
        receipts[0], receipt_public_key=_public_key, chain_only=True
    )
    assert report["result"] == "verified_chain_only"
    import jwt as pyjwt

    claims = [pyjwt.decode(line, options={"verify_signature": False}) for line in lines]
    assert [claim["tool"] for claim in claims] == [
        "Agent",
        "SubagentStart",
        "Read",
        "Read",
        "SubagentStop",
    ]
    start_meta = claims[1]["measurements"]["claude_code"]
    assert start_meta["claude_agent_id"] == "agent-child-1"
    assert start_meta["actor_kind"] == "subagent"
    assert start_meta["attribution"]["mode"] == "exact"
    assert start_meta["authority_binding"]["binding_state"] == "bound"
    read_meta = claims[2]["measurements"]["claude_code"]
    assert read_meta["tool_use_id"] == "toolu_read_1"
    assert read_meta["actor_kind"] == "subagent"
    assert read_meta["attribution"]["mode"] == "exact"
    assert read_meta["authority_binding"]["binding_state"] == "bound"
    stop_meta = claims[-1]["measurements"]["claude_code"]
    assert stop_meta["final_response_hash"]["alg"] == "sha-256"
    assert stop_meta["child_receipt_summary"]["receipt_count"] == 2

    registry = list((tmp_path / "chain").rglob("subagents.jsonl"))
    assert len(registry) == 1
    assert len(registry[0].read_text(encoding="utf-8").splitlines()) == 2

    report = build_claude_code_report(
        home=tmp_path,
        chain_dir=tmp_path / "chain",
        keys_dir=tmp_path,
        verify_expiry=False,
    )
    assert report["chain_verification"]["ok"] is True
    assert report["totals"]["subagents_started"] == 1
    assert report["totals"]["subagents_stopped"] == 1
    assert report["coverage"]["per_child_attribution"] == "exact"
    assert report["totals"]["unattributed_tool_receipt_count"] == 0
    subagent = report["chains"][0]["subagents"][0]
    assert subagent["claude_agent_id"] == "agent-child-1"
    assert subagent["tool_receipt_count"] == 2
    assert subagent["tools"] == {"Read": 2}
    assert subagent["attribution_modes"] == {"exact": 2}
    assert subagent["binding_state"] == "closed"
    assert subagent["binding_states"] == {"bound": 1, "closed": 1}
    assert "agent_transcript_path" not in subagent
    assert report["coverage"]["child_binding_states"] == {"closed": 1}


def test_report_keeps_unmatched_child_tools_trace_only(tmp_path, monkeypatch):
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="do not guess child attribution",
        allowed_tools=["*"],
        forbidden_tools=[],
        resource_scope=["**"],
        max_tool_calls=20,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    child_transcript = tmp_path / "subagents" / "agent-child-2.jsonl"
    child_transcript.parent.mkdir()
    child_transcript.write_text('{"tool_use_id":"different_tool"}\n', encoding="utf-8")
    parent_transcript = tmp_path / "parent.jsonl"
    parent_transcript.write_text("{}\n", encoding="utf-8")

    from vibap.claude_code_hook import (
        handle_pre_tool_use,
        handle_subagent_start,
        handle_subagent_stop,
    )
    from vibap.claude_code_report import build_claude_code_report

    handle_subagent_start(
        {
            "session_id": "sess-1",
            "transcript_path": str(parent_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "SubagentStart",
            "agent_id": "agent-child-2",
            "agent_type": "Explore",
        },
        keys_dir=tmp_path,
    )
    handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "transcript_path": str(parent_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_use_id": "toolu_unmatched",
            "tool_input": {"file_path": str(tmp_path / "README.md")},
        },
        keys_dir=tmp_path,
    )
    handle_subagent_stop(
        {
            "session_id": "sess-1",
            "transcript_path": str(parent_transcript),
            "cwd": str(tmp_path),
            "hook_event_name": "SubagentStop",
            "agent_id": "agent-child-2",
            "agent_type": "Explore",
            "agent_transcript_path": str(child_transcript),
        },
        keys_dir=tmp_path,
    )

    report = build_claude_code_report(
        home=tmp_path,
        chain_dir=tmp_path / "chain",
        keys_dir=tmp_path,
        verify_expiry=False,
    )
    assert report["coverage"]["per_child_attribution"] == "trace_only"
    assert report["totals"]["unattributed_tool_receipt_count"] == 1
    assert (
        report["chains"][0]["unattributed_tool_receipts"][0]["tool_use_id"]
        == "toolu_unmatched"
    )
    assert report["coverage"]["child_binding_states"] == {"observed_only": 1}
    assert "agent_transcript_path" not in report["chains"][0]["subagents"][0]


def test_long_scoped_bash_command_is_not_denied_by_truncated_target(
    tmp_path, monkeypatch
):
    private_key, _public_key = generate_keypair(keys_dir=tmp_path)
    scope = tmp_path / "scope"
    nested = scope / "a" / "b" / "c" / "d"
    nested.mkdir(parents=True)
    mission = MissionPassport(
        agent_id="alice",
        mission="allow long scoped bash",
        allowed_tools=["Bash"],
        forbidden_tools=[],
        resource_scope=[str(scope), f"{scope}/*"],
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    from vibap.claude_code_hook import handle_pre_tool_use

    command = f"ls -la {nested} {nested} {nested} {nested}"
    assert len(command) > 128
    output = handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
        },
        keys_dir=tmp_path,
    )

    assert output["continue"] is True


def test_parallel_pre_tool_use_processes_serialize_receipt_chain(tmp_path):
    import os
    import subprocess
    import sys

    private_key, public_key = generate_keypair(keys_dir=tmp_path)
    mission = MissionPassport(
        agent_id="alice",
        mission="parallel subagent launch",
        allowed_tools=["Agent", "Read"],
        forbidden_tools=[],
        resource_scope=["**"],
        max_tool_calls=20,
        max_duration_s=600,
        delegation_allowed=True,
        max_delegation_depth=1,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    policy_file = tmp_path / "child-policies.json"
    _write_child_policy_registry(
        policy_file,
        agent_type="general-purpose",
        allowed_tools=["Read"],
        resource_scope=["**"],
    )
    repo_root = Path(__file__).resolve().parents[2]
    env = {
        **os.environ,
        "ARDUR_MISSION_PASSPORT": token,
        "VIBAP_HOME": str(tmp_path),
        "ARDUR_CC_HOOK_DIR": str(tmp_path / "chain"),
        "ARDUR_CC_CHILD_POLICY_FILE": str(policy_file),
        "PYTHONPATH": str(repo_root / "python"),
    }

    processes = []
    for index in range(5):
        hook_input = json.dumps(
            {
                "session_id": "sess-1",
                "hook_event_name": "PreToolUse",
                "tool_name": "Agent",
                "tool_use_id": f"parallel-agent-{index}",
                "tool_input": {
                    "agent_type": "general-purpose",
                    "description": f"parallel agent {index}",
                    "prompt": "Use a tool and write a short report.",
                },
            }
        )
        processes.append(
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "vibap.claude_code_hook",
                    "pre",
                    "--keys-dir",
                    str(tmp_path),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
        )
        processes[-1].stdin.write(hook_input)
        processes[-1].stdin.close()

    for process in processes:
        stdout = process.stdout.read()
        stderr = process.stderr.read()
        assert process.wait(timeout=10) == 0, stderr
        assert json.loads(stdout)["continue"] is True

    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = [
        line.strip()
        for line in receipts[0].read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 5

    from vibap.receipt import verify_chain

    verify_chain(lines, public_key, verify_expiry=False)
    report = verify_offline_path(
        receipts[0], receipt_public_key=public_key, chain_only=True
    )
    assert report["result"] == "verified_chain_only"


def test_deny_path_returns_continue_false_with_stop_reason(tmp_path, monkeypatch):
    # Reuse the canonical test helper; it already sets forbidden_tools=["Bash"].
    token, _ = _issue_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    from vibap.claude_code_hook import handle_pre_tool_use

    output = handle_pre_tool_use(
        {
            "session_id": "sess-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /"},
        },
        keys_dir=tmp_path,
    )

    assert "ardur:" in _deny_reason(output).lower()
    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = receipts[0].read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1

    # Audit trail: the appended receipt MUST carry a non-compliant verdict.
    # Inspect without verifying signature — we only care about chain semantics.
    import jwt as pyjwt

    claims = pyjwt.decode(lines[0].strip(), options={"verify_signature": False})
    assert claims.get("verdict") == "violation"
    assert claims.get("policy_decisions") == [
        {
            "backend": "native",
            "decision": "Deny",
            "reason": "tool 'Bash' is in forbidden_tools",
        }
    ]


def test_post_tool_use_chains_to_pre_and_records_result_hash(tmp_path, monkeypatch):
    token, _ = _issue_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    # First, run PreToolUse to seed the chain.
    from vibap.claude_code_hook import handle_pre_tool_use, handle_post_tool_use

    handle_pre_tool_use(
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/x.txt"},
        },
        keys_dir=tmp_path,
    )

    # Then PostToolUse for the same call.
    output = handle_post_tool_use(
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/x.txt"},
            "tool_response": {"content": "file body", "exit_code": 0},
        },
        keys_dir=tmp_path,
    )
    assert output == {"continue": True}
    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = receipts[0].read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2  # pre + post

    # Chain integrity: the post receipt must reference the pre receipt's
    # JWT hash as its parent. This is the core invariant the receipt chain
    # is built around — without it, an auditor cannot verify ordering.
    # parent_receipt_hash is stored as bare 64-char hex (no "sha-256:" prefix)
    # so that verify_chain can compare it directly against its own computed hash.
    import hashlib as _hashlib
    import jwt as pyjwt

    pre_jwt = lines[0].strip()
    post_jwt = lines[1].strip()
    expected_parent = _hashlib.sha256(pre_jwt.encode("utf-8")).hexdigest()
    pre_claims = pyjwt.decode(pre_jwt, options={"verify_signature": False})
    post_claims = pyjwt.decode(post_jwt, options={"verify_signature": False})
    assert post_claims.get("parent_receipt_hash") == expected_parent
    assert post_claims.get("verdict") == "compliant"
    # Result hash present and well-formed.
    rh = post_claims.get("result_hash")
    assert isinstance(rh, dict)
    assert rh.get("alg") == "sha-256"
    assert isinstance(rh.get("value"), str) and len(rh["value"]) == 64

    # C2: Pre and Post receipts MUST have distinct step_ids — the deterministic
    # base derivation hashes the same inputs, so without the phase suffix
    # they would collide on calls that fall in the same wall-clock second.
    assert pre_claims.get("step_id", "").endswith(":pre")
    assert post_claims.get("step_id", "").endswith(":post")
    assert pre_claims["step_id"] != post_claims["step_id"]

    # C1: content-class telemetry fields appear on the post receipt too.
    assert post_claims.get("content_class") == "user_input"
    assert post_claims.get("content_provenance") == {"source": "claude_code_tool_input"}
    assert post_claims.get("instruction_bearing") is False


def test_main_pre_reads_stdin_writes_stdout(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys

    token, _ = _issue_test_passport(tmp_path)
    env = {**os.environ}
    env["ARDUR_MISSION_PASSPORT"] = token
    env["VIBAP_HOME"] = str(tmp_path)
    env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")

    hook_input = json.dumps(
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/x.txt"},
        }
    )
    repo_root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "vibap.claude_code_hook",
            "pre",
            "--keys-dir",
            str(tmp_path),
        ],
        input=hook_input,
        capture_output=True,
        text=True,
        env={**env, "PYTHONPATH": str(repo_root / "python")},
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    output = json.loads(result.stdout)
    assert output["continue"] is True


@pytest.mark.parametrize(
    ("stdin_payload", "condition", "expected_detail"),
    [
        (
            "{not-json",
            "claude_code_hook_input_malformed",
            "parsing failed at line 1, column 2",
        ),
        (
            "[1, 2, 3]",
            "claude_code_hook_input_not_object",
            "arrays, strings, numbers, booleans, and null are not accepted",
        ),
    ],
)
def test_claude_code_hook_cli_returns_structured_input_error_next_steps(
    tmp_path, stdin_payload, condition, expected_detail
):
    import os
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    env = {
        **os.environ,
        "HOME": str(tmp_path / "home"),
        "VIBAP_HOME": str(tmp_path / "ardur-home"),
        "ARDUR_CC_HOOK_DIR": str(tmp_path / "chain"),
        "PYTHONPATH": str(repo_root / "python"),
    }
    env.pop("ARDUR_MISSION_PASSPORT", None)

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "vibap.cli",
            "claude-code-hook",
            "pre",
            "--keys-dir",
            str(tmp_path / "keys"),
        ],
        input=stdin_payload,
        text=True,
        capture_output=True,
        check=False,
        env=env,
        cwd=repo_root,
        timeout=20,
    )

    # Fail-safe: PreToolUse now returns exit 0 with a protocol-valid deny on
    # stdout so the host honours the block, and the diagnostic detail on stderr
    # so operators can still troubleshoot.
    assert completed.returncode == 0
    output = json.loads(completed.stdout)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    stderr_output = json.loads(completed.stderr.strip())
    assert stderr_output["ok"] is False
    assert stderr_output["error"] == condition
    assert stderr_output["condition"] == condition
    assert expected_detail in stderr_output["detail"]
    assert [step["action"] for step in stderr_output["next_steps"]] == [
        "configure_claude_code_protection",
        "rerun_with_hook_event_json_file",
    ]
    output_text = json.dumps(stderr_output, sort_keys=True)
    assert (
        "ardur protect claude-code --scope <your-project> --home <ardur-home>"
        in output_text
    )
    assert (
        "ardur claude-code-hook pre --keys-dir <keys-dir> < <claude-code-hook-event-json-file>"
        in output_text
    )
    assert "Traceback" not in output_text
    assert stdin_payload not in output_text
    assert str(tmp_path) not in output_text


def test_main_rejects_oversize_stdin(monkeypatch, capsys):
    import io

    from vibap import claude_code_hook as hook_module

    payload = '{"x":"' + ("a" * (hook_module.HOOK_INPUT_MAX_CHARS + 1)) + '"}'
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))

    rc = hook_module.main(["pre"])

    captured = capsys.readouterr()
    # Fail-safe: exit 0 with a protocol-valid deny so the host honours the block.
    assert rc == 0
    assert "hook input exceeds" in captured.err
    stdout_output = json.loads(captured.out)
    assert stdout_output["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_main_pre_crash_emits_fail_safe_deny(monkeypatch, capsys):
    """A handler crash must emit a protocol-valid deny with exit 0.

    If the host treats exit 1 as a non-blocking error, returning exit 1 on a
    crash would silently bypass governance.  The fail-safe path must deny.
    """
    import io

    from vibap import claude_code_hook as hook_module

    def _crashing_handler(_hook_input, *, keys_dir=None):
        raise RuntimeError("boom")

    monkeypatch.setattr(
        hook_module, "_handle_pre_tool_use_daemon_first", _crashing_handler
    )
    monkeypatch.setattr(
        "sys.stdin", io.StringIO('{"tool_name": "Read", "tool_input": {}}')
    )

    rc = hook_module.main(["pre"])

    captured = capsys.readouterr()
    assert rc == 0
    assert "hook handler crashed" in captured.err
    output = json.loads(captured.out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (
        "could not be processed safely"
        in output["hookSpecificOutput"]["permissionDecisionReason"]
    )


def test_main_post_crash_emits_fail_safe_continue(monkeypatch, capsys):
    """PostToolUse crashes should not produce a traceback on stderr."""
    import io

    from vibap import claude_code_hook as hook_module

    def _crashing_handler(_hook_input, *, keys_dir=None):
        raise RuntimeError("boom")

    monkeypatch.setattr(hook_module, "handle_post_tool_use", _crashing_handler)
    monkeypatch.setattr(
        "sys.stdin", io.StringIO('{"tool_name": "Read", "tool_input": {}}')
    )

    rc = hook_module.main(["post"])

    captured = capsys.readouterr()
    assert rc == 0
    assert "hook handler crashed" in captured.err
    output = json.loads(captured.out)
    assert output == {"continue": True}


def test_main_pre_non_serializable_output_emits_fail_safe_deny(monkeypatch, capsys):
    """If json.dumps fails on the handler output, fall back to deny."""
    import io

    from vibap import claude_code_hook as hook_module

    class _NotSerializable:
        pass

    def _bad_output_handler(_hook_input, *, keys_dir=None):
        return {"bad": _NotSerializable()}

    monkeypatch.setattr(
        hook_module, "_handle_pre_tool_use_daemon_first", _bad_output_handler
    )
    monkeypatch.setattr(
        "sys.stdin", io.StringIO('{"tool_name": "Read", "tool_input": {}}')
    )

    rc = hook_module.main(["pre"])

    captured = capsys.readouterr()
    assert rc == 0
    output = json.loads(captured.out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_pre_daemon_first_uses_daemon_output(tmp_path, monkeypatch):
    from vibap import claude_code_daemon_client as daemon_client_module
    from vibap import claude_code_hook as hook_module

    monkeypatch.setattr(
        daemon_client_module,
        "dispatch_pre_tool_use",
        lambda hook_input, *, keys_dir=None: {
            "continue": True,
            "systemMessage": "ardur: daemon pre hook",
        },
    )

    def _local_should_not_run(*_args, **_kwargs):
        raise AssertionError(
            "local pre handler should not run when daemon returns output"
        )

    monkeypatch.setattr(hook_module, "handle_pre_tool_use", _local_should_not_run)
    output = hook_module._handle_pre_tool_use_daemon_first(
        {"tool_name": "Read", "tool_input": {"file_path": "/tmp/x.txt"}},
        keys_dir=tmp_path,
    )
    assert output["continue"] is True
    assert output["systemMessage"] == "ardur: daemon pre hook"


def test_pre_daemon_first_bypasses_daemon_for_child_policy(tmp_path, monkeypatch):
    from vibap import claude_code_daemon_client as daemon_client_module
    from vibap import claude_code_hook as hook_module

    monkeypatch.setenv("ARDUR_CC_CHILD_POLICY_FILE", str(tmp_path / "children.json"))

    calls = 0

    def _daemon_must_not_run(_hook_input, *, keys_dir=None):
        nonlocal calls
        calls += 1
        return {
            "continue": True,
            "systemMessage": "ardur: stale parent-only daemon",
        }

    monkeypatch.setattr(
        daemon_client_module, "dispatch_pre_tool_use", _daemon_must_not_run
    )
    monkeypatch.setattr(
        hook_module,
        "handle_pre_tool_use",
        lambda hook_input, *, keys_dir=None: {
            "continue": True,
            "systemMessage": "ardur: child-aware local hook",
        },
    )

    output = hook_module._handle_pre_tool_use_daemon_first(
        {"tool_name": "Agent", "tool_input": {"subagent_type": "Explore"}},
        keys_dir=tmp_path,
    )
    assert output["systemMessage"] == "ardur: child-aware local hook"
    assert calls == 0


def test_pre_daemon_first_falls_back_when_daemon_unavailable(tmp_path, monkeypatch):
    from vibap import claude_code_daemon_client as daemon_client_module
    from vibap import claude_code_hook as hook_module

    monkeypatch.setattr(
        daemon_client_module,
        "dispatch_pre_tool_use",
        lambda hook_input, *, keys_dir=None: None,
    )

    observed: dict[str, Any] = {}

    def _local_fallback(hook_input, *, keys_dir=None):
        observed["tool_name"] = hook_input["tool_name"]
        observed["keys_dir"] = keys_dir
        return {"continue": True, "systemMessage": "ardur: local fallback"}

    monkeypatch.setattr(hook_module, "handle_pre_tool_use", _local_fallback)
    output = hook_module._handle_pre_tool_use_daemon_first(
        {"tool_name": "Read", "tool_input": {"file_path": "/tmp/fallback.txt"}},
        keys_dir=tmp_path,
    )
    assert output == {"continue": True, "systemMessage": "ardur: local fallback"}
    assert observed == {"tool_name": "Read", "keys_dir": tmp_path}


def test_pre_daemon_first_falls_back_when_daemon_output_is_malformed(
    tmp_path, monkeypatch
):
    from vibap import claude_code_daemon_client as daemon_client_module
    from vibap import claude_code_hook as hook_module

    monkeypatch.setattr(
        daemon_client_module,
        "dispatch_pre_tool_use",
        lambda hook_input, *, keys_dir=None: {
            "ok": True,
            "output": {"not": "hook-output"},
        },
    )

    observed: dict[str, Any] = {}

    def _local_fallback(hook_input, *, keys_dir=None):
        observed["tool_name"] = hook_input["tool_name"]
        observed["keys_dir"] = keys_dir
        return {
            "continue": True,
            "systemMessage": "ardur: local fallback from malformed daemon output",
        }

    monkeypatch.setattr(hook_module, "handle_pre_tool_use", _local_fallback)
    output = hook_module._handle_pre_tool_use_daemon_first(
        {"tool_name": "Read", "tool_input": {"file_path": "/tmp/malformed.txt"}},
        keys_dir=tmp_path,
    )
    assert output == {
        "continue": True,
        "systemMessage": "ardur: local fallback from malformed daemon output",
    }
    assert observed == {"tool_name": "Read", "keys_dir": tmp_path}


def test_claude_daemon_hook_import_topology_is_acyclic():
    package_root = Path(__file__).resolve().parents[1] / "vibap"
    modules = {
        "claude_code_daemon",
        "claude_code_daemon_client",
        "claude_code_hook",
    }
    edges: set[tuple[str, str]] = set()

    for module_name in modules:
        tree = ast.parse(
            (package_root / f"{module_name}.py").read_text(encoding="utf-8")
        )
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or node.level != 1:
                continue
            if node.module in modules:
                edges.add((module_name, node.module))
            elif node.module is None:
                for alias in node.names:
                    if alias.name in modules:
                        edges.add((module_name, alias.name))

    assert ("claude_code_daemon", "claude_code_hook") in edges
    assert ("claude_code_daemon", "claude_code_daemon_client") in edges
    assert ("claude_code_hook", "claude_code_daemon_client") in edges
    assert ("claude_code_hook", "claude_code_daemon") not in edges

    cycle_edges = [edge for edge in edges if (edge[1], edge[0]) in edges]
    assert cycle_edges == []


def test_claude_daemon_preserves_client_compatibility_exports():
    from vibap import claude_code_daemon as daemon_module
    from vibap import claude_code_daemon_client as client_module

    constants = (
        "DAEMON_ENABLE_ENV_VAR",
        "DAEMON_SOCKET_ENV_VAR",
        "DAEMON_TIMEOUT_MS_ENV_VAR",
    )
    for name in constants:
        assert getattr(daemon_module, name) == getattr(client_module, name)

    functions = (
        "daemon_enabled",
        "dispatch_pre_tool_use",
        "extract_valid_pre_tool_use_output",
        "is_valid_pre_tool_use_output",
        "resolve_daemon_socket_path",
    )
    for name in functions:
        assert getattr(daemon_module, name) is getattr(client_module, name)


def test_daemon_benchmark_helper_returns_duration_samples(tmp_path, monkeypatch):
    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    result = daemon_module.benchmark_pre_tool_use_hot_path(
        hook_input={"tool_name": "Read", "tool_input": {"file_path": "/tmp/bench.txt"}},
        keys_dir=tmp_path,
        iterations=3,
    )
    samples = result["durations_ms"]
    assert isinstance(samples, list)
    assert len(samples) == 3
    assert all(sample >= 0 for sample in samples)
    assert result["p95_ms"] >= 0


def test_dispatch_pre_tool_use_rejects_malformed_ok_envelope(tmp_path, monkeypatch):
    import os
    import socket
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    socket_parent = Path(
        f"/tmp/ardur-daemon-malformed-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "1")
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS", _TEST_DAEMON_TIMEOUT_MS)

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}

    def _serve_malformed_response() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Allow enough time for client connect under CI scheduling jitter.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(b'{"ok":true,"output":{"not":"hook-output"}}\\n')
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_malformed_response, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        output = daemon_module.dispatch_pre_tool_use(
            {
                "session_id": "daemon-malformed-envelope-session",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/daemon-malformed-envelope.txt"},
                "tool_use_id": "daemon-malformed-envelope-call",
            },
            keys_dir=tmp_path,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert output is None
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_pre_daemon_first_end_to_end_unix_socket(tmp_path, monkeypatch):
    import os
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, private = _issue_test_passport(tmp_path)
    socket_parent = Path(f"/tmp/ardur-daemon-e2e-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "1")
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS", _TEST_DAEMON_TIMEOUT_MS)

    observed: dict[str, Any] = {}
    failures: list[Exception] = []

    def _serve() -> None:
        try:
            observed["handled"] = daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=2,
            )
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    for _ in range(100):
        if socket_path.exists():
            break
        time.sleep(0.01)
    assert socket_path.exists()

    output = None
    for _ in range(100):
        output = daemon_module.dispatch_pre_tool_use(
            {
                "session_id": "daemon-e2e-session",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/daemon-e2e.txt"},
                "tool_use_id": "daemon-e2e-call",
            },
            keys_dir=tmp_path,
        )
        if output is not None:
            break
        time.sleep(0.01)
    assert output is not None
    assert output["continue"] is True
    assert "ardur:" in output["systemMessage"].lower()

    second_output = daemon_module.dispatch_pre_tool_use(
        {
            "session_id": "daemon-e2e-session",
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/daemon-second.txt"},
            "tool_use_id": "daemon-second-call",
        },
        keys_dir=tmp_path,
    )
    assert second_output is not None and second_output["continue"] is True

    thread.join(timeout=5)
    assert not failures
    assert not thread.is_alive()
    assert observed["handled"] == 2
    if socket_path.exists():
        socket_path.unlink()
    if socket_parent.exists():
        socket_parent.rmdir()

    (journal,) = (tmp_path / "chain").rglob("receipts.jsonl")
    report = verify_offline_path(
        journal, receipt_public_key=private.public_key(), chain_only=True
    )
    assert report["result"] == "verified_chain_only"


def test_daemon_ignores_response_write_failures(tmp_path, monkeypatch):
    import os
    import socket
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    socket_parent = Path(
        f"/tmp/ardur-daemon-broken-pipe-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))

    def _always_raise(*_args, **_kwargs):
        raise BrokenPipeError("simulated client disconnect")

    monkeypatch.setattr(daemon_module, "_write_json_line", _always_raise)

    observed: dict[str, Any] = {}
    failures: list[Exception] = []

    def _serve() -> None:
        try:
            observed["handled"] = daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=1,
            )
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    for _ in range(100):
        if socket_path.exists():
            break
        time.sleep(0.01)
    assert socket_path.exists()

    connected = False
    for _ in range(100):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(str(socket_path))
                conn.sendall(
                    b'{"phase":"pre","hook_input":{"tool_name":"Read","tool_input":{"file_path":"/tmp/disconnect.txt"}}}\n'
                )
            connected = True
            break
        except ConnectionRefusedError:
            time.sleep(0.01)
    assert connected, "daemon socket never accepted connections"

    thread.join(timeout=5)
    assert not failures
    assert not thread.is_alive()
    assert observed["handled"] == 1

    if socket_path.exists():
        socket_path.unlink()
    if socket_parent.exists():
        socket_parent.rmdir()


def test_daemon_refuses_to_unlink_non_socket_stale_path(tmp_path):
    from vibap import claude_code_daemon as daemon_module

    stale_path = tmp_path / "not-a-socket.sock"
    stale_path.write_text("this is not a unix socket", encoding="utf-8")

    with pytest.raises(RuntimeError, match="non-socket"):
        daemon_module.serve_pre_tool_use_daemon(
            socket_path=stale_path,
            max_requests=1,
        )


def test_daemon_unlinks_stale_unix_socket_path(tmp_path):
    import os
    import socket
    import uuid

    from vibap import claude_code_daemon as daemon_module

    # AF_UNIX paths are short on macOS, so use /tmp rather than pytest's deep
    # tmp_path for this socket-specific regression.
    stale_path = Path(
        f"/tmp/ardur-stale-socket-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(stale_path))
    finally:
        server.close()

    try:
        assert stale_path.exists()
        daemon_module._unlink_only_if_socket(stale_path)
        assert not stale_path.exists()
    finally:
        if stale_path.exists():
            stale_path.unlink()


def test_daemon_cleanup_unlinks_stale_unix_socket_path(tmp_path):
    import os
    import socket
    import uuid

    from vibap import claude_code_daemon as daemon_module

    stale_path = Path(
        f"/tmp/ardur-stale-cleanup-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(stale_path))
    finally:
        server.close()

    try:
        assert stale_path.exists()
        daemon_module._cleanup_stale_socket(stale_path, timeout_s=0.001)
        assert not stale_path.exists()
    finally:
        if stale_path.exists():
            stale_path.unlink()


def test_daemon_socket_probe_treats_starting_listener_as_active(tmp_path):
    import os
    import socket
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    socket_path = Path(
        f"/tmp/ardur-starting-socket-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"
    )
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    observed = {"accepted": False}
    failures: list[Exception] = []
    server.bind(str(socket_path))

    def _listen_after_bind() -> None:
        try:
            time.sleep(0.05)
            server.listen(1)
            server.settimeout(1.0)
            conn, _ = server.accept()
            with conn:
                observed["accepted"] = True
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_listen_after_bind, daemon=True)
    thread.start()

    try:
        assert daemon_module._socket_path_is_active(socket_path, timeout_s=0.5)
        thread.join(timeout=2)
        assert not failures
        assert observed["accepted"]
    finally:
        server.close()
        thread.join(timeout=0.1)
        if socket_path.exists():
            socket_path.unlink()


def test_daemon_creates_private_socket_parent_when_missing(tmp_path, monkeypatch):
    import os
    import stat as stat_module
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    socket_parent = Path(
        f"/tmp/ardur-daemon-private-created-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_path = socket_parent / "hook.sock"
    assert not socket_parent.exists()

    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "1")
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS", _TEST_DAEMON_TIMEOUT_MS)

    observed: dict[str, Any] = {}
    failures: list[Exception] = []

    def _serve() -> None:
        try:
            observed["handled"] = daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=1,
            )
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        for _ in range(100):
            if socket_path.exists():
                break
            time.sleep(0.01)
        assert socket_path.exists()

        parent_mode = stat_module.S_IMODE(socket_parent.stat().st_mode)
        socket_mode = stat_module.S_IMODE(socket_path.stat().st_mode)
        assert parent_mode == 0o700
        assert socket_mode == 0o600

        output = None
        for _ in range(100):
            output = daemon_module.dispatch_pre_tool_use(
                {
                    "session_id": "daemon-private-session",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "/tmp/daemon-private.txt"},
                    "tool_use_id": "daemon-private-call",
                },
                keys_dir=tmp_path,
            )
            if output is not None:
                break
            if failures or not thread.is_alive():
                break
            time.sleep(0.01)
        assert output is not None
        assert output["continue"] is True

        thread.join(timeout=5)
        assert not failures
        assert not thread.is_alive()
        assert observed["handled"] == 1
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_daemon_refuses_preexisting_shared_socket_parent_without_chmod(tmp_path):
    import os
    import stat as stat_module
    import uuid

    from vibap import claude_code_daemon as daemon_module

    socket_path = Path(
        f"/tmp/ardur-daemon-shared-{os.getpid()}-{uuid.uuid4().hex[:8]}.sock"
    )
    tmp_dir = Path("/tmp")
    original_mode = stat_module.S_IMODE(tmp_dir.stat().st_mode)

    chmod_calls: list[tuple[str, int]] = []
    real_chmod = daemon_module.os.chmod

    def _tracking_chmod(path: os.PathLike[str] | str, mode: int) -> None:
        chmod_calls.append((str(path), mode))
        real_chmod(path, mode)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(daemon_module.os, "chmod", _tracking_chmod)
    try:
        with pytest.raises(RuntimeError, match="must already be private"):
            daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=1,
            )
    finally:
        monkeypatch.undo()

    assert not socket_path.exists()
    assert stat_module.S_IMODE(tmp_dir.stat().st_mode) == original_mode
    assert not chmod_calls


def test_daemon_refuses_to_replace_active_socket(tmp_path, monkeypatch):
    import os
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    socket_parent = Path(
        f"/tmp/ardur-daemon-active-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "1")
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS", _TEST_DAEMON_TIMEOUT_MS)

    observed: dict[str, Any] = {}
    failures: list[Exception] = []

    def _serve() -> None:
        try:
            observed["handled"] = daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=2,
            )
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        for _ in range(100):
            if socket_path.exists():
                break
            time.sleep(0.01)
        assert socket_path.exists()

        with pytest.raises(RuntimeError, match="active daemon socket"):
            daemon_module.serve_pre_tool_use_daemon(
                socket_path=socket_path,
                keys_dir=tmp_path,
                max_requests=1,
            )

        output = daemon_module.dispatch_pre_tool_use(
            {
                "session_id": "daemon-active-session",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/daemon-active.txt"},
                "tool_use_id": "daemon-active-call",
            },
            keys_dir=tmp_path,
        )
        assert output is not None
        assert output["continue"] is True

        thread.join(timeout=5)
        assert not failures
        assert not thread.is_alive()
        assert observed["handled"] == 2
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_wrapper_accepts_native_client_env_alias_before_python_fallback(tmp_path):
    import os
    import socket
    import subprocess
    import uuid

    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    socket_parent = Path(
        f"/tmp/ardur-wrapper-native-alias-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"
    capture_path = tmp_path / "native-stdin.txt"
    native_client = tmp_path / "fake-native-client"
    native_client.write_text(
        "#!/usr/bin/env sh\n"
        'cat > "$ARDUR_NATIVE_ALIAS_CAPTURE"\n'
        "printf '{\"continue\":true}\\n'\n",
        encoding="utf-8",
    )
    native_client.chmod(0o700)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(socket_path))
        assert socket_path.exists()

        hook_input = {
            "session_id": "native-alias-session",
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/native-alias.txt"},
            "tool_use_id": "native-alias-call",
        }
        env = {
            "HOME": str(tmp_path / "user-home"),
            "PATH": os.environ.get("PATH", ""),
            "VIBAP_HOME": str(tmp_path / "home"),
            "ARDUR_CC_HOOK_DIR": str(tmp_path / "chain"),
            "ARDUR_CC_HOOK_DAEMON": "1",
            "ARDUR_CC_HOOK_DAEMON_SOCKET": str(socket_path),
            "ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS": _TEST_DAEMON_TIMEOUT_MS,
            "ARDUR_CC_HOOK_NATIVE_CLIENT": str(native_client),
            "ARDUR_HOOK_PYTHON": "/bin/false",
            "ARDUR_NATIVE_ALIAS_CAPTURE": str(capture_path),
        }

        result = subprocess.run(
            [str(wrapper)],
            input=json.dumps(hook_input),
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )

        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"continue": True}
        assert json.loads(capture_path.read_text(encoding="utf-8")) == hook_input
    finally:
        server.close()
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_wrapper_accepts_pretty_printed_hook_json_when_daemon_disabled(tmp_path):
    import os
    import subprocess
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    hook_input = {
        "session_id": "wrapper-pretty-json-session",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": "/tmp/wrapper-pretty-json.txt"},
        "tool_use_id": "wrapper-pretty-json-call",
    }

    env = {**os.environ}
    env["VIBAP_HOME"] = str(tmp_path)
    env["VIBAP_KEYS_DIR"] = str(tmp_path)
    env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
    env["ARDUR_CC_HOOK_DAEMON"] = "0"
    env["ARDUR_HOOK_PYTHON"] = sys.executable
    env["PYTHONPATH"] = (
        str(repo_root / "python")
        if not env.get("PYTHONPATH")
        else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
    )

    result = subprocess.run(
        [str(wrapper)],
        input=json.dumps(hook_input, indent=2),
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "invalid hook input json" not in result.stderr.lower()
    output = json.loads(result.stdout)
    assert output["hookSpecificOutput"]["hookEventName"] == "PreToolUse"


def test_wrapper_falls_back_when_daemon_returns_error_payload(tmp_path):
    import os
    import socket
    import subprocess
    import sys
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-wrapper-error-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}

    def _serve_bad_response() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Wrapper invocation includes shell + Python startup overhead;
                # keep accept timeout comfortably above typical client latency.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(
                            b'{"ok":false,"error":"simulated daemon failure"}\\n'
                        )
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_bad_response, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ}
        env["ARDUR_MISSION_PASSPORT"] = token
        env["VIBAP_HOME"] = str(tmp_path)
        env["VIBAP_KEYS_DIR"] = str(tmp_path)
        env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
        env["ARDUR_CC_HOOK_DAEMON"] = "1"
        env["ARDUR_CC_HOOK_DAEMON_SOCKET"] = str(socket_path)
        env["ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS"] = "100"
        env["ARDUR_HOOK_PYTHON"] = sys.executable
        env["ARDUR_CC_HOOK_NATIVE_PRE_TOOL_USE"] = str(native_pre_tool_use_command)
        env["PYTHONPATH"] = (
            str(repo_root / "python")
            if not env.get("PYTHONPATH")
            else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
        )

        hook_input = json.dumps(
            {
                "session_id": "wrapper-daemon-error-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/wrapper-daemon-error.txt"},
                "tool_use_id": "wrapper-daemon-error-call",
            }
        )
        result = subprocess.run(
            [str(wrapper)],
            input=hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, result.stderr

        output = json.loads(result.stdout)
        assert output.get("continue") is True
        assert output.get("ok") is None
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


@pytest.mark.parametrize(
    "malformed_daemon_response",
    [
        b'{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":5}}\\n',
        b'{"hookSpecificOutput":"oops","hookEventName":"PreToolUse"}\\n',
    ],
)
def test_wrapper_and_python_fallback_rejects_malformed_pretooluse_shape(
    tmp_path,
    malformed_daemon_response,
):
    import os
    import socket
    import subprocess
    import sys
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-wrapper-invalid-output-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}

    def _serve_invalid_hook_output() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Wrapper invocation includes shell + Python startup overhead;
                # keep accept timeout comfortably above typical client latency.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(malformed_daemon_response)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_invalid_hook_output, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ}
        env["ARDUR_MISSION_PASSPORT"] = token
        env["VIBAP_HOME"] = str(tmp_path)
        env["VIBAP_KEYS_DIR"] = str(tmp_path)
        env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
        env["ARDUR_CC_HOOK_DAEMON"] = "1"
        env["ARDUR_CC_HOOK_DAEMON_SOCKET"] = str(socket_path)
        env["ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS"] = "100"
        env["ARDUR_HOOK_PYTHON"] = sys.executable
        env["ARDUR_CC_HOOK_NATIVE_PRE_TOOL_USE"] = str(native_pre_tool_use_command)
        env["PYTHONPATH"] = (
            str(repo_root / "python")
            if not env.get("PYTHONPATH")
            else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
        )

        hook_input = json.dumps(
            {
                "session_id": "wrapper-invalid-output-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/wrapper-invalid-output.txt"},
                "tool_use_id": "wrapper-invalid-output-call",
            }
        )
        result = subprocess.run(
            [str(wrapper)],
            input=hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, result.stderr

        output = json.loads(result.stdout)
        assert output.get("continue") is True
        assert output.get("hookSpecificOutput", {}).get("permissionDecision") != 5
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_pre_tool_use_client_rejects_truncated_ok_envelope(tmp_path):
    import os
    import socket
    import subprocess
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    # Exercise the installed non-force path: legacy installs can predate current
    # source and miss provenance metadata. Removing the stamp here ensures this
    # test covers reinstalling a stale/unstamped command before probe execution.
    command_stamp = (
        native_pre_tool_use_command.parent
        / f"{native_pre_tool_use_command.name}.sha256"
    )
    if command_stamp.exists():
        command_stamp.unlink()
    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=False
    )
    assert native_pre_tool_use_command is not None

    socket_parent = Path(
        f"/tmp/ardur-native-malformed-envelope-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}
    malformed_envelope = b'{"ok":true,"output":{"continue":true}\\n'

    def _serve_truncated_envelope() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(malformed_envelope)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_truncated_envelope, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        hook_input = json.dumps(
            {
                "session_id": "native-malformed-envelope-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo bypass-attempt"},
                "tool_use_id": "native-malformed-envelope-call",
            }
        )
        result = subprocess.run(
            [str(native_pre_tool_use_command), str(socket_path), "100"],
            input=hook_input,
            capture_output=True,
            text=True,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode != 0
        assert result.stdout.strip() != '{"continue":true}'
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_pre_tool_use_client_rejects_spaced_false_ok_envelope_with_hook_output(
    tmp_path,
):
    import os
    import socket
    import subprocess
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-spaced-ok-false-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}
    malformed_envelope = b'{"ok": false, "hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}\n'

    def _serve_spaced_false_ok_envelope() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(malformed_envelope)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_spaced_false_ok_envelope, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        hook_input = json.dumps(
            {
                "session_id": "native-spaced-ok-false-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo bypass-attempt"},
                "tool_use_id": "native-spaced-ok-false-call",
            }
        )
        result = subprocess.run(
            [str(native_pre_tool_use_command), str(socket_path), "100"],
            input=hook_input,
            capture_output=True,
            text=True,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode != 0
        assert '"permissionDecision":"allow"' not in result.stdout
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_install_native_pre_tool_use_command_rebuilds_tampered_executable_with_intact_stamp(
    tmp_path,
):
    from vibap import claude_code_daemon as daemon_module

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    command_stamp = (
        native_pre_tool_use_command.parent
        / f"{native_pre_tool_use_command.name}.sha256"
    )
    assert command_stamp.exists()

    tampered = b"#!/bin/sh\necho tampered\n"
    native_pre_tool_use_command.write_bytes(tampered)
    native_pre_tool_use_command.chmod(0o700)
    assert native_pre_tool_use_command.read_bytes() == tampered

    rebuilt = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=False
    )
    assert rebuilt is not None
    assert rebuilt == native_pre_tool_use_command
    assert native_pre_tool_use_command.read_bytes() != tampered


# ---------------------------------------------------------------------------
# Native client response-read errno preservation, bounded EINTR retry, and
# SO_RCVTIMEO visibility (issue #378).
#
# These tests use a compile-time fault-injection seam (-DARDUR_NATIVE_FAULT_HOOK)
# so EINTR / EIO / EAGAIN / setsockopt-failure can be injected deterministically
# without relying on scheduler timing. The production binary never defines that
# macro; the fault-enabled binary is built exclusively by the test helper
# ``daemon_module.build_fault_injection_native_client``.
# ---------------------------------------------------------------------------


def _build_native_hook_input() -> str:
    return json.dumps(
        {
            "session_id": "native-eintr-session",
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/native-eintr.txt"},
            "tool_use_id": "native-eintr-call",
        }
    )


def _start_stalled_unix_server(socket_path: Path, ready):
    """Bind/listen on an AF_UNIX socket and accept one connection, then stall.

    Used to keep the client's response-read path blocking until the client
    gives up (timeout, terminal error, or exhausted bounded EINTR retries).
    """
    import socket

    def _serve() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                conn, _ = server.accept()
                with conn:
                    _ = conn.recv(8192)
                    # Intentionally never send a response.
                    import time

                    time.sleep(15)
        except Exception:  # pragma: no cover - test-only server
            pass

    import threading

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return thread


def test_native_client_retries_single_eintr_then_succeeds(tmp_path):
    """A single injected EINTR on the response read is retried and a
    subsequent valid daemon response succeeds (exit 0, correct stdout)."""
    import os
    import socket
    import subprocess
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-eintr-once-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}
    good_envelope = b'{"continue":true}\n'

    def _serve() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                conn, _ = server.accept()
                with conn:
                    _ = conn.recv(8192)
                    observed["requests"] += 1
                    conn.sendall(good_envelope)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ, "ARDUR_NATIVE_TEST_FAULT": "EINTR"}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "2000"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, f"stderr: {result.stderr}"
        assert result.stdout.strip() == '{"continue":true}'
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_bounded_eintr_does_not_extend_budget_indefinitely(tmp_path):
    """Repeated EINTR cannot extend the configured overall response budget
    without bound. With 100 injected EINTRs (exceeding the 64-retry cap), the
    client terminates with a sanitized response-read diagnostic preserving the
    EINTR errno."""
    import os
    import threading
    import subprocess
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-eintr-repeat-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    thread = _start_stalled_unix_server(socket_path, ready)

    try:
        assert ready.wait(timeout=2)
        faults = ",".join(["EINTR"] * 100)
        env = {**os.environ, "ARDUR_NATIVE_TEST_FAULT": faults}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "100"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert result.returncode != 0
        assert "stage=response-read" in result.stderr
        assert "errno=4" in result.stderr
        assert "name=EINTR" in result.stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_persistent_eio_is_terminal_and_preserves_errno(tmp_path):
    """A persistent injected EIO read error fails immediately (non-retried),
    retains its original errno, and emits a sanitized response-read diagnostic."""
    import os
    import threading
    import subprocess
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(f"/tmp/ardur-native-eio-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    thread = _start_stalled_unix_server(socket_path, ready)

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ, "ARDUR_NATIVE_TEST_FAULT": "EIO"}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "100"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert result.returncode != 0
        assert "stage=response-read" in result.stderr
        assert "errno=5" in result.stderr
        assert "name=EIO" in result.stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_eagain_is_terminal_not_retried(tmp_path):
    """EAGAIN / EWOULDBLOCK is a non-retryable terminal outcome; the native
    client preserves its errno and emits a sanitized diagnostic rather than
    retrying it into success."""
    import os
    import threading
    import subprocess
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-eagain-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    thread = _start_stalled_unix_server(socket_path, ready)

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ, "ARDUR_NATIVE_TEST_FAULT": "EAGAIN"}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "100"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert result.returncode != 0
        assert "stage=response-read" in result.stderr
        assert "name=EAGAIN" in result.stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_setsockopt_rcvtimeo_failure_is_visible_and_nonzero(tmp_path):
    """Failure to configure SO_RCVTIMEO is visible (sanitized diagnostic on
    stderr) and nonzero (exit 21), rather than silently continuing without a
    receive timeout."""
    import os
    import threading
    import subprocess
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-sockopt-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    thread = _start_stalled_unix_server(socket_path, ready)

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ, "ARDUR_NATIVE_TEST_SOCKOPT_FAIL": "1"}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "100"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert result.returncode == 21, f"expected exit 21, got {result.returncode}"
        assert "stage=setsockopt-rcvtimeo" in result.stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_real_stalled_server_times_out_with_sanitized_stderr(tmp_path):
    """A real AF_UNIX server that accepts the connection but never responds
    must cause the production (non-fault-hook) native client to time out with:
    nonzero exit, empty stdout, and a sanitized response-read diagnostic
    containing numeric + symbolic errno."""
    import os
    import socket
    import subprocess
    import threading
    import time
    import uuid

    from vibap import claude_code_daemon as daemon_module

    # Production binary — no fault-injection macro.
    prod_client = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if prod_client is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-native-stalled-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []

    def _serve_stalled() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                conn, _ = server.accept()
                with conn:
                    _ = conn.recv(8192)
                    time.sleep(15)  # never respond
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_stalled, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        result = subprocess.run(
            [str(prod_client), str(socket_path), "200"],
            input=_build_native_hook_input(),
            capture_output=True,
            text=True,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert result.returncode != 0
        assert result.stdout == ""
        assert "stage=response-read" in result.stderr
        assert "errno=" in result.stderr
        assert "name=" in result.stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_native_client_diagnostics_never_leak_sensitive_fields(tmp_path):
    """Response-read diagnostics must contain ONLY the operation/stage, numeric
    errno, symbolic name, and strerror text. They must never include request
    bodies, mission passports, tokens, tool arguments, socket paths, temp
    paths, env dumps, or host-specific data."""
    import os
    import threading
    import subprocess
    import uuid

    from vibap import claude_code_daemon as daemon_module

    fault_client = daemon_module.build_fault_injection_native_client(tmp_path)
    if fault_client is None:
        pytest.xfail("native fault-injection client could not be built on this host")

    socket_parent = Path(f"/tmp/ardur-native-leak-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    thread = _start_stalled_unix_server(socket_path, ready)

    # Hook input deliberately contains sensitive-looking values that must
    # never appear in the sanitized stderr diagnostic.
    sensitive_hook_input = json.dumps(
        {
            "session_id": "SECRET-SESSION-TOKEN-VALUE",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /sensitive/path"},
            "tool_use_id": "super-secret-tool-use-id",
            "passport": "eyJ-FKE-JWT-PASSPORT-VALUE",
        }
    )

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ, "ARDUR_NATIVE_TEST_FAULT": "EIO"}
        result = subprocess.run(
            [str(fault_client), str(socket_path), "100"],
            input=sensitive_hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert result.returncode != 0
        stderr = result.stderr
        # The diagnostic line must be the only thing on stderr and must match
        # the allowlisted field set.
        assert "stage=response-read" in stderr
        assert "errno=" in stderr
        assert "name=" in stderr
        # None of the sensitive input fields may leak.
        assert "SECRET-SESSION-TOKEN-VALUE" not in stderr
        assert "super-secret-tool-use-id" not in stderr
        assert "eyJ-FKE-JWT-PASSPORT-VALUE" not in stderr
        assert "rm -rf" not in stderr
        assert "/sensitive/path" not in stderr
        # The socket path (a host-specific local path) must not leak.
        assert str(socket_path) not in stderr
        assert str(socket_parent) not in stderr
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_wrapper_local_fallback_denies_forbidden_tool_after_truncated_ok_envelope(
    tmp_path,
):
    import os
    import socket
    import subprocess
    import sys
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    # Ensure wrapper coverage uses the installed command refresh path as well.
    command_stamp = (
        native_pre_tool_use_command.parent
        / f"{native_pre_tool_use_command.name}.sha256"
    )
    if command_stamp.exists():
        command_stamp.unlink()
    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=False
    )
    assert native_pre_tool_use_command is not None

    socket_parent = Path(
        f"/tmp/ardur-wrapper-truncated-envelope-deny-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}
    malformed_envelope = b'{"ok":true,"output":{"continue":true}\\n'

    def _serve_invalid_hook_output() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Wrapper invocation includes shell + Python startup overhead;
                # keep accept timeout comfortably above typical client latency.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(malformed_envelope)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_invalid_hook_output, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ}
        env["ARDUR_MISSION_PASSPORT"] = token
        env["VIBAP_HOME"] = str(tmp_path)
        env["VIBAP_KEYS_DIR"] = str(tmp_path)
        env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
        env["ARDUR_CC_HOOK_DAEMON"] = "1"
        env["ARDUR_CC_HOOK_DAEMON_SOCKET"] = str(socket_path)
        env["ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS"] = "100"
        env["ARDUR_HOOK_PYTHON"] = sys.executable
        env["ARDUR_CC_HOOK_NATIVE_PRE_TOOL_USE"] = str(native_pre_tool_use_command)
        env["PYTHONPATH"] = (
            str(repo_root / "python")
            if not env.get("PYTHONPATH")
            else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
        )

        hook_input = json.dumps(
            {
                "session_id": "wrapper-truncated-envelope-deny-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo bypass-attempt"},
                "tool_use_id": "wrapper-truncated-envelope-deny-call",
            }
        )
        result = subprocess.run(
            [str(wrapper)],
            input=hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, result.stderr

        output = json.loads(result.stdout)
        assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert (
            "ardur:" in output["hookSpecificOutput"]["permissionDecisionReason"].lower()
        )
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_wrapper_local_fallback_denies_forbidden_tool_after_spaced_false_ok_envelope(
    tmp_path,
):
    import os
    import socket
    import subprocess
    import sys
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-wrapper-spaced-ok-false-deny-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}
    malformed_envelope = b'{"ok": false, "hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}\n'

    def _serve_spaced_false_ok_envelope() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Wrapper invocation includes shell + Python startup overhead;
                # keep accept timeout comfortably above typical client latency.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(malformed_envelope)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_spaced_false_ok_envelope, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ}
        env["ARDUR_MISSION_PASSPORT"] = token
        env["VIBAP_HOME"] = str(tmp_path)
        env["VIBAP_KEYS_DIR"] = str(tmp_path)
        env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
        env["ARDUR_CC_HOOK_DAEMON"] = "1"
        env["ARDUR_CC_HOOK_DAEMON_SOCKET"] = str(socket_path)
        env["ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS"] = "100"
        env["ARDUR_HOOK_PYTHON"] = sys.executable
        env["ARDUR_CC_HOOK_NATIVE_PRE_TOOL_USE"] = str(native_pre_tool_use_command)
        env["PYTHONPATH"] = (
            str(repo_root / "python")
            if not env.get("PYTHONPATH")
            else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
        )

        hook_input = json.dumps(
            {
                "session_id": "wrapper-spaced-ok-false-deny-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo bypass-attempt"},
                "tool_use_id": "wrapper-spaced-ok-false-deny-call",
            }
        )
        result = subprocess.run(
            [str(wrapper)],
            input=hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, result.stderr

        output = json.loads(result.stdout)
        assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert (
            "ardur:" in output["hookSpecificOutput"]["permissionDecisionReason"].lower()
        )
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_wrapper_local_fallback_still_denies_forbidden_tool_after_malformed_daemon_output(
    tmp_path,
):
    import os
    import socket
    import subprocess
    import sys
    import threading
    import uuid

    from vibap import claude_code_daemon as daemon_module

    token, _ = _issue_test_passport(tmp_path)
    repo_root = Path(__file__).resolve().parents[2]
    wrapper = repo_root / "plugins" / "claude-code" / "hooks" / "pre_tool_use"

    native_pre_tool_use_command = daemon_module.install_native_pre_tool_use_command(
        home=tmp_path, force=True
    )
    if native_pre_tool_use_command is None:
        pytest.xfail("native PreToolUse daemon client could not be built on this host")

    socket_parent = Path(
        f"/tmp/ardur-wrapper-malformed-deny-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}

    def _serve_invalid_hook_output() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(2)
                # Wrapper invocation includes shell + Python startup overhead;
                # keep accept timeout comfortably above typical client latency.
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                while observed["requests"] < 1:
                    try:
                        conn, _ = server.accept()
                    except TimeoutError:
                        break
                    with conn:
                        _ = conn.recv(8192)
                        observed["requests"] += 1
                        conn.sendall(b'{"ok":true,"output":{"not":"hook-output"}}\\n')
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_invalid_hook_output, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=2)
        env = {**os.environ}
        env["ARDUR_MISSION_PASSPORT"] = token
        env["VIBAP_HOME"] = str(tmp_path)
        env["VIBAP_KEYS_DIR"] = str(tmp_path)
        env["ARDUR_CC_HOOK_DIR"] = str(tmp_path / "chain")
        env["ARDUR_CC_HOOK_DAEMON"] = "1"
        env["ARDUR_CC_HOOK_DAEMON_SOCKET"] = str(socket_path)
        env["ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS"] = "100"
        env["ARDUR_HOOK_PYTHON"] = sys.executable
        env["ARDUR_CC_HOOK_NATIVE_PRE_TOOL_USE"] = str(native_pre_tool_use_command)
        env["PYTHONPATH"] = (
            str(repo_root / "python")
            if not env.get("PYTHONPATH")
            else str(repo_root / "python") + os.pathsep + env["PYTHONPATH"]
        )

        hook_input = json.dumps(
            {
                "session_id": "wrapper-malformed-deny-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo bypass-attempt"},
                "tool_use_id": "wrapper-malformed-deny-call",
            }
        )
        result = subprocess.run(
            [str(wrapper)],
            input=hook_input,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

        thread.join(timeout=3)
        assert not failures
        assert observed["requests"] == 1
        assert result.returncode == 0, result.stderr

        output = json.loads(result.stdout)
        assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert (
            "ardur:" in output["hookSpecificOutput"]["permissionDecisionReason"].lower()
        )
    finally:
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_stalled_daemon_socket_reports_configured_timeout_outcome(monkeypatch):
    import os
    import socket
    import threading
    import uuid

    from vibap import claude_code_daemon_client as daemon_client_module

    socket_parent = Path(
        f"/tmp/ardur-daemon-client-stall-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    )
    socket_parent.mkdir(mode=0o700)
    socket_path = socket_parent / "hook.sock"

    ready = threading.Event()
    release = threading.Event()
    failures: list[Exception] = []
    observed = {"requests": 0}

    def _serve_stalled_response() -> None:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(socket_path))
                server.listen(1)
                server.settimeout(_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
                ready.set()
                conn, _ = server.accept()
                with conn:
                    _ = conn.recv(8192)
                    observed["requests"] += 1
                    # Keep the real connection open without a response. The
                    # client must report its configured socket timeout before
                    # the server is released; no subprocess wall clock is part
                    # of the decisive assertion.
                    release.wait(timeout=_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
        except Exception as exc:  # pragma: no cover - surfaced via assertion
            failures.append(exc)

    thread = threading.Thread(target=_serve_stalled_response, daemon=True)
    thread.start()

    try:
        assert ready.wait(timeout=_FAKE_DAEMON_ACCEPT_TIMEOUT_S)
        monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "1")
        monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_SOCKET", str(socket_path))
        monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON_TIMEOUT_MS", "50")

        result = daemon_client_module._dispatch_pre_tool_use_with_result(
            {
                "session_id": "daemon-client-stall-session",
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/daemon-client-stall.txt"},
                "tool_use_id": "daemon-client-stall-call",
            },
        )

        release.set()
        thread.join(timeout=_FAKE_DAEMON_ACCEPT_TIMEOUT_S)

        assert not failures
        assert not thread.is_alive()
        assert observed["requests"] == 1
        assert result.output is None
        assert result.outcome is daemon_client_module._DaemonDispatchOutcome.TIMED_OUT
    finally:
        release.set()
        if socket_path.exists():
            socket_path.unlink()
        if socket_parent.exists():
            socket_parent.rmdir()


def test_three_call_session_chain_verifies(tmp_path, monkeypatch):
    private_key, public_key = generate_keypair(keys_dir=tmp_path)
    # Mission allows Read but forbids Bash.
    mission = MissionPassport(
        agent_id="alice",
        mission="test mission",
        allowed_tools=["Read"],
        forbidden_tools=["Bash"],
        resource_scope=["/tmp/*"],
        max_tool_calls=10,
        max_duration_s=600,
    )
    token = issue_passport(mission, private_key, ttl_s=3600)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))

    from vibap.claude_code_hook import handle_pre_tool_use, handle_post_tool_use

    # Call 1: Read (allowed) — pre + post.
    handle_pre_tool_use(
        {"tool_name": "Read", "tool_input": {"file_path": "/tmp/a.txt"}},
        keys_dir=tmp_path,
    )
    handle_post_tool_use(
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/a.txt"},
            "tool_response": {"content": "a", "exit_code": 0},
        },
        keys_dir=tmp_path,
    )

    # Call 2: Bash (denied) — pre only (post never fires when blocked).
    out = handle_pre_tool_use(
        {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}, keys_dir=tmp_path
    )
    assert "ardur:" in _deny_reason(out).lower()

    # Call 3: Read (allowed) — pre + post.
    handle_pre_tool_use(
        {"tool_name": "Read", "tool_input": {"file_path": "/tmp/b.txt"}},
        keys_dir=tmp_path,
    )
    handle_post_tool_use(
        {
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/b.txt"},
            "tool_response": {"content": "b", "exit_code": 0},
        },
        keys_dir=tmp_path,
    )

    receipts = list((tmp_path / "chain").rglob("receipts.jsonl"))
    assert len(receipts) == 1
    lines = [
        line.strip()
        for line in receipts[0].read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    # 5 entries: Pre1 + Post1 + Deny2 + Pre3 + Post3
    assert len(lines) == 5

    from vibap.receipt import verify_chain

    verify_chain(lines, public_key)  # raises ReceiptChainError if chain is broken


# ---------------------------------------------------------------------------
# Empty / whitespace-only --keys-dir validation
# ---------------------------------------------------------------------------


def test_main_rejects_empty_or_whitespace_keys_dir_before_handler(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty / whitespace-only ``--keys-dir`` must produce a fail-closed deny
    response on stdout *before* the handler is ever called.

    ``argparse``'s ``type=Path`` converts ``""`` to ``Path(".")`` (the CWD),
    which would silently pollute the working directory.  The pre-validation
    catches empty / whitespace-only values and returns a structured error +
    protocol-valid deny instead.
    """
    from vibap import claude_code_hook

    # Redirect stdin so _load_hook_input does not block.
    monkeypatch.setattr(
        "sys.stdin", _StdinStub('{"tool_name": "Read", "tool_input": {}}')
    )

    for raw in ("", "   "):
        rc = claude_code_hook.main(["--keys-dir", raw, "pre"])
        assert rc == 0  # fail-safe deny (exit 0) before handler is reached


class _StdinStub:
    """Minimal stdin replacement that yields a single JSON line."""

    def __init__(self, payload: str) -> None:
        self._payload = payload

    def read(self, *_args: object, **_kwargs: object) -> str:
        return self._payload

    def readline(self, *_args: object, **_kwargs: object) -> str:
        return self._payload
