"""Hook journals must retain one authenticated nonce per chain."""

import hashlib
import importlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vibap.offline_verification import OfflineVerificationError, verify_offline_path
from vibap.passport import (
    MissionPassport,
    generate_keypair,
    issue_passport,
    load_public_key,
)
from vibap.receipt import verify_receipt
from vibap.transparency import anchor_store_for_receipt_log, load_anchor_bundle


def setup_run(tmp_path, monkeypatch, adapter):
    private, public = generate_keypair(keys_dir=tmp_path)
    token = issue_passport(
        MissionPassport(
            agent_id="nonce-test",
            mission="read local files",
            allowed_tools=["*"],
            forbidden_tools=["Bash", "run_shell_command", "shell_command"],
            resource_scope=["**"],
            max_tool_calls=100,
            max_duration_s=600,
        ),
        private,
        ttl_s=3600,
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", token)
    monkeypatch.setenv("VIBAP_HOME", str(tmp_path))
    variable = {
        "claude_code_hook": "ARDUR_CC_HOOK_DIR",
        "gemini_cli_hook": "ARDUR_GEMINI_HOOK_DIR",
        "codex_app_server_fixture": "ARDUR_CODEX_APP_SERVER_DIR",
    }[adapter]
    monkeypatch.setenv(variable, str(tmp_path / "chain"))
    monkeypatch.delenv("ARDUR_TRACE_ID", raising=False)
    monkeypatch.setenv("ARDUR_CC_HOOK_DAEMON", "0")
    return importlib.import_module("vibap." + adapter), private, public


def verify_journal(tmp_path, public, count):
    (journal,) = (tmp_path / "chain").rglob("receipts.jsonl")
    assert len(journal.read_text().splitlines()) == count
    report = verify_offline_path(journal, receipt_public_key=public, chain_only=True)
    assert report["result"] == "verified_chain_only", report
    return journal


@pytest.mark.parametrize(
    "tool,params,field",
    [
        ("Bash", {"command": "echo " + "界" * 6000}, "target"),
        ("Read", {"file_path": "x" * 4097}, "target"),
        ("Grep", {"pattern": "z" * 6000}, "target"),
        ("mcp__server__" + "t" * 5000, {}, "tool"),
        ("mcp__server__" + "t" * 3000, {}, "tool"),
        ("Bash", {"command": "password=a " * 372}, "target"),
        ("Bash", {"command": "password=" + "b" * 6000}, "target"),
    ],
    ids=[
        "shell",
        "path",
        "pattern",
        "tool",
        "telemetry",
        "redaction-expands",
        "redaction-shrinks",
    ],
)
def test_bounded_hook_report(tmp_path, monkeypatch, tool, params, field):
    from vibap.offline_verification import render_cli_report, render_html_report
    from vibap.receipt_telemetry import verified_governance_events

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    hook.handle_pre_tool_use(
        {"tool_name": tool, "tool_input": params}, keys_dir=tmp_path
    )
    (journal,) = (tmp_path / "chain").rglob("receipts.jsonl")
    signed = journal.read_bytes()
    claims = verify_receipt(signed.decode().strip(), public)
    original = claims[field]
    assert original.endswith(next(iter(params.values()), tool))
    digest = hashlib.sha256(original.encode()).hexdigest()
    for redact in (True, False):
        report = verify_offline_path(
            journal, receipt_public_key=public, chain_only=True, redact=redact
        )
        if not redact and field == "target" and len(original) <= 4096:
            assert report["timeline"][0][field] == original
            continue
        hidden = redact and "password=" in original
        tag = "omitted-redacted" if hidden else digest
        marker = f"[ardur:shortened chars={len(original)} sha256={tag}]"
        assert report["timeline"][0][field] == marker
        for output in (
            json.dumps(report),
            render_cli_report(report),
            render_html_report(report),
        ):
            assert marker in output
            if hidden:
                assert digest not in output and "password=a" not in output
    assert len(verified_governance_events(journal, receipt_public_key=public)) == 1
    assert journal.read_bytes() == signed


def test_long_command_cli_files_match_json(tmp_path, monkeypatch, capsys):
    from vibap.cli import main

    hook, _, _ = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    command = "echo " + "x" * 6000
    for event in (
        read_event(0),
        {"tool_name": "Bash", "tool_input": {"command": command}},
        read_event(2),
    ):
        hook.handle_pre_tool_use(event, keys_dir=tmp_path)
    (journal,) = (tmp_path / "chain").rglob("receipts.jsonl")
    args = [
        "verify",
        str(journal),
        "--chain-only",
        "--receipt-public-key",
        str(tmp_path / "passport_public.pem"),
    ]
    html = tmp_path / "report.html"
    output = tmp_path / "report.json"
    assert main([*args, "--json", "--html-report", str(html)]) == 0
    timeline = json.loads(capsys.readouterr().out)["timeline"]
    assert main([*args, "--output", str(output)]) == 0
    confirmation = json.loads(capsys.readouterr().out)
    expected = hashlib.sha256(output.read_bytes()).hexdigest()
    assert confirmation["report_sha256"] == expected
    assert json.loads(output.read_bytes())["timeline"] == timeline
    assert len(timeline) == 3
    marker = timeline[1]["target"]
    assert hashlib.sha256(command.encode()).hexdigest() in marker
    assert marker in html.read_text() and command not in html.read_text()
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in (output, html))


def test_oversized_hook_token_denied_before_append(tmp_path, monkeypatch):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    assert hook.handle_pre_tool_use(read_event(0), keys_dir=tmp_path)["continue"]
    event = {"tool_name": "Bash", "tool_input": {"command": "界" * 550_000}}
    assert len(json.dumps(event, ensure_ascii=False)) < hook.HOOK_INPUT_MAX_CHARS
    result = hook.handle_pre_tool_use(event, keys_dir=tmp_path)
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)["continue"]
    verify_journal(tmp_path, public, 2)


def test_hook_marker_is_literal_even_after_display_cleanup(tmp_path, monkeypatch):
    from vibap.offline_verification import render_cli_report, render_html_report

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    marker = f"[ardur:shortened chars=6000 sha256={'a' * 64}]"
    for command in (
        marker,
        "\x00\u202e" + marker,
        "[ardur:literal] " + marker,
        "b" * 4096,
    ):
        hook.handle_pre_tool_use(
            {"tool_name": "Bash", "tool_input": {"command": command}}, keys_dir=tmp_path
        )
    journal = verify_journal(tmp_path, public, 4)
    report = verify_offline_path(journal, receipt_public_key=public, chain_only=True)
    targets = [item["target"] for item in report["timeline"]]
    assert all(t.startswith("[ardur:literal] ") for t in targets[:3])
    assert len(set(targets)) == 4 and targets[-1] == "b" * 4096
    for output in (render_cli_report(report), render_html_report(report)):
        assert "-> " + marker not in output and "<code>" + marker not in output


@pytest.mark.parametrize("phase", ["pre", "post", "post_failure"])
def test_nameless_tool_cannot_break_journal(tmp_path, monkeypatch, phase):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    read = {"tool_name": "Read", "tool_input": {"file_path": "file"}}
    assert hook.handle_pre_tool_use(read, keys_dir=tmp_path)["continue"]
    handler = {
        "pre": hook.handle_pre_tool_use,
        "post": hook.handle_post_tool_use,
        "post_failure": hook.handle_post_tool_use_failure,
    }[phase]
    result = handler({"tool_name": "", "tool_input": {}}, keys_dir=tmp_path)
    if phase == "pre":
        assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert hook.handle_pre_tool_use(read, keys_dir=tmp_path)["continue"]
    verify_journal(tmp_path, public, 2)


@pytest.mark.parametrize("phase", ["pre", "post", "deny", "post-failure", "lifecycle"])
def test_hook_phases_verify_offline(tmp_path, monkeypatch, phase):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    first = {
        "session_id": "nonce-session",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_use_id": "first",
        "tool_input": {"file_path": "first.txt"},
    }
    assert hook.handle_pre_tool_use(first, keys_dir=tmp_path)["continue"]
    second = {
        **first,
        "tool_use_id": "second",
        "tool_input": {"file_path": "second.txt"},
    }
    if phase == "lifecycle":
        lifecycle = {
            "session_id": "nonce-session",
            "agent_id": "child-one",
            "agent_type": "Explore",
        }
        hook.handle_subagent_start(
            {**lifecycle, "hook_event_name": "SubagentStart"}, keys_dir=tmp_path
        )
        hook.handle_subagent_stop(
            {**lifecycle, "hook_event_name": "SubagentStop"}, keys_dir=tmp_path
        )
    elif phase == "post":
        hook.handle_post_tool_use(
            {
                **first,
                "hook_event_name": "PostToolUse",
                "tool_response": {"content": "done"},
            },
            keys_dir=tmp_path,
        )
    elif phase == "post-failure":
        hook.handle_post_tool_use_failure(
            {**first, "hook_event_name": "PostToolUseFailure", "error": "failed"},
            keys_dir=tmp_path,
        )
    else:
        if phase == "deny":
            second.update(tool_name="Bash", tool_input={"command": "echo denied"})
        result = hook.handle_pre_tool_use(second, keys_dir=tmp_path)
        if phase == "deny":
            assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
        else:
            assert result["continue"]
    journal = verify_journal(tmp_path, public, 3 if phase == "lifecycle" else 2)
    last = verify_receipt(journal.read_text().splitlines()[-1], public)
    if phase.startswith("post"):
        assert last["measurements"]["claude_code"]["tool_use_id"] == "first"
        assert last["step_id"].endswith(":" + phase)


@pytest.mark.parametrize("adapter", ["gemini_cli_hook", "codex_app_server_fixture"])
def test_fixture_adapters_verify_offline(tmp_path, monkeypatch, adapter):
    hook, _, public = setup_run(tmp_path, monkeypatch, adapter)
    handler = getattr(hook, "handle_pre_tool_call", None) or hook.handle_host_event
    for index, name in enumerate(
        [
            "read_file",
            "read_file",
            "run_shell_command" if adapter == "gemini_cli_hook" else "shell_command",
        ]
    ):
        handler(
            {
                "session_id": "nonce-session",
                "hook_event_name": "BeforeTool",
                "event_type": "tool_decision",
                "event_id": str(index),
                "tool_name": name,
                "tool_input": {
                    "path": f"file-{index}.txt",
                    "command": f"echo {index}",
                },
            },
            keys_dir=tmp_path,
        )
    verify_journal(tmp_path, public, 3)


def read_event(index):
    return {
        "session_id": f"session-{index % 2}",
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_use_id": f"call-{index}",
        "tool_input": {"file_path": "same.txt"},
    }


@pytest.mark.parametrize(
    "phase", ["pre", "post", "post-failure", "subagent-start", "subagent-stop"]
)
def test_another_writer_overtakes_hook_before_lock(tmp_path, monkeypatch, phase):
    """Force a second-boundary inversion without scheduler or sleep assumptions."""
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=2)
    original_lock = hook._locked

    class Clock:
        @staticmethod
        def now(tz):
            return now.astimezone(tz)

    @contextmanager
    def overtaken(state):
        nonlocal now
        now += timedelta(seconds=1)
        monkeypatch.setattr(hook, "_locked", original_lock)
        assert hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)["continue"]
        with original_lock(state):
            yield

    name, handler = {
        "pre": ("PreToolUse", hook.handle_pre_tool_use),
        "post": ("PostToolUse", hook.handle_post_tool_use),
        "post-failure": ("PostToolUseFailure", hook.handle_post_tool_use_failure),
        "subagent-start": ("SubagentStart", hook.handle_subagent_start),
        "subagent-stop": ("SubagentStop", hook.handle_subagent_stop),
    }[phase]
    event = {**read_event(1), "hook_event_name": name}
    if phase.startswith("subagent"):
        event.update(agent_id="child", agent_type="Explore")
    monkeypatch.setattr(hook, "datetime", Clock)
    monkeypatch.setattr(hook, "_locked", overtaken)
    handler(event, keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 2)
    first, second = [
        verify_receipt(line, public) for line in journal.read_text().splitlines()
    ]
    assert (
        first["timestamp"] == second["timestamp"] == now.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    token = journal.read_bytes().splitlines()[-1]
    digest = hashlib.sha256(token).hexdigest()
    pending = anchor_store_for_receipt_log(journal) / "pending" / f"{digest}.json"
    assert load_anchor_bundle(pending)["receipt_jwt"] == token.decode()
    assert first["receipt_id"] != second["receipt_id"]
    assert first["jti"] != second["jti"]
    assert second["step_id"].endswith(":" + phase)
    if phase.startswith("subagent"):
        record = json.loads(journal.with_name("subagents.jsonl").read_text())
        assert record["observed_at"] == second["timestamp"]
        assert record["receipt_id"] == second["receipt_id"]
    else:
        from vibap.claude_code_telemetry import map_tool_call
        from vibap.proxy import _receipt_step_id

        arguments = map_tool_call(tool_name="Read", tool_input=event["tool_input"])
        step = _receipt_step_id(
            second["grant_id"], second["timestamp"], "Read", arguments
        )
        assert second["step_id"] == f"{step}:{phase}"


def test_parallel_hook_processes_share_one_passport(tmp_path, monkeypatch):
    _, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")

    monkeypatch.setenv("ARDUR_HOOK_PYTHON", sys.executable)
    hooks = Path(__file__).resolve().parents[2] / "plugins" / "claude-code" / "hooks"
    wrappers = {
        "pre": "pre_tool_use",
        "post": "post_tool_use",
        "post-failure": "post_tool_use_failure",
        "subagent-start": "subagent_start",
        "subagent-stop": "subagent_stop",
    }

    def invoke(item):
        phase, payload = item
        result = subprocess.run(
            [str(hooks / wrappers[phase]), "--keys-dir", str(tmp_path)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        assert "hook handler crashed" not in result.stderr
        return json.loads(result.stdout)

    def lifecycle(index, name):
        return {
            "session_id": f"session-{index % 2}",
            "agent_id": f"child-{index}",
            "agent_type": "Explore",
            "hook_event_name": name,
        }

    # Dispatch in two waves so each result follows its own pre.
    first = [("pre", read_event(i)) for i in range(12)]
    first.extend(("subagent-start", lifecycle(i, "SubagentStart")) for i in range(4))
    second = []
    for i in range(12):
        if i % 2:
            second.append(
                (
                    "post-failure",
                    {
                        **read_event(i),
                        "hook_event_name": "PostToolUseFailure",
                        "error": "failed",
                    },
                )
            )
        else:
            second.append(
                (
                    "post",
                    {
                        **read_event(i),
                        "hook_event_name": "PostToolUse",
                        "tool_response": {"content": "ok"},
                    },
                )
            )
    second.extend(("subagent-stop", lifecycle(i, "SubagentStop")) for i in range(4))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(invoke, first))
        assert all(output.get("continue") for output in results[:12])
        list(pool.map(invoke, second))
    journal = verify_journal(tmp_path, public, len(first) + len(second))
    claims = [verify_receipt(line, public) for line in journal.read_text().splitlines()]
    assert len({c["run_nonce"] for c in claims}) == 1
    for i in range(12):
        pair = [
            c
            for c in claims
            if c["measurements"]["claude_code"].get("tool_use_id") == f"call-{i}"
        ]
        assert [c["step_id"].split(":")[-1] for c in pair] == [
            "pre",
            "post-failure" if i % 2 else "post",
        ]


def test_large_permitted_target_links_whole_signed_token(tmp_path, monkeypatch):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    event = {
        **read_event(1),
        "tool_name": "Grep",
        "tool_input": {"path": "reports", "pattern": "🌍" * 3600},
    }
    assert hook.handle_pre_tool_use(event, keys_dir=tmp_path)["continue"]
    journal = verify_journal(tmp_path, public, 1)
    token = journal.read_bytes().strip()
    assert len(token) > 16384
    assert (
        verify_receipt(token.decode(), public)["policy_decisions"][0]["decision"]
        == "Allow"
    )
    assert hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)["continue"]
    verify_journal(tmp_path, public, 2)
    tail = verify_receipt(journal.read_text().splitlines()[-1], public)
    assert tail["parent_receipt_hash"] == hashlib.sha256(token).hexdigest()


@pytest.mark.parametrize(
    "damage", ["garbage", "tampered", "replay", "wrong-trace", "wrong-key"]
)
def test_bad_tail_cannot_repair_journal(tmp_path, monkeypatch, damage):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    token = journal.read_text().strip()
    bad = token
    if damage == "garbage":
        bad = "garbage"
    elif damage == "tampered":
        prefix, signature = token.rsplit(".", 1)
        bad = prefix + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
    elif damage == "wrong-key":
        with monkeypatch.context() as patch:
            other = tmp_path / "other"
            _, _, other_public = setup_run(other, patch, "claude_code_hook")
            patch.setenv("ARDUR_TRACE_ID", journal.parent.name)
            hook.handle_pre_tool_use(read_event(2), keys_dir=other)
            bad = verify_journal(other, other_public, 1).read_text().strip()
    elif damage == "wrong-trace":
        with monkeypatch.context() as patch:
            patch.setenv("ARDUR_TRACE_ID", "other")
            hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)
        bad = (tmp_path / "chain" / "other" / "receipts.jsonl").read_text().strip()
    with journal.open("a") as handle:
        handle.write(bad + "\n")
    damaged = journal.read_bytes()
    assert (
        hook.handle_pre_tool_use(read_event(3), keys_dir=tmp_path)[
            "hookSpecificOutput"
        ]["permissionDecision"]
        == "deny"
    )
    assert journal.read_bytes() == damaged
    hook.handle_post_tool_use(
        {**read_event(1), "hook_event_name": "PostToolUse"}, keys_dir=tmp_path
    )
    assert journal.read_bytes().startswith(damaged)
    assert len(journal.read_text().splitlines()) == 3
    last = verify_receipt(journal.read_text().splitlines()[-1], public)
    if damage != "replay":
        assert last["run_nonce"] != verify_receipt(token, public)["run_nonce"]
    if damage == "wrong-key":
        assert last["run_nonce"] != verify_receipt(bad, other_public)["run_nonce"]
    if damage == "wrong-trace":
        assert last["run_nonce"] != verify_receipt(bad, public)["run_nonce"]
    with pytest.raises(OfflineVerificationError):
        verify_offline_path(journal, receipt_public_key=public, chain_only=True)


def test_symlink_journal_is_never_used(tmp_path, monkeypatch):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    target = tmp_path / "elsewhere"
    journal.rename(target)
    original = target.read_bytes()
    journal.symlink_to(target)
    with pytest.raises(OSError):
        hook.handle_post_tool_use(read_event(1), keys_dir=tmp_path)
    assert target.read_bytes() == original


def test_legacy_mixed_lineage_stays_invalid(tmp_path, monkeypatch):
    from vibap import receipt

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    # Reproduce the old producer with the unchanged legacy nonce derivation.
    build = receipt.build_receipt

    def legacy(decision, event, *args, **kwargs):
        event.run_nonce = None
        return build(decision, event, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(receipt, "build_receipt", legacy)
        for i in range(2):
            hook.handle_pre_tool_use(
                {**read_event(i), "tool_input": {"file_path": f"{i}.txt"}},
                keys_dir=tmp_path,
            )
    (journal,) = (tmp_path / "chain").rglob("receipts.jsonl")
    old = journal.read_bytes()
    hook.handle_pre_tool_use(read_event(3), keys_dir=tmp_path)
    assert journal.read_bytes().startswith(old)
    nonces = [
        verify_receipt(line, public)["run_nonce"]
        for line in journal.read_text().splitlines()
    ]
    assert nonces[0] != nonces[1] == nonces[2]
    with pytest.raises(OfflineVerificationError) as error:
        verify_offline_path(journal, receipt_public_key=public, chain_only=True)
    assert error.value.code == "journal_lineage_mismatch"


def test_independent_roots_get_random_nonces(tmp_path, monkeypatch):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    # Identical trace, arguments and clock across independent journal roots.
    monkeypatch.setenv("ARDUR_TRACE_ID", "same")
    monkeypatch.setattr(hook, "_utc_timestamp", lambda: "2025-01-01T00:00:00Z")
    nonces = set()
    for root in ("first", "second"):
        monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / root))
        hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)
        token = (tmp_path / root / "same" / "receipts.jsonl").read_text().strip()
        nonce = verify_receipt(token, public)["run_nonce"]
        nonces.add(nonce)
    assert len(nonces) == 2


@pytest.mark.parametrize(
    "adapter", ["openai-agents-sdk", "google-adk", "claude-code-projects"]
)
def test_provider_fixture_journal_verifies(tmp_path, adapter):
    from vibap.provider_adapter_fixture import run_fixture

    name = (
        "claude-project-context"
        if adapter == "claude-code-projects"
        else "provider-adapter"
    )
    mission = (
        Path(__file__).resolve().parents[2]
        / "examples"
        / "missions"
        / f"{name}-no-key-mission.json"
    )
    run_fixture(adapter_id=adapter, out_dir=tmp_path, mission_path=mission)
    public = load_public_key(keys_dir=tmp_path / "keys")
    report = verify_offline_path(
        tmp_path / "receipts.jsonl", receipt_public_key=public, chain_only=True
    )
    assert report["result"] == "verified_chain_only"


@pytest.mark.parametrize("case", ["canonical", "tool", "scope", "redacted"])
def test_narrow_denial_report(tmp_path, monkeypatch, case):
    hook, private, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    scope = tmp_path / "scope"
    scope.mkdir()
    passport = MissionPassport(
        agent_id="reader",
        mission="inspect",
        allowed_tools=["Read"],
        resource_scope=[str(scope / "*")],
        max_tool_calls=3,
        max_duration_s=60,
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(passport, private))
    path = str(scope / "private-file")
    if case == "scope":
        path = "private-file/" + "x" * 200
    if case == "redacted":
        path = "private-file/password=example-value"
    if case == "canonical":
        path += "x" * (4090 - len(path))
    tool = "mcp__x__" + "t" * 4072 if case == "tool" else "Read"
    result = hook.handle_pre_tool_use(
        {"tool_name": tool, "tool_input": {"file_path": path}}, keys_dir=tmp_path
    )
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    journal = verify_journal(tmp_path, public, 1)
    claims = verify_receipt(journal.read_text().strip(), public)
    if case != "tool":
        reason = claims["reason"]
        assert len(reason) < 1024
        assert str(scope) in reason
        assert reason in result["hookSpecificOutput"]["permissionDecisionReason"]
    if case == "scope":
        assert f"resource '{path[:117]}...' is outside resource_scope" in reason
    if case == "redacted":
        from vibap.offline_verification import render_cli_report, render_html_report

        report = verify_offline_path(
            journal, receipt_public_key=public, chain_only=True
        )
        assert "private-file/password=[REDACTED]" in report["timeline"][0]["reason"]
        for output in (
            json.dumps(report),
            render_cli_report(report),
            render_html_report(report),
        ):
            assert "example-value" not in output
    if case == "canonical":
        assert "canonical path resolution failed" in claims["reason"]
        assert "Errno" not in claims["reason"]
    if case == "tool":
        assert len(claims["reason"]) > 4096
        item = verify_offline_path(journal, receipt_public_key=public, chain_only=True)[
            "timeline"
        ][0]
        assert item["reason"].startswith("[ardur:shortened ")
        assert item["policy_outcomes"][0]["reason"] == item["reason"]


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("t" * 4080, id="4080"),
        pytest.param("t" * 100_000, id="100000"),
        pytest.param("A\nB\x1bC\x00D'E\"F", id="controls"),
    ],
)
def test_narrow_description_refusal(tmp_path, monkeypatch, name):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    result = hook.handle_pre_tool_use(
        {"tool_name": name, "tool_input": {}}, keys_dir=tmp_path
    )
    assert len(json.dumps(result)) < 512
    output = result["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    hook_reason = output["permissionDecisionReason"]
    assert len(hook_reason) < 300
    assert hook_reason.isprintable()
    journal = verify_journal(tmp_path, public, 1)
    claim = verify_receipt(journal.read_text().strip(), public)
    reason = claim["reason"]
    assert len(reason) < 300
    display = (
        f"'{name[:64]}…' ({len(name)} characters)"
        if len(name) > 64
        else "'A?B?C?D?E?F'"
    )
    assert reason == (
        f"tool {display} has no Ardur description in "
        "this version; update Ardur, or remove the tool from the session"
    )
    assert hook_reason == f"ardur: blocked - {reason}"
    item = verify_offline_path(journal, receipt_public_key=public, chain_only=True)[
        "timeline"
    ][0]
    assert item["reason"] == item["policy_outcomes"][0]["reason"] == reason


def _fixture_event(path):
    return dict(
        session_id="session",
        hook_event_name="BeforeTool",
        event_type="tool_decision",
        event_id="event",
        tool_name="read_file",
        tool_input={"path": path},
    )


@pytest.mark.parametrize("adapter", ["gemini_cli_hook", "codex_app_server_fixture"])
@pytest.mark.parametrize("fault", ["oversize", "symlink", "fifo", "stdin", "output"])
def test_fixture_block_on_failure(tmp_path, monkeypatch, capsys, adapter, fault):
    import io
    import os

    hook, _, public = setup_run(tmp_path, monkeypatch, adapter)
    handler = getattr(hook, "handle_pre_tool_call", None) or hook.handle_host_event
    handler(_fixture_event("first.txt"), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    before = journal.read_bytes()
    assert journal.stat().st_mode & 0o777 == 0o600
    original = journal.with_name("original")
    if fault in ("symlink", "fifo"):
        journal.rename(original)
        if fault == "symlink":
            journal.symlink_to(original)
        else:
            os.mkfifo(journal)
    event = _fixture_event("界" * 550000 if fault == "oversize" else "second.txt")
    monkeypatch.setattr(
        sys, "stdin", io.StringIO(json.dumps(event, ensure_ascii=False))
    )
    if fault == "stdin":

        def broken():
            raise OSError("sensitive-detail")

        monkeypatch.setattr(hook, "_load_json_stdin", broken)
    elif fault == "output":
        monkeypatch.setattr(hook, handler.__name__, lambda *a, **kw: {"bad": object()})
    capsys.readouterr()
    assert hook.main(["--keys-dir", str(tmp_path)]) == 2
    out = capsys.readouterr()
    assert json.loads(out.out)["block"] is True
    assert "Traceback" not in out.err and "sensitive-detail" not in out.err
    assert str(tmp_path) not in out.err and "regular file" not in out.err
    if original.exists():
        journal.unlink()
        original.rename(journal)
    assert journal.read_bytes() == before
    handler(_fixture_event("last.txt"), keys_dir=tmp_path)
    verify_journal(tmp_path, public, 2)


@pytest.mark.parametrize("adapter", ["gemini_cli_hook", "codex_app_server_fixture"])
def test_fixture_writer_overtaken(tmp_path, monkeypatch, adapter):
    hook, _, public = setup_run(tmp_path, monkeypatch, adapter)
    handler = getattr(hook, "handle_pre_tool_call", None) or hook.handle_host_event
    lock = hook._locked
    now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=2)

    @contextmanager
    def overtaken(state):
        nonlocal now
        now += timedelta(seconds=1)
        monkeypatch.setattr(hook, "_locked", lock)
        handler(_fixture_event("first.txt"), keys_dir=tmp_path)
        with lock(state):
            yield

    monkeypatch.setattr(
        hook, "_utc_timestamp", lambda: now.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    monkeypatch.setattr(hook, "_locked", overtaken)
    handler(_fixture_event("second.txt"), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 2)
    first, second = [
        verify_receipt(line, public) for line in journal.read_text().splitlines()
    ]
    assert first["timestamp"] == second["timestamp"] == hook._utc_timestamp()
    assert first["step_id"] != second["step_id"]


def test_invisible_marker_prefix(tmp_path, monkeypatch):
    import unicodedata
    from vibap.offline_verification import render_cli_report, render_html_report

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    prefix = "".join(
        chr(i)
        for i in range(sys.maxunicode + 1)
        if unicodedata.category(chr(i)) == "Cf"
    )
    marker = "[ardur:shortened chars=6000 sha256=" + "a" * 64 + "]"
    hook.handle_pre_tool_use(
        {"tool_name": "Bash", "tool_input": {"command": prefix + marker}},
        keys_dir=tmp_path,
    )
    report = verify_offline_path(
        verify_journal(tmp_path, public, 1), receipt_public_key=public, chain_only=True
    )
    assert report["timeline"][0]["target"] == "[ardur:literal] " + prefix + marker
    for output in (render_cli_report(report), render_html_report(report)):
        assert "[ardur:literal] " + marker in output


@pytest.mark.parametrize(
    "case", ["empty-backend", "label", "blank", "oversize", "many"]
)
def test_proxy_journal_boundary(tmp_path, case):
    from vibap.proxy import GovernanceProxy, Decision

    key, public = generate_keypair(keys_dir=tmp_path)
    policies = {
        "empty-backend": [{"backend": ""}],
        "label": [{"backend": "missing", "label": "x" * 257}],
        "many": [{"backend": "native"}] * 1024,
    }
    mission = MissionPassport(
        agent_id="reader",
        mission="inspect",
        allowed_tools=["read_file"],
        resource_scope=[str(tmp_path / "*")],
        additional_policies=policies.get(case, []),
    )
    proxy = GovernanceProxy(
        log_path=tmp_path / "log.jsonl",
        state_dir=tmp_path / "state",
        public_key=public,
        private_key=key,
    )
    session = proxy.start_session(issue_passport(mission, key))
    path = tmp_path / ("界" * 550000 if case == "oversize" else "item")
    tool = "" if case == "blank" else "read_file"
    if case == "empty-backend":
        decision, _ = proxy.evaluate_tool_call(session, tool, {"path": str(path)})
        assert decision == Decision.DENY
    else:
        decision, reason = proxy.evaluate_tool_call(session, tool, {"path": str(path)})
        assert (decision, reason) == (Decision.DENY, "receipt_refused")
        assert session.tool_call_count == 0
        assert session.tool_call_count_by_class == {}
        with pytest.raises(ValueError, match="prior permitted"):
            proxy.record_tool_result(session.jti, "unexpected", 1)
        assert (
            not proxy.receipts_log_path.exists()
            and session.last_receipt_full_hash is None
        )
        if case in policies:
            return
        proxy.evaluate_tool_call(session, "read_file", {"path": str(tmp_path / "item")})
    report = verify_offline_path(
        proxy.receipts_log_path, receipt_public_key=public, chain_only=True
    )
    assert report["summary"]["receipt_count"] == 1


def test_excess_hook_policy_outcomes(tmp_path, monkeypatch):
    hook, key, _ = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    mission = MissionPassport(
        agent_id="reader",
        mission="inspect",
        allowed_tools=["Read"],
        resource_scope=[str(tmp_path / "*")],
        additional_policies=[{"backend": "native"}] * 1024,
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, key))
    event = dict(read_event(1), tool_input={"file_path": str(tmp_path / "file")})
    result = hook.handle_pre_tool_use(event, keys_dir=tmp_path)
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert not list((tmp_path / "chain").rglob("receipts.jsonl"))


def test_append_after_unterminated_valid_receipt(tmp_path, monkeypatch):
    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    journal.write_bytes(journal.read_bytes().rstrip(b"\n"))
    verify_journal(tmp_path, public, 1)
    assert hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)["continue"]
    verify_journal(tmp_path, public, 2)


@pytest.mark.parametrize("limit", ["MAX_JOURNAL_ENTRIES", "MAX_INPUT_BYTES"])
def test_hook_journal_capacity(tmp_path, monkeypatch, limit):
    from vibap import hook_run_nonce, offline_verification

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    before = journal.read_bytes()
    bound = 1 if limit == "MAX_JOURNAL_ENTRIES" else len(before)
    monkeypatch.setattr(offline_verification, limit, bound)
    monkeypatch.setattr(hook_run_nonce, limit, bound, raising=False)
    result = hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (
        "new passport or trace"
        in result["hookSpecificOutput"]["permissionDecisionReason"]
    )
    assert journal.read_bytes() == before
    verify_journal(tmp_path, public, 1)


@pytest.mark.parametrize("phase", ["post", "post-failure", "subagent"])
def test_observation_byte_limit(tmp_path, monkeypatch, phase):
    from vibap import hook_run_nonce

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    assert hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)["continue"]
    journal = verify_journal(tmp_path, public, 1)
    before = journal.read_bytes()
    monkeypatch.setattr(hook_run_nonce, "MAX_INPUT_BYTES", len(before))
    with pytest.raises(hook_run_nonce.JournalFullError):
        if phase == "subagent":
            hook.handle_subagent_start(
                dict(session_id="session-1", agent_id="child", agent_type="Explore"),
                keys_dir=tmp_path,
            )
        elif phase == "post-failure":
            hook.handle_post_tool_use_failure(
                {**read_event(1), "error": "failed"}, keys_dir=tmp_path
            )
        else:
            hook.handle_post_tool_use(read_event(1), keys_dir=tmp_path)
    assert journal.read_bytes() == before
    assert not journal.with_name(hook.SUBAGENT_REGISTRY_FILENAME).exists()


@pytest.mark.parametrize("command", ["gemini-cli-hook", "codex-app-server-event"])
def test_invalid_hook_path_blocks(command, capsys):
    from vibap.cli import main

    assert main([command, "--keys-dir", " "]) == 2
    assert json.loads(capsys.readouterr().out)["block"] is True


@pytest.mark.parametrize("char", ["\ufe0f", "\u034f", "\u3164", "\u115f", "\U000e0100"])
def test_ignorable_marker_prefix_preserves_text(char):
    from vibap.offline_verification import _report_label

    text = f"{char} [ar{char}dur:shortened chars=123]"
    assert _report_label(text, text, 4096) == "[ardur:literal] " + text


def test_byte_reserve_covers_completion(tmp_path, monkeypatch):
    from vibap import hook_run_nonce

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    assert hook.handle_pre_tool_use(read_event(1), keys_dir=tmp_path)["continue"]
    journal = verify_journal(tmp_path, public, 1)
    before = journal.read_bytes()
    # A second pre token would fit, but would consume the result reserve.
    limit = len(before) + hook_run_nonce.MAX_TOKEN_BYTES + 1
    monkeypatch.setattr(hook_run_nonce, "MAX_INPUT_BYTES", limit)
    output = hook.handle_pre_tool_use(read_event(2), keys_dir=tmp_path)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert journal.read_bytes() == before
    hook.handle_post_tool_use(read_event(1), keys_dir=tmp_path)
    verify_journal(tmp_path, public, 2)


def test_capacity_notice_once_per_cached_trace(tmp_path, monkeypatch):
    from vibap import hook_run_nonce

    hook, _, _ = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    monkeypatch.setattr(hook_run_nonce, "MAX_JOURNAL_ENTRIES", 10)
    monkeypatch.setattr(hook_run_nonce, "RESERVED_ENTRIES", 0)
    messages = [
        hook.handle_pre_tool_use(read_event(i), keys_dir=tmp_path)["systemMessage"]
        for i in range(10)
    ]
    assert [i for i, text in enumerate(messages) if "nearly full" in text] == [8]


def test_shared_journal_reserves_observations(tmp_path, monkeypatch, capsys):
    from vibap import hook_run_nonce, offline_verification, receipt

    hook, _, public = setup_run(tmp_path, monkeypatch, "claude_code_hook")
    assert hook.HOOK_STATE_MAX_BYTES == receipt.MAX_INPUT_BYTES == 64 * 1024**2
    assert hook.HOOK_STATE_MAX_RECEIPTS == receipt.MAX_JOURNAL_ENTRIES == 8192
    # Scale down the boundary while keeping the real signing and verification paths.
    monkeypatch.setattr(hook_run_nonce, "MAX_JOURNAL_ENTRIES", 40)
    monkeypatch.setattr(offline_verification, "MAX_JOURNAL_ENTRIES", 40)
    monkeypatch.setattr(hook_run_nonce, "RESERVED_ENTRIES", 4)
    for index in range(35):
        result = hook.handle_pre_tool_use(read_event(index), keys_dir=tmp_path)
        assert result["continue"]
    assert "nearly full" not in capsys.readouterr().err
    result = hook.handle_pre_tool_use(read_event(35), keys_dir=tmp_path)
    assert result["continue"] and "nearly full (36/40" in result["systemMessage"]
    assert "nearly full (36/40" in capsys.readouterr().err

    def blocked():
        result = hook.handle_pre_tool_use(read_event(36), keys_dir=tmp_path)
        output = result["hookSpecificOutput"]
        assert output["permissionDecision"] == "deny"
        assert "new passport or trace" in output["permissionDecisionReason"]

    blocked()
    verify_journal(tmp_path, public, 36)
    hook.handle_post_tool_use(read_event(34), keys_dir=tmp_path)
    hook.handle_post_tool_use_failure(
        {**read_event(35), "error": "failed"}, keys_dir=tmp_path
    )
    child = dict(session_id="session-1", agent_id="child", agent_type="Explore")
    hook.handle_subagent_start(child, keys_dir=tmp_path)
    hook.handle_subagent_stop(child, keys_dir=tmp_path)
    blocked()
    journal = verify_journal(tmp_path, public, 40)
    before = journal.read_bytes()
    with pytest.raises(hook_run_nonce.JournalFullError):
        hook.handle_post_tool_use(read_event(33), keys_dir=tmp_path)
    assert journal.read_bytes() == before


@pytest.mark.parametrize("adapter", ["gemini_cli_hook", "codex_app_server_fixture"])
def test_fixture_full_journal_denial(tmp_path, monkeypatch, adapter):
    from vibap import hook_run_nonce

    hook, _, public = setup_run(tmp_path, monkeypatch, adapter)
    handler = getattr(hook, "handle_pre_tool_call", None) or hook.handle_host_event
    monkeypatch.setattr(hook_run_nonce, "MAX_JOURNAL_ENTRIES", 1)
    handler(_fixture_event("first.txt"), keys_dir=tmp_path)
    result = handler(_fixture_event("last.txt"), keys_dir=tmp_path)
    assert result["block"] and "new passport or trace" in result["message"]
    verify_journal(tmp_path, public, 1)


def test_event_command_blocks_failed_append(tmp_path, monkeypatch, capsys):
    import io
    from vibap.cli import main

    hook, _, public = setup_run(tmp_path, monkeypatch, "codex_app_server_fixture")
    hook.handle_host_event(_fixture_event("first.txt"), keys_dir=tmp_path)
    journal = verify_journal(tmp_path, public, 1)
    original = journal.rename(journal.with_name("original"))
    journal.symlink_to(original)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(_fixture_event("next"))))
    capsys.readouterr()
    assert main(["codex-app-server-event", "--keys-dir", str(tmp_path)]) == 2
    output = capsys.readouterr()
    assert json.loads(output.out)["block"] is True
    assert not output.err and str(tmp_path) not in output.out
