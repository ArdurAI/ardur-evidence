"""Telemetry mapper tests for the Claude Code hook."""

from __future__ import annotations

import pytest

from vibap.claude_code_telemetry import (
    DECLARED_TELEMETRY_FIELDS,
    _TOOL_MAPPERS,
    _mcp_fallback_mapping,
    map_tool_call,
)

# Keep this inventory independent of the registry so a dropped mapper fails here.
SESSION_TOOLS = {
    "AskUserQuestion",
    "EnterPlanMode",
    "ExitPlanMode",
    "TaskCreate",
    "TaskGet",
    "TaskList",
    "TaskUpdate",
}
BUILTIN_TOOLS = {
    *SESSION_TOOLS,
    "Agent",
    "Bash",
    "BashOutput",
    "Edit",
    "Glob",
    "Grep",
    "KillShell",
    "LS",
    "MultiEdit",
    "NotebookEdit",
    "NotebookRead",
    "Read",
    "Task",
    "TodoWrite",
    "WebFetch",
    "WebSearch",
    "Write",
}


# Sanity: the local tuple must match proxy.py's contract exactly.
def test_declared_telemetry_fields_match_proxy_contract() -> None:
    from vibap.proxy import DECLARED_TELEMETRY_FIELDS as PROXY_FIELDS

    assert DECLARED_TELEMETRY_FIELDS == PROXY_FIELDS


def test_protect_mode_builtins_have_explicit_telemetry_mappers() -> None:
    from vibap.cli import CLAUDE_CODE_PROTECT_MODES

    builtins = {
        name
        for mode in CLAUDE_CODE_PROTECT_MODES.values()
        for field in ("allowed_tools", "forbidden_tools")
        for name in mode[field]
        if name != "*" and not name.startswith("mcp__")
    }
    assert builtins <= _TOOL_MAPPERS.keys()


def test_only_known_builtins_have_explicit_mappers() -> None:
    assert _TOOL_MAPPERS.keys() == BUILTIN_TOOLS
    for name in BUILTIN_TOOLS:
        assert _TOOL_MAPPERS[name] is not _mcp_fallback_mapping
        arguments = map_tool_call(tool_name=name, tool_input={})
        assert arguments["resource_family"] != "external_tool", name
        for field in DECLARED_TELEMETRY_FIELDS:
            assert arguments[field] not in (None, ""), (name, field)

    fallback = map_tool_call(tool_name="mcp__server__tool", tool_input={})
    assert fallback["target"] == "<mcp>"
    assert fallback["action_class"] == "invoke"
    assert fallback["resource_family"] == "external_tool"
    assert fallback["side_effect_class"] == "network_read"


@pytest.mark.parametrize(
    "tool,field,path",
    [
        ("NotebookRead", "notebook_path", "secrets/notes.ipynb"),
        ("LS", "path", "secrets/reports"),
    ],
)
def test_path_reads_use_their_own_path_and_read_classes(tool, field, path):
    arguments = map_tool_call(
        tool_name=tool, tool_input={field: path, "file_path": "other.txt"}
    )
    assert arguments["target"] == path
    assert arguments["action_class"] == "read"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "none"
    assert arguments["content_class"] == "user_input"
    assert arguments["sensitivity"] == "low"
    assert arguments["budget_delta"] == 1


@pytest.mark.parametrize(
    "tool,tool_input,target,action,family,effect",
    [
        ("TodoWrite", {"todos": []}, "todos", "invoke", "agent", "none"),
        ("BashOutput", {"bash_id": "build"}, "build", "read", "shell", "none"),
        ("KillShell", {"shell_id": "job"}, "job", "invoke", "shell", "state_change"),
    ],
)
def test_local_tools_describe_their_actual_effect(
    tool, tool_input, target, action, family, effect
):
    arguments = map_tool_call(tool_name=tool, tool_input=tool_input)
    assert arguments["side_effect_class"] != "network_read"
    assert arguments["resource_family"] != "external_tool"
    assert arguments["target"] == target
    assert arguments["action_class"] == action
    assert arguments["resource_family"] == family
    assert arguments["side_effect_class"] == effect
    if tool == "TodoWrite":
        assert arguments["content_class"] == "user_input"
        assert arguments["sensitivity"] == "low"
        assert arguments["budget_delta"] == 1


@pytest.mark.parametrize("tool", sorted(SESSION_TOOLS))
def test_session_tools_have_fixed_targets_and_no_side_effect(tool):
    payload = dict.fromkeys(("name", "uri", "target", "questions", "subject"), "text")
    arguments = map_tool_call(tool_name=tool, tool_input=payload)
    assert arguments["action_class"] == "invoke"
    assert arguments["resource_family"] == "agent"
    assert arguments["side_effect_class"] == "none"
    assert arguments["target"] == tool.lower()
    assert map_tool_call(tool_name=tool, tool_input={})["target"] == tool.lower()


@pytest.mark.parametrize("tool", ["BashOutput", "KillShell"])
def test_shell_target_uses_supplied_id_or_unknown(tool):
    assert map_tool_call(tool_name=tool, tool_input={"id": "job"})["target"] == "job"
    assert map_tool_call(tool_name=tool, tool_input={})["target"] == "<unknown>"


def test_read_tool_maps_to_filesystem_read_low_sensitivity() -> None:
    arguments = map_tool_call(
        tool_name="Read",
        tool_input={"file_path": "/tmp/x.txt"},
    )
    assert arguments["tool_name"] == "Read"
    assert arguments["action_class"] == "read"
    assert arguments["target"] == "/tmp/x.txt"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["content_class"] == "user_input"
    assert arguments["content_provenance"] == "claude_code_tool_input"
    assert arguments["side_effect_class"] == "none"
    assert arguments["visibility"] == "full"
    assert arguments["sensitivity"] == "low"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 1
    # Original input keys must be preserved alongside telemetry.
    assert arguments["file_path"] == "/tmp/x.txt"


def test_all_eleven_declared_fields_are_present_for_read() -> None:
    arguments = map_tool_call(
        tool_name="Read",
        tool_input={"file_path": "/tmp/x.txt"},
    )
    for field in DECLARED_TELEMETRY_FIELDS:
        assert field in arguments, f"missing {field}"
        value = arguments[field]
        assert value not in (None, ""), f"empty {field}"


def test_telemetry_mapper_defaults_envelope_signature_to_not_verified() -> None:
    arguments = map_tool_call(
        tool_name="mcp__custom__op",
        tool_input={"name": "resource"},
    )

    assert arguments["envelope_signature_valid"] == "not-verified"
    assert arguments["observed_manifest_digest"] == "not-observed"


def test_telemetry_mapper_preserves_explicit_envelope_verification() -> None:
    arguments = map_tool_call(
        tool_name="Read",
        tool_input={"file_path": "/tmp/x.txt", "envelope_signature_valid": True},
    )

    assert arguments["envelope_signature_valid"] is True


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


def test_write_tool_maps_to_filesystem_write_with_side_effect() -> None:
    arguments = map_tool_call(
        tool_name="Write",
        tool_input={"file_path": "/tmp/out.txt", "content": "hello"},
    )
    assert arguments["action_class"] == "write"
    assert arguments["target"] == "/tmp/out.txt"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "filesystem_write"
    assert arguments["sensitivity"] == "medium"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 2
    assert arguments["content"] == "hello"  # original input preserved


# ---------------------------------------------------------------------------
# Edit
# ---------------------------------------------------------------------------


def test_edit_tool_maps_to_filesystem_write_with_side_effect() -> None:
    arguments = map_tool_call(
        tool_name="Edit",
        tool_input={
            "file_path": "/src/main.py",
            "old_string": "foo",
            "new_string": "bar",
        },
    )
    assert arguments["action_class"] == "write"
    assert arguments["target"] == "/src/main.py"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "filesystem_write"
    assert arguments["sensitivity"] == "medium"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 2
    assert arguments["old_string"] == "foo"  # original input preserved


def test_multiedit_matches_edit_telemetry_and_preserves_edits() -> None:
    path = "src/main.py"
    edits = [
        {"old_string": "foo", "new_string": "bar"},
        {"old_string": "baz", "new_string": "qux"},
    ]
    edit = map_tool_call(tool_name="Edit", tool_input={"file_path": path, **edits[0]})
    multi = map_tool_call(
        tool_name="MultiEdit", tool_input={"file_path": path, "edits": edits}
    )

    assert multi["tool_name"] == "MultiEdit"
    assert multi["target"] == path
    assert multi["edits"] == edits
    for field in DECLARED_TELEMETRY_FIELDS:
        if field != "tool_name":
            assert multi[field] == edit[field], field


# ---------------------------------------------------------------------------
# Glob
# ---------------------------------------------------------------------------


def test_glob_tool_maps_to_filesystem_search_no_side_effect() -> None:
    arguments = map_tool_call(
        tool_name="Glob",
        tool_input={"path": "/src", "pattern": "**/*.py"},
    )
    assert arguments["action_class"] == "search"
    assert arguments["target"] == "/src:**/*.py"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "none"
    assert arguments["sensitivity"] == "low"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 1
    assert arguments["pattern"] == "**/*.py"  # original input preserved


def test_glob_tool_uses_cwd_placeholder_when_path_absent() -> None:
    arguments = map_tool_call(
        tool_name="Glob",
        tool_input={"pattern": "*.txt"},
    )
    assert arguments["target"] == "<cwd>:*.txt"


# ---------------------------------------------------------------------------
# Grep
# ---------------------------------------------------------------------------


def test_grep_tool_maps_to_filesystem_search_no_side_effect() -> None:
    arguments = map_tool_call(
        tool_name="Grep",
        tool_input={"path": "/src", "pattern": "def foo"},
    )
    assert arguments["action_class"] == "search"
    assert arguments["target"] == "/src:def foo"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "none"
    assert arguments["sensitivity"] == "low"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 1
    assert arguments["pattern"] == "def foo"  # original input preserved


def test_grep_tool_uses_cwd_placeholder_when_path_absent() -> None:
    arguments = map_tool_call(
        tool_name="Grep",
        tool_input={"pattern": "import os"},
    )
    assert arguments["target"] == "<cwd>:import os"


# ---------------------------------------------------------------------------
# Bash
# ---------------------------------------------------------------------------


def test_bash_tool_maps_to_shell_execute_high_sensitivity_instruction_bearing() -> None:
    arguments = map_tool_call(
        tool_name="Bash",
        tool_input={"command": "ls -la /tmp"},
    )
    assert arguments["action_class"] == "execute"
    assert arguments["target"] == "ls -la /tmp"
    assert arguments["resource_family"] == "shell"
    assert arguments["content_class"] == "user_instruction"
    assert arguments["side_effect_class"] == "process_launch"
    assert arguments["sensitivity"] == "high"
    assert arguments["instruction_bearing"] is True
    assert arguments["budget_delta"] == 5
    assert arguments["command"] == "ls -la /tmp"  # original input preserved


def test_bash_tool_keeps_full_command_as_policy_target() -> None:
    long_command = "echo " + "x" * 200
    arguments = map_tool_call(
        tool_name="Bash",
        tool_input={"command": long_command},
    )
    assert arguments["target"] == long_command


# ---------------------------------------------------------------------------
# Task
# ---------------------------------------------------------------------------


def test_task_tool_maps_to_agent_dispatch_medium_sensitivity_instruction_bearing() -> (
    None
):
    arguments = map_tool_call(
        tool_name="Task",
        tool_input={
            "subagent_type": "general-purpose",
            "description": "Summarise the repo",
        },
    )
    assert arguments["action_class"] == "dispatch"
    assert arguments["target"] == "general-purpose"
    assert arguments["resource_family"] == "agent"
    assert arguments["content_class"] == "user_instruction"
    assert arguments["side_effect_class"] == "subagent_launch"
    assert arguments["sensitivity"] == "medium"
    assert arguments["instruction_bearing"] is True
    assert arguments["budget_delta"] == 10
    assert arguments["description"] == "Summarise the repo"  # original input preserved


def test_agent_tool_maps_to_agent_dispatch_alias() -> None:
    arguments = map_tool_call(
        tool_name="Agent",
        tool_input={
            "agent_type": "general-purpose",
            "description": "Read README title",
            "prompt": "Read README.md and report the title",
        },
    )
    assert arguments["action_class"] == "dispatch"
    assert arguments["target"] == "general-purpose"
    assert arguments["resource_family"] == "agent"
    assert arguments["side_effect_class"] == "subagent_launch"
    assert arguments["instruction_bearing"] is True
    assert arguments["budget_delta"] == 10
    assert arguments["prompt"] == "Read README.md and report the title"


def test_task_tool_does_not_embed_description_in_target() -> None:
    long_desc = "Do this thing " + "y" * 100
    arguments = map_tool_call(
        tool_name="Task",
        tool_input={"subagent_type": "general-purpose", "description": long_desc},
    )
    assert arguments["target"] == "general-purpose"
    assert long_desc not in arguments["target"]


# ---------------------------------------------------------------------------
# WebFetch
# ---------------------------------------------------------------------------


def test_webfetch_tool_maps_to_network_fetch_medium_sensitivity() -> None:
    arguments = map_tool_call(
        tool_name="WebFetch",
        tool_input={"url": "https://example.com/page"},
    )
    assert arguments["action_class"] == "fetch"
    assert arguments["target"] == "https://example.com/page"
    assert arguments["resource_family"] == "network"
    assert arguments["content_class"] == "user_input"
    assert arguments["side_effect_class"] == "network_read"
    assert arguments["sensitivity"] == "medium"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 3
    assert arguments["url"] == "https://example.com/page"  # original input preserved


# ---------------------------------------------------------------------------
# WebSearch
# ---------------------------------------------------------------------------


def test_websearch_tool_maps_to_network_search_low_sensitivity() -> None:
    arguments = map_tool_call(
        tool_name="WebSearch",
        tool_input={"query": "python typing hints"},
    )
    assert arguments["action_class"] == "search"
    assert arguments["target"] == "python typing hints"
    assert arguments["resource_family"] == "network"
    assert arguments["content_class"] == "user_input"
    assert arguments["side_effect_class"] == "network_read"
    assert arguments["sensitivity"] == "low"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 2
    assert arguments["query"] == "python typing hints"  # original input preserved


def test_websearch_tool_truncates_query_to_128_chars() -> None:
    long_query = "search " + "z" * 200
    arguments = map_tool_call(
        tool_name="WebSearch",
        tool_input={"query": long_query},
    )
    assert len(arguments["target"]) == 128
    assert arguments["target"] == long_query[:128]


# ---------------------------------------------------------------------------
# NotebookEdit
# ---------------------------------------------------------------------------


def test_notebookedit_tool_maps_to_filesystem_write_with_cell_target() -> None:
    arguments = map_tool_call(
        tool_name="NotebookEdit",
        tool_input={"notebook_path": "/work/analysis.ipynb", "cell_id": "cell-42"},
    )
    assert arguments["action_class"] == "write"
    assert arguments["target"] == "/work/analysis.ipynb#cell-42"
    assert arguments["resource_family"] == "filesystem"
    assert arguments["side_effect_class"] == "filesystem_write"
    assert arguments["sensitivity"] == "medium"
    assert arguments["instruction_bearing"] is False
    assert arguments["budget_delta"] == 2
    assert (
        arguments["notebook_path"] == "/work/analysis.ipynb"
    )  # original input preserved


def test_notebookedit_tool_target_has_trailing_hash_when_cell_id_absent() -> None:
    arguments = map_tool_call(
        tool_name="NotebookEdit",
        tool_input={"notebook_path": "/work/analysis.ipynb"},
    )
    assert arguments["target"] == "/work/analysis.ipynb#"


# ---------------------------------------------------------------------------
# MCP fallback
# ---------------------------------------------------------------------------


def test_unknown_tool_uses_mcp_fallback_and_preserves_input() -> None:
    arguments = map_tool_call(
        tool_name="mcp__github__create_issue",
        tool_input={"title": "bug", "body": "broken", "repo": "owner/r"},
    )
    assert arguments["tool_name"] == "mcp__github__create_issue"
    assert arguments["action_class"] == "invoke"
    assert arguments["resource_family"] == "external_tool"
    assert arguments["side_effect_class"] == "network_read"
    assert arguments["sensitivity"] == "medium"
    assert arguments["budget_delta"] == 3
    assert arguments["title"] == "bug"  # original input preserved


def test_mcp_fallback_uses_uri_as_target_when_present() -> None:
    arguments = map_tool_call(
        tool_name="mcp__custom__read",
        tool_input={"uri": "custom://resource/path"},
    )
    assert arguments["target"] == "custom://resource/path"


def test_mcp_fallback_uses_name_as_target_when_uri_absent() -> None:
    arguments = map_tool_call(
        tool_name="mcp__custom__op",
        tool_input={"name": "my-resource"},
    )
    assert arguments["target"] == "my-resource"


def test_mcp_fallback_uses_mcp_placeholder_when_no_uri_or_name() -> None:
    arguments = map_tool_call(
        tool_name="mcp__custom__op",
        tool_input={"value": 42},
    )
    assert arguments["target"] == "<mcp>"


# ---------------------------------------------------------------------------
# Cross-mapper completeness gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Read", {"file_path": "/tmp/x.txt"}),
        ("Write", {"file_path": "/tmp/x.txt", "content": "y"}),
        ("Edit", {"file_path": "/tmp/x.txt", "old_string": "a", "new_string": "b"}),
        ("Glob", {"path": "/src", "pattern": "**/*.py"}),
        ("Grep", {"path": "/src", "pattern": "foo"}),
        ("Bash", {"command": "ls"}),
        ("Task", {"subagent_type": "general-purpose", "description": "do x"}),
        ("WebFetch", {"url": "https://example.com"}),
        ("WebSearch", {"query": "x"}),
        ("NotebookEdit", {"notebook_path": "/n.ipynb", "cell_id": "c1"}),
        ("mcp__custom__op", {"name": "x"}),
    ],
)
def test_every_mapper_emits_all_eleven_declared_fields(tool_name, tool_input) -> None:
    arguments = map_tool_call(tool_name=tool_name, tool_input=tool_input)
    for field in DECLARED_TELEMETRY_FIELDS:
        assert field in arguments, f"missing {field} for {tool_name}"
        value = arguments[field]
        # ``not in (None, "")`` accepts False and 0 (legitimate values for
        # instruction_bearing / budget_delta) but rejects None and empty
        # string — matching proxy._missing_declared_telemetry semantics.
        assert value not in (None, ""), f"empty {field} for {tool_name}"


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Bash", {"command": None}),
        ("WebFetch", {"url": None}),
        ("WebSearch", {"query": None}),
        ("NotebookEdit", {"notebook_path": None, "cell_id": None}),
    ],
)
def test_none_valued_inputs_yield_unknown_target_not_string_None(
    tool_name, tool_input
) -> None:
    """A caller passing ``None`` for a target-deriving field must produce a
    ``<unknown>``-style target, not the literal string ``"None"`` that
    ``str(None)`` would otherwise emit. Misleading audit receipts are worse
    than explicitly missing ones."""
    arguments = map_tool_call(tool_name=tool_name, tool_input=tool_input)
    assert "None" not in arguments["target"], (
        f"target for {tool_name} contains literal 'None': {arguments['target']!r}"
    )
