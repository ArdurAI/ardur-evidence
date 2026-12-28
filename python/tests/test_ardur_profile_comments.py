import json
import sys
from pathlib import Path
from textwrap import indent

import cedarpy
import pytest

from test_ardur_profile import _protect_args as _profile_args
from test_cli_protect import _protect_args
from test_hook_protect import handle_pre_tool_use
from vibap import cli
from vibap.ardur_profile import (
    PROFILE_TEMPLATES,
    ArdurProfile,
    ProfileCommentError,
    ProtectProfileError,
    load_ardur_profile,
    write_profile_template,
)
from vibap.passport import load_public_key, verify_passport


def _load(tmp_path: Path, text: str) -> ArdurProfile:
    path = tmp_path / "ARDUR.md"
    path.write_text(text, encoding="utf-8")
    return load_ardur_profile(path)


MULTILINE = "Multi-line HTML comments are not supported. Put each comment on one line."
START = "HTML comment must start the line."
END = "HTML comment must end the line."
INDENT = "Indent HTML comments with at most three spaces."
AMBIGUOUS = "Ambiguous HTML comment ending --!>."
STRAY = "Unexpected HTML comment ending -->."
HALF_REMOVED = (
    "this line ends with '-->' but has no '<!--'. "
    "Remove the closing marker too, or put the whole comment on one line."
)
NEXT_STEP = "Put each comment on a single line, starting with <!-- and ending with -->."

SETTINGS = [
    ("## Allow", "- Write files", "- Read files"),
    ("## Block", "- Edit files", "- Run commands"),
    ("## Block", "## Allow", "- Edit files"),
    ("Max tool calls: 10", "Max tool calls: 50", "Duration: 1h"),
    ("Duration: 30s", "Duration: 1d", "Max tool calls: 10"),
    ("Mission: Review", "Mission: Edit", "Mode: read only"),
    ("Mode: read only", "Mode: safe coding", "Mission: Review"),
    ("Protect folder: src", "Protect folder: .", "Mission: Review"),
    (
        "## Forbid Rules",
        "- r1: forbid_when tool_name Edit",
        "- r2: forbid_when tool_name Write",
    ),
    ("## Cedar Policy", "forbid(principal, action, resource);", "  // keep"),
    ("Mode: read only", "Allowed tools: Bash", ""),
    ("## Protect", "- Never delete files", "- Never publish"),
]


@pytest.mark.parametrize("before,setting,after", SETTINGS)
def test_one_line_comment_leaves_profile_unchanged(tmp_path, before, setting, after):
    expected = _load(tmp_path, f"{before}\n{after}\n")
    assert _load(tmp_path, f"{before}\n<!-- {setting} -->\n{after}\n") == expected


@pytest.mark.parametrize("setting", [setting for _, setting, _ in SETTINGS])
@pytest.mark.parametrize(
    "section", ["Allow", "Forbid Rules", "Cedar Policy", "Protect"]
)
def test_multiline_refused_at_opener(tmp_path, section, setting):
    error = ProtectProfileError if section == "Protect" else ProfileCommentError
    with pytest.raises(error) as exc:
        _load(tmp_path, f"## {section}\n\n  <!--\n{setting}\n-->\n")
    assert str(exc.value) == f"Line 3: {MULTILINE}"


@pytest.mark.parametrize("comment", ["<!-->", "<!--->", "<!---->", "<!-- -->"])
def test_empty_comment_keeps_next_items(tmp_path, comment):
    text = (
        f"## Block\n{comment}\n- Run shell commands\n## Allow\n{comment}\n- Read files"
    )
    assert _load(tmp_path, text) == ArdurProfile(
        forbidden_tools=["Bash"], allowed_tools=["Read"]
    )


@pytest.mark.parametrize("indent", ["", " ", "  ", "   "])
def test_one_line_spacing_and_file_encoding(tmp_path, indent):
    text = f"\ufeff{indent}<!-- note -->  \t\r\n## Cedar Policy\r\n{indent}<!-- x -->  \r\n// keep\r\n"
    assert _load(tmp_path, text) == ArdurProfile(cedar_policy="// keep")


def test_byte_order_mark_keeps_first_setting(tmp_path):
    assert _load(tmp_path, "\ufeffMode: read only") == ArdurProfile(mode="read only")


@pytest.mark.parametrize("separator", ["\f", "\v"], ids=["form-feed", "vertical-tab"])
def test_only_newlines_split_tool_items(tmp_path, separator):
    # Markdown keeps form feeds and vertical tabs on the same physical line.
    item = f"Read files{separator}- Run shell commands"
    assert _load(tmp_path, f"## Allow\n- {item}") == ArdurProfile(allowed_tools=[item])


def test_form_feed_and_bullet_make_an_unknown_heading(tmp_path):
    text = "## Allow\f- Read files\n- Run shell commands"
    assert _load(tmp_path, text) == ArdurProfile()


@pytest.mark.parametrize("section", ["Cedar Policy", "Advanced Cedar Policy"])
@pytest.mark.parametrize("marker", ["<!--", "<!-- c -->"])
def test_cedar_keeps_literal_comment_markers(tmp_path, section, marker):
    policy = f'  when {{ context.pattern == "{marker}" }};'
    assert _load(tmp_path, f"## {section}\n{policy}") == ArdurProfile(
        cedar_policy=policy
    )


def test_cedar_preserves_closers_in_strings_and_line_comments(tmp_path):
    policy = (
        "forbid(principal, action, resource) // note -->\n"
        'when { context.pattern == "first -->\nsecond" };'
    )
    cedarpy.policies_to_json_str(policy)
    assert _load(tmp_path, f"## Cedar Policy\n{policy}").cedar_policy == policy


def test_closer_in_middle_of_value_after_complete_comment(tmp_path):
    text = "## Forbid Rules\n<!-- note -->\n- r1: forbid_when arg_contains a-->b"
    assert _load(tmp_path, text).forbid_rules == [
        {"id": "r1", "forbid_when": {"arg_contains": ["a-->b"]}}
    ]


@pytest.mark.parametrize("section", ["Forbid Rules", "Compliance Rules", "Block Rules"])
@pytest.mark.parametrize(
    "predicate",
    [
        "tool_name Bash, arg_contains rm <!-- c -->",
        "tool_name Bash <!-->",
        "tool_name Bash <!--->",
        "arg_contains <!-- a --!>",
    ],
)
def test_forbid_rule_refuses_inline_comment(tmp_path, section, predicate):
    item = f"- r8: forbid_when {predicate}"
    with pytest.raises(ProfileCommentError) as exc:
        _load(tmp_path, f"## {section}\n{item}")
    assert str(exc.value) == f"Line 2: {START}"


@pytest.mark.parametrize("section", ["Forbid Rules", "Compliance Rules", "Block Rules"])
@pytest.mark.parametrize("value", ["--> <!--", "<!--", "<!-- <!--"])
def test_forbid_rule_keeps_literal_comment_opener(tmp_path, section, value):
    text = f"## {section}\n- r1: forbid_when arg_contains {value}"
    assert _load(tmp_path, text) == ArdurProfile(
        forbid_rules=[{"id": "r1", "forbid_when": {"arg_contains": [value]}}]
    )


@pytest.mark.parametrize(
    "section", ["Allow", "Protect", "Cedar Policy", "Forbid Rules"]
)
@pytest.mark.parametrize(
    "line,reason",
    [
        ("<!-- note", MULTILINE),
        ("<!-- note --> more", END),
        ("<!-- note --> text -->", END),
        ("<!--> more", END),
        ("<!---> more", END),
        ("<!-- note -->\u00a0", END),
        ("<!-- note --!>", AMBIGUOUS),
        ("<!-- note --!> -->", AMBIGUOUS),
        ("## Block <!-- x -->", START),
        ("Forbidden tools: Bash <!-- x -->", START),
        ("Max tool calls: 5 <!-- x -->", START),
        ("Mission: Review <!-- x -->", START),
        ("- Read files <!-- only docs -->", START),
        ("- <!-- x -->", START),
        ("    <!-- x -->", INDENT),
        ("\t<!-- x -->", INDENT),
        ("  \t<!-- x -->", INDENT),
        ("\u00a0<!-- x -->", INDENT),
        ("\u3000<!-- x -->", INDENT),
        ("\u2003<!-- x -->", INDENT),
        ("-->", STRAY),
        ("--> more", STRAY),
    ],
)
def test_invalid_comment_refused(tmp_path, section, line, reason):
    error = ProtectProfileError if section == "Protect" else ProfileCommentError
    with pytest.raises(error) as exc:
        _load(tmp_path, f"## {section}\n{line}\n")
    assert str(exc.value) == f"Line 2: {reason}"


@pytest.mark.parametrize("section", ["Allow", "Forbid Rules"])
def test_prose_before_comment_refused(tmp_path, section):
    with pytest.raises(ProfileCommentError) as exc:
        _load(tmp_path, f"## {section}\nnotes <!-- x -->")
    assert str(exc.value) == f"Line 2: {START}"


def test_fence_does_not_change_comment_parsing(tmp_path):
    with pytest.raises(ProfileCommentError) as exc:
        _load(tmp_path, "```\n<!--\n- Edit files\n-->\n```")
    assert str(exc.value) == f"Line 2: {MULTILINE}"


def test_commented_protect_heading_leaves_rule_outside_protect(tmp_path):
    with pytest.raises(ProtectProfileError) as exc:
        _load(tmp_path, "<!-- ## Protect -->\n- Never publish")
    assert str(exc.value) == "Line 2: Protect rules must be under '## Protect'."


def test_reserved_protect_name_cannot_be_a_forbid_rule(tmp_path):
    with pytest.raises(ProtectProfileError) as exc:
        _load(tmp_path, "## Forbid Rules\n- Never change: forbid_when tool_name Bash")
    assert str(exc.value) == "Line 2: Protect rules must be under '## Protect'."


def test_one_line_comment_and_unknown_lines(tmp_path):
    text = "Unknown setting: note\n## Allow\n  <!-- - Write files -->  \nProse\n- Read files"
    assert _load(tmp_path, text) == ArdurProfile(allowed_tools=["Read"])


@pytest.mark.parametrize("json_output", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(
    "section,line,reason",
    [
        ("Allow", "<!--\n- Write files\n-->", MULTILINE),
        ("Allow", "<!-- note --> more", END),
        ("Allow", "<!-- note --!>", AMBIGUOUS),
        ("Allow", "- Read files <!-- only docs -->", START),
        ("Allow", "\u00a0<!-- x -->", INDENT),
        ("Allow", "-->", STRAY),
        ("Allow", "- Read files -->  \t", HALF_REMOVED),
        (
            "Forbid Rules",
            "- block_sensitive: forbid_when target_matches ^/etc/ -->",
            HALF_REMOVED,
        ),
        ("Cedar Policy", "forbid(principal, action, resource) -->", HALF_REMOVED),
        ("Advanced Cedar Policy", 'when { context.path == "//" }; -->', HALF_REMOVED),
        ("Protect", "- Never publish -->", HALF_REMOVED),
        ("Protect", "<!--\n- Never publish\n-->", MULTILINE),
    ],
)
def test_protect_refuses_malformed_comment(
    tmp_path, capsys, monkeypatch, section, line, reason, json_output
):
    monkeypatch.chdir(tmp_path)
    profile = tmp_path / "ARDUR.md"
    profile.write_text(f"## {section}\n{line}\n", encoding="utf-8")
    args = _protect_args(tmp_path, profile=profile, keys_dir=tmp_path / "keys")
    args.json = json_output
    message = f"Line 2: {reason}"

    assert args.func(args) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Traceback" not in captured.out
    if json_output:
        result = json.loads(captured.out)
        assert result["ok"] is False
        assert result["condition"] == "protect_profile_invalid"
        assert result["detail"] == message
        if section == "Protect":
            assert result["next_steps"] == []
        else:
            assert result["next_steps"][0]["detail"] == NEXT_STEP
    else:
        assert message in captured.out.splitlines()
        if section != "Protect":
            assert "Next steps:" in captured.out
            assert NEXT_STEP in captured.out
    assert list(tmp_path.iterdir()) == [profile]


@pytest.mark.parametrize("name", PROFILE_TEMPLATES)
def test_template_profile_unchanged(tmp_path, name):
    expected = {
        "read-only": ArdurProfile(
            mode="read only",
            mission="Review this project without changing files or running commands.",
            scope=".",
            max_tool_calls=100,
            max_duration_s=86400,
            allowed_tools=["Read", "Glob", "Grep"],
            forbidden_tools=["Bash", "Edit", "MultiEdit", "Write"],
        ),
        "safe-coding": ArdurProfile(
            mode="safe coding",
            mission="Help with coding inside this project, but do not run shell commands.",
            scope=".",
            max_tool_calls=250,
            max_duration_s=86400,
            allowed_tools=["Read", "Glob", "Grep", "Edit", "MultiEdit", "Write"],
            forbidden_tools=["Bash"],
        ),
        "personal-firewall": ArdurProfile(
            mode="personal firewall",
            mission="Help inside this project while keeping risky actions local and reviewable.",
            scope=".",
            max_tool_calls=40,
            max_duration_s=14400,
            allowed_tools=["Read", "Glob", "Grep", "Edit", "MultiEdit", "Write"],
            forbidden_tools=["Bash", "WebFetch", "WebSearch"],
            forbid_rules=[
                {
                    "id": "personal_secret_like_content",
                    "forbid_when": {"secret_like_content": "true"},
                }
            ],
        ),
    }
    path = write_profile_template(tmp_path / "ARDUR.md", template=name)
    assert load_ardur_profile(path) == expected[name]


def _activate(text, prefix):
    return "\n".join(
        line.removeprefix("<!-- ").removesuffix(" -->")
        if line.startswith(f"<!-- {prefix}")
        else line
        for line in text.split("\n")
    )


@pytest.mark.parametrize(
    "rule_id,predicate",
    [
        ("block_sensitive", {"target_matches": "^/etc/"}),
        ("block_credentials", {"arg_contains": ["password", "api_key"]}),
    ],
)
def test_uncomment_template_rule(tmp_path, rule_id, predicate):
    text = _activate(PROFILE_TEMPLATES["safe-coding"], f"- {rule_id}:")
    assert _load(tmp_path, text).forbid_rules == [
        {"id": rule_id, "forbid_when": predicate}
    ]


def test_uncomment_template_cedar(tmp_path):
    text = _activate(PROFILE_TEMPLATES["safe-coding"], "forbid(")
    policy = _load(tmp_path, text).cedar_policy
    assert policy == 'forbid(principal, action == Action::"Write", resource);'
    cedarpy.policies_to_json_str(policy)


def test_cedar_below_template_comments(tmp_path):
    policy = '  // keep\nforbid(principal, action == Action::"Write", resource);'
    text = PROFILE_TEMPLATES["safe-coding"] + policy
    assert _load(tmp_path, text).cedar_policy == policy


def _hash_message(number, section):
    return (
        f"Line {number}: text after this '#' line would be read as part of the "
        f"{section} section. Use a '## ' heading for a new section, write the note "
        "as a one-line <!-- comment -->, or move it."
    )


@pytest.mark.parametrize("heading", ["# Allow", "## Allow"])
@pytest.mark.parametrize(
    "note",
    ["Deny", "Block:", "Blocklist", "Never", "Forbidden", "Not allowed", "Title"],
)
def test_stray_heading_between_items(tmp_path, heading, note):
    text = f"{heading}\n- Read files\n# {note}\n- Run shell commands\n- Write files"
    with pytest.raises(ProfileCommentError) as exc:
        _load(tmp_path, text)
    assert str(exc.value) == _hash_message(3, "allow")


@pytest.mark.parametrize(
    "section,content",
    [
        ("Allow", "- Read files"),
        ("Block", "* Run shell commands"),
        ("Allowed tools", "- Write"),
        ("Advanced forbidden tools", "- Bash"),
        ("Forbid Rules", "- first: forbid_when tool_name Write"),
        ("Compliance Rules", "* second: forbid_when tool_name Read"),
        ("Block Rules", "- incomplete"),
        ("Cedar Policy", "forbid(principal, action, resource);"),
        ("Advanced Cedar Policy", "  // keep"),
    ],
)
def test_first_stray_hash_before_content(tmp_path, section, content):
    text = (
        f"### {section}\n# keep this read only\nMode: safe coding\n"
        f"<!-- note -->\n# - example\n\n{content}"
    )
    with pytest.raises(ProfileCommentError) as exc:
        _load(tmp_path, text)
    assert str(exc.value) == _hash_message(2, section.lower())


def test_hash_before_settings_or_heading_or_end(tmp_path):
    text = (
        "# Title\n- Write\n## Allow\n- Read\n# note\nMission: Review\nMode: read only\n"
        "Duration: 1h\nAllowed tools: Glob\n# Block\n- Write\n#\n### Notes\n- Read\n"
        "## Cedar Policy\n# note\nForbidden tools: Bash\n- ignored\n# end"
    )
    assert _load(tmp_path, text) == ArdurProfile(
        mission="Review",
        mode="read only",
        max_duration_s=3600,
        allowed_tools=["Read", "Glob"],
        forbidden_tools=["Write", "Bash"],
    )


def test_single_hash_known_headings_start_sections(tmp_path):
    text = (
        "# Allow\n- Read files\n# Block\n- Run shell commands\n"
        "# Forbid Rules\n- first: forbid_when tool_name Write\n"
        "# advanced   CEDAR policy\npermit(principal, action, resource);\n"
    )
    assert _load(tmp_path, text) == ArdurProfile(
        allowed_tools=["Read"],
        forbidden_tools=["Bash"],
        forbid_rules=[{"id": "first", "forbid_when": {"tool_name": "Write"}}],
        cedar_policy="permit(principal, action, resource);",
    )


@pytest.mark.parametrize(
    "sections,allowed,blocked,tool,reason",
    [
        (
            "## Allow\n<!-- keep this read only -->\n- Read files\n- Search files",
            ["Read", "Glob", "Grep"],
            [],
            "Write",
            "not in allowed_tools",
        ),
        (
            "## Allow\n- Run shell commands\n## Block\n<!-- never these -->\n- Run shell commands",
            ["Bash"],
            ["Bash"],
            "Bash",
            "in forbidden_tools",
        ),
        (
            "# Allow\n- Read files\n- Write files\n# Block\n- Run shell commands\n"
            "# Forbid Rules\n- first: forbid_when tool_name Write",
            ["Read", "Write"],
            ["Bash"],
            "Write",
            "first",
        ),
    ],
    ids=["allow", "block", "known-headings"],
)
def test_html_notes_and_known_headings_enforce_tool_restrictions(
    tmp_path, monkeypatch, sections, allowed, blocked, tool, reason
):
    profile = _load(tmp_path, f"Mode: safe coding\n{sections}\n")
    assert profile.allowed_tools == allowed
    assert profile.forbidden_tools == blocked

    project = tmp_path / "project"
    project.mkdir()
    args = _protect_args(
        tmp_path, profile=tmp_path / "ARDUR.md", plugin_dir=_profile_args().plugin_dir
    )
    assert args.func(args) == 0
    monkeypatch.setenv("VIBAP_HOME", str(args.home))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "receipts"))
    inputs = {
        "Write": {"file_path": str(project / "notes.txt"), "content": "notes"},
        "Bash": {"command": "echo hello"},
    }
    result = handle_pre_tool_use(
        {"tool_name": tool, "tool_input": inputs[tool], "cwd": str(project)},
        keys_dir=Path(args.home) / "keys",
    )
    decision = result["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert reason in decision["permissionDecisionReason"]


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize(
    "section,example",
    [
        ("Forbid Rules", "- example: forbid_when tool_name Write"),
        ("Cedar Policy", "permit(principal, action, resource);"),
        ("Allow", "- Read files"),
        ("Block", "- Run shell commands"),
    ],
)
def test_setup_refuses_content_after_note(tmp_path, capsys, section, example, as_json):
    profile = tmp_path / "ARDUR.md"
    profile.write_text(
        f"## {section}\n# Uncomment to activate\n# - example\n{example}\n",
        encoding="utf-8",
    )
    args = _protect_args(tmp_path, profile=profile)
    args.json = as_json
    assert args.func(args) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    message = _hash_message(2, section.lower())
    if as_json:
        result = json.loads(captured.out)
        assert result["ok"] is False
        assert result["condition"] == "protect_profile_invalid"
        assert result["detail"] == message
    else:
        assert message in captured.out.splitlines()
    assert list(tmp_path.iterdir()) == [profile]


@pytest.mark.parametrize(
    "example,tool,reason",
    [
        ("block_sensitive", "Write", "block_sensitive"),
        ("block_credentials", "Write", "block_credentials"),
        ("cedar", "Write", "matched:"),
        ("cedar", "Read", None),
    ],
)
def test_template_example_hook_decision(tmp_path, monkeypatch, example, tool, reason):
    text = PROFILE_TEMPLATES["safe-coding"]
    active = _activate(text, "forbid(" if example == "cedar" else f"- {example}:")
    project = tmp_path / "project"
    project.mkdir()
    scope = Path("/etc") if example == "block_sensitive" else project
    inputs = {
        "Read": {},
        "Write": {"content": "password"},
    }
    call = {
        "tool_name": tool,
        "tool_input": {"file_path": str(scope / "example.txt"), **inputs[tool]},
        "cwd": str(scope),
    }
    for name, source in [("off", text), ("on", active)]:
        root = tmp_path / name
        root.mkdir()
        profile = root / "ARDUR.md"
        profile.write_text(source, encoding="utf-8")
        args = _protect_args(
            root, profile=profile, scope=scope, plugin_dir=_profile_args().plugin_dir
        )
        assert args.func(args) == 0
        monkeypatch.setenv("VIBAP_HOME", str(args.home))
        monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(root / "receipts"))
        result = handle_pre_tool_use(call, keys_dir=Path(args.home) / "keys")
        if name == "off" or reason is None:
            assert result["continue"] is True
            assert "hookSpecificOutput" not in result
        else:
            decision = result["hookSpecificOutput"]
            assert decision["permissionDecision"] == "deny"
            assert reason in decision["permissionDecisionReason"]


@pytest.mark.parametrize("name", PROFILE_TEMPLATES)
def test_profile_init_all_examples(tmp_path, name):
    path = tmp_path / "ARDUR.md"
    args = cli.build_parser().parse_args(
        ["profile", "init", "--template", name, "--path", str(path)]
    )
    assert args.func(args) == 0
    lines = path.read_text(encoding="utf-8").splitlines()
    section = ""
    rule_ids = []
    for index, line in enumerate(lines):
        if line.startswith("## "):
            section = line[3:]
        if section not in {"Forbid Rules", "Cedar Policy"}:
            continue
        if not line.startswith("<!-- To "):
            lines[index] = _activate(line, "")
        if section == "Forbid Rules" and lines[index].startswith("- "):
            rule_ids.append(lines[index][2:].split(":", 1)[0])

    profile = _load(tmp_path, "\n".join(lines))
    assert [rule["id"] for rule in profile.forbid_rules] == rule_ids
    if "## Cedar Policy" in lines:
        assert profile.cedar_policy and profile.cedar_policy.strip()
        assert not any(
            line.lstrip().startswith("#") for line in profile.cedar_policy.splitlines()
        )
        cedarpy.policies_to_json_str(profile.cedar_policy)
    else:
        assert profile.cedar_policy is None


def _setup_output(
    tmp_path, capsys, text=None, *, as_json=False, output=None, **options
):
    project = tmp_path / "project"
    project.mkdir(exist_ok=True)
    if text is not None:
        profile = tmp_path / "ARDUR.md"
        profile.write_text(text, encoding="utf-8")
        options["profile"] = profile
    args = _protect_args(tmp_path, plugin_dir=_profile_args().plugin_dir, **options)
    args.json = as_json
    if output:
        args.redact_paths = True
        args.output = output
    assert args.func(args) == 0
    return capsys.readouterr().out


def test_loaded_policy_uncommented_template_rule(tmp_path, capsys):
    text = _activate(PROFILE_TEMPLATES["safe-coding"], "- block_sensitive:")
    output = _setup_output(tmp_path, capsys, text)
    assert "  forbid rules: 1 (block_sensitive)" in output.splitlines()
    assert "  call limit: 250, duration limit: 24h" in output.splitlines()
    assert (
        output.index("active passport:")
        < output.index("Loaded policy:")
        < output.index("run:")
    )


def test_loaded_policy_allow_after_note_overrides_mode(tmp_path, capsys):
    text = "## Allow\n<!-- only these tools -->\n- Read files\n- Search files\n"
    output = _setup_output(tmp_path, capsys, text, mode="safe-coding")
    assert _loaded_block(output) == (
        "  allowed tools: Read, Glob, Grep\n"
        "  blocked tools: none\n"
        "  forbid rules: 0\n"
        "  Cedar policy: no\n"
        "  Protect rules: 0\n"
        "  call limit: 250, duration limit: 24h"
    )


def test_loaded_policy_warns_about_undescribed_names(tmp_path, capsys):
    text = (
        "## Allow\n- Read\n- PowerShell\n- Monitor\n- REPL\n- Bahs\n- multiedit\n"
        "- mcp__docs__read\n## Block\n- Write\n- PowerShell\n- BASHH\n- mcp__docs__write\n"
    )
    lines = _loaded_block(_setup_output(tmp_path, capsys, text)).splitlines()
    assert len(lines) == 8
    assert (
        "  not usable: PowerShell, Monitor, REPL, Bahs, multiedit"
        " (Ardur has no description in this version and will refuse every call.)"
    ) in lines
    assert (
        "  blocked names Ardur does not describe: PowerShell, BASHH"
        " (Ardur refuses these names anyway. If you meant another tool,"
        " check the spelling. That tool may still be allowed.)"
    ) in lines
    result = json.loads(_setup_output(tmp_path, capsys, text, as_json=True))
    summary = result["loaded_policy"]
    assert summary["undescribed_allowed_tools"] == [
        "PowerShell", "Monitor", "REPL", "Bahs", "multiedit"
    ]
    assert summary["undescribed_forbidden_tools"] == ["PowerShell", "BASHH"]
    for key in ("allowed_tools", "forbidden_tools"):
        assert summary[key] == result["claims"][key]


def test_loaded_policy_warns_about_patterns(tmp_path, capsys):
    text = (
        "## Allow\n- *\n- mcp__docs__*\n- Read*\n"
        "## Block\n- *\n- mcp__github\n- mcp__github__*\n- mcp__docs__write\n"
    )
    lines = _loaded_block(_setup_output(tmp_path, capsys, text)).splitlines()
    assert (
        "  These Allow entries match no tool name exactly and allow nothing: mcp__docs__*, Read*"
    ) in lines
    assert (
        "  These Block entries match no tool name exactly and block nothing: "
        "*, mcp__github, mcp__github__*"
    ) in lines
    result = json.loads(_setup_output(tmp_path, capsys, text, as_json=True))
    summary = result["loaded_policy"]
    assert summary["ineffective_allowed_tools"] == ["mcp__docs__*", "Read*"]
    assert summary["ineffective_forbidden_tools"] == ["*", "mcp__github", "mcp__github__*"]
    assert "undescribed_allowed_tools" not in summary
    assert summary["allowed_tools"] == ["*"]
    assert summary["forbidden_tools"] == result["claims"]["forbidden_tools"]


def test_loaded_policy_warns_once_for_patterns_and_incomplete_mcp_names(tmp_path, capsys):
    entries = "- Bash(git push:*)\n- mcp__github\n- mcp__github__\n- mcp__github__read\n- Bahs\n"
    text = f"## Allow\n{entries}## Block\n{entries}"
    lines = _loaded_block(_setup_output(tmp_path, capsys, text)).splitlines()
    ineffective = ["Bash(git push:*)", "mcp__github", "mcp__github__"]
    for label in ("Allow", "Block"):
        assert (
            f"  These {label} entries match no tool name exactly and {label.lower()} nothing: "
            + ", ".join(ineffective)
        ) in lines
    summary = json.loads(_setup_output(tmp_path, capsys, text, as_json=True))["loaded_policy"]
    for key in ("allowed_tools", "forbidden_tools"):
        assert summary[f"ineffective_{key}"] == ineffective
        assert summary[f"undescribed_{key}"] == ["Bahs"]


@pytest.mark.parametrize("mode", cli.CLAUDE_CODE_PROTECT_MODES)
def test_loaded_policy_builtin_mode(tmp_path, capsys, mode):
    defaults = cli.CLAUDE_CODE_PROTECT_MODES[mode]
    lines = _setup_output(tmp_path, capsys, mode=mode).splitlines()
    assert f"  allowed tools: {', '.join(defaults['allowed_tools'])}" in lines
    assert f"  blocked tools: {', '.join(defaults['forbidden_tools'])}" in lines
    assert "  forbid rules: 0" in lines
    assert "  Cedar policy: no" in lines


def _loaded_block(output):
    return output.split("Loaded policy:\n", 1)[1].split("\nrun:", 1)[0]


@pytest.mark.parametrize(
    "policy,parses",
    [
        ("permit(principal, action, resource);", True),
        ('forbid(principal, action, resource) when { context.tag == "x" };', True),
        ("forbid(principal, action, resource", False),
    ],
)
def test_loaded_policy_cedar_parse_result(tmp_path, capsys, policy, parses):
    text = f"## Cedar Policy\n{policy}\n"
    human = _setup_output(tmp_path, capsys, text)
    report = _setup_output(tmp_path, capsys, text, as_json=True)
    assert policy not in _loaded_block(human)
    assert policy not in json.dumps(json.loads(report)["loaded_policy"])
    status = (
        "yes"
        if parses
        else "present but does not parse; every call will be denied until it is fixed"
    )
    assert f"  Cedar policy: {status}" in human.splitlines()
    summary = json.loads(report)["loaded_policy"]
    assert summary["cedar_policy_present"] is True
    assert summary["cedar_policy_checked"] is True
    assert summary["cedar_policy_parses"] is parses


def test_loaded_policy_without_cedar_engine(tmp_path, capsys, monkeypatch):
    monkeypatch.setitem(sys.modules, "cedarpy", None)
    text = "## Cedar Policy\npermit(principal, action, resource);\n"
    human = _setup_output(tmp_path, capsys, text)
    assert (
        "  Cedar policy: yes (not checked: the Cedar engine is not installed, "
        "so every call will be denied; install the dev extras)" in human.splitlines()
    )
    for source in (text, "Mode: safe coding"):
        report = _setup_output(tmp_path, capsys, source, as_json=True)
        summary = json.loads(report)["loaded_policy"]
        assert summary["cedar_policy_present"] is (source == text)
        assert summary["cedar_policy_checked"] is False
        assert "cedar_policy_parses" not in summary


def test_loaded_policy_bounds_tool_names_without_changing_claims(
    tmp_path, capsys, monkeypatch
):
    raw = ["x" * 300, "a\x1bb\x07c\nd'\"e", "y" * 64]
    expected = ["x" * 63 + "…", "a?b?c?d??e", "y" * 64]
    profile = ArdurProfile(allowed_tools=raw.copy(), forbidden_tools=raw.copy())
    monkeypatch.setattr(cli, "load_ardur_profile", lambda path, scope: profile)
    lines = _loaded_block(_setup_output(tmp_path, capsys, "")).splitlines()
    result = json.loads(_setup_output(tmp_path, capsys, "", as_json=True))
    assert len(lines) == 8
    for key, label in (("allowed_tools", "allowed"), ("forbidden_tools", "blocked")):
        assert f"  {label} tools: {', '.join(expected)}" in lines
        assert result["loaded_policy"][key] == expected
        assert result["loaded_policy"][f"undescribed_{key}"] == expected
        assert result["claims"][key] == raw


def test_loaded_policy_bounds_ids_across_file_and_profile(tmp_path, capsys):
    ids = ["x" * 300, "a\nb'c\"d\te"] + [f"rule{i}" for i in range(9)]
    rules = [{"id": name, "forbid_when": {"tool_name": "Edit"}} for name in ids]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    text = "## Forbid Rules\n- last: forbid_when tool_name Write\n"
    human = _setup_output(tmp_path, capsys, text, forbid_rules=path)
    report = _setup_output(tmp_path, capsys, text, forbid_rules=path, as_json=True)
    expected = ["x" * 64, "a?b?c?d?e", *ids[2:10]]
    line = f"  forbid rules: 12 ({', '.join(expected)} and 2 more)"
    assert line in human.splitlines()
    summary = json.loads(report)["loaded_policy"]
    assert ids[0] not in json.dumps(summary) and "rule8" not in json.dumps(summary)
    assert summary["forbid_rule_ids"] == expected
    assert summary["forbid_rule_count"] == 12


def test_loaded_policy_json_preserves_setup_keys(tmp_path, capsys):
    text = (
        "## Allow\n- Read files\n## Forbid Rules\n- check: forbid_when arg_contains PRIVATE_MARKER\n"
        "## Protect\n- Never publish\n## Cedar Policy\npermit(principal, action, resource);\n"
    )
    report = _setup_output(tmp_path, capsys, text, mode="read-only", as_json=True)
    result = json.loads(report)
    summary = result.pop("loaded_policy")
    assert set(result) == set(
        "active_mission_path active_passport agent allowed_tools child_agent_types "
        "child_policy_file claims forbidden_tools home hook_python mode "
        "native_pre_hook_command native_pre_hook_command_expected ok plugin_dir "
        "profile run_command scope".split()
    )
    assert summary == {
        "allowed_tools": ["Read"],
        "forbidden_tools": [],
        "forbid_rule_ids": ["check"],
        "forbid_rule_count": 1,
        "cedar_policy_present": True,
        "cedar_policy_checked": True,
        "cedar_policy_parses": True,
        "protect_rule_count": 1,
        "max_tool_calls": 250,
        "max_duration_s": 86400,
    }
    assert "Never publish" not in json.dumps(summary)
    human = _setup_output(tmp_path, capsys, text, mode="read-only")
    assert "Never publish" not in _loaded_block(human)
    path = tmp_path / "report.json"
    receipt = _setup_output(tmp_path, capsys, text, mode="read-only", output=path)
    confirmation = json.loads(receipt)
    assert confirmation["condition"] == "protect_claude_code_report_written"
    assert "loaded_policy" not in confirmation
    saved = path.read_text(encoding="utf-8")
    assert str(tmp_path) not in saved
    assert "PRIVATE_MARKER" not in json.dumps(summary)
    assert "permit(principal" not in json.dumps(summary)
    assert json.loads(saved)["loaded_policy"] == summary


def test_loaded_policy_omits_condition_values(tmp_path, capsys):
    text = "## Forbid Rules\n- check: forbid_when arg_contains PRIVATE_MARKER\n"
    human = _setup_output(tmp_path, capsys, text)
    report = _setup_output(tmp_path, capsys, text, as_json=True)
    summary_json = json.dumps(json.loads(report)["loaded_policy"])
    for summary in (_loaded_block(human), summary_json):
        assert "PRIVATE_MARKER" not in summary
        assert "forbid_when" not in summary


def test_json_claims_match_verified_mission(tmp_path, capsys):
    text = (
        "## Forbid Rules\n- check: forbid_when arg_contains PRIVATE_MARKER\n"
        "## Protect\n- Never publish\n## Cedar Policy\npermit(principal, action, resource);\n"
    )
    report = _setup_output(tmp_path, capsys, text, as_json=True)
    home = tmp_path / "home"
    token = (home / "active_mission.jwt").read_text(encoding="utf-8").strip()
    expected = verify_passport(token, load_public_key(home / "keys"))
    assert expected["hook_protect"] == ["Never publish"]
    assert {p["backend"] for p in expected["additional_policies"]} == {
        "forbid_rules",
        "cedar",
    }
    assert json.loads(report)["claims"] == expected
    snapshot = indent(json.dumps(expected, indent=2), "  ").lstrip()
    assert f'"claims": {snapshot}' in report


def test_loaded_policy_wildcard_and_long_lists(tmp_path, capsys):
    tools = [f"tool{i}" for i in range(23)]
    text = (
        f"Allowed tools: {', '.join(tools)}, *\nForbidden tools: {', '.join(tools)}\n"
    )
    lines = _setup_output(tmp_path, capsys, text).splitlines()
    assert "  allowed tools: every tool Ardur describes" in lines
    assert f"  blocked tools: {', '.join(tools[:20])} and 3 more" in lines
    report = _setup_output(tmp_path, capsys, text, as_json=True)
    summary = json.loads(report)["loaded_policy"]
    assert summary["allowed_tools"] == ["*"]
    assert summary["wildcard_described_tools_only"] is True
    for key in ("undescribed_allowed_tools", "undescribed_forbidden_tools"):
        assert summary[key] == tools[:20]
        assert summary[f"{key}_more"] == 3
    assert summary["forbidden_tools"] == tools[:20]
    assert summary["forbidden_tools_more"] == 3
