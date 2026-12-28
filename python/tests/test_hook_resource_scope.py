"""Exercise native resource decisions through the real pre-use hook."""

import os
from pathlib import Path

import pytest

from vibap.claude_code_hook import handle_pre_tool_use
from vibap.offline_verification import verify_offline_path
from vibap.passport import MissionPassport, generate_keypair, issue_passport


@pytest.fixture
def session(tmp_path, monkeypatch):
    root = tmp_path / "project"
    (root / "sub").mkdir(parents=True)
    outside = tmp_path / "outside"
    (outside / "child").mkdir(parents=True)
    (outside / "note").touch()
    (root / "escape").symlink_to(outside / "child")
    (root / "alias").hardlink_to(outside / "note")
    (root / "loop").symlink_to(root / "loop")
    keys = tmp_path / "keys"
    private, public = generate_keypair(keys_dir=keys)
    claims = MissionPassport(
        agent_id="scope-test",
        mission="use project files",
        allowed_tools=["*"],
        resource_scope=[str(root), f"{root}/*"],
        cwd=str(root),
    )
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(claims, private))
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    monkeypatch.setenv("ARDUR_GEMINI_HOOK_DIR", str(tmp_path / "gemini"))
    monkeypatch.setenv("ARDUR_CODEX_APP_SERVER_DIR", str(tmp_path / "codex"))

    def allowed(tool, args, cwd=str(root)):
        result = handle_pre_tool_use(
            {"tool_name": tool, "tool_input": args, "cwd": cwd}, keys_dir=keys
        )
        if result.get("continue"):
            return True
        assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
        return False

    yield str(root), allowed
    journals = list(tmp_path.rglob("receipts.jsonl"))
    assert journals
    for journal in journals:
        report = verify_offline_path(
            journal, receipt_public_key=public, chain_only=True
        )
        assert report["result"] == "verified_chain_only"


URL = "https://example.org/docs"


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("Grep", {"path": "ROOT", "pattern": URL}),
        ("Grep", {"path": "ROOT", "pattern": "../outside/note"}),
        ("Glob", {"path": "ROOT", "pattern": "**/*.txt"}),
        ("Glob", {"path": "ROOT", "pattern": "ROOT/sub/*.txt"}),
        ("Write", {"file_path": "ROOT/note", "content": URL}),
        ("Edit", {"file_path": "note", "old_string": URL, "new_string": "/text"}),
        ("NotebookEdit", {"notebook_path": "ROOT/book", "new_source": URL}),
        ("Read", {"file_path": "ROOT/sub/../note"}),
        ("Write", {"file_path": "sub/../new", "content": "hello"}),
        ("Bash", {"command": f"echo {URL}"}),
        ("Bash", {"command": f"printf '%s\\n' '{URL}'"}),
        ("Bash", {"command": "cd sub && cat ../note"}),
        ("Bash", {"command": "cat ROOT/sub/../note"}),
    ],
)
def test_local_calls(session, tool, args):
    root, allowed = session
    assert allowed(tool, {k: v.replace("ROOT", root) for k, v in args.items()})


@pytest.mark.parametrize(
    ("tool", "field", "extra"),
    [
        ("Read", "file_path", {}),
        ("Edit", "file_path", {"old_string": "a", "new_string": "b"}),
        ("Write", "file_path", {"content": "b"}),
        ("Glob", "path", {"pattern": "*.txt"}),
        ("Grep", "path", {"pattern": "a"}),
        ("MultiEdit", "file_path", {"edits": [{"old_string": "a", "new_string": "b"}]}),
        ("NotebookRead", "notebook_path", {}),
        ("NotebookEdit", "notebook_path", {"new_source": "b"}),
        ("LS", "path", {}),
    ],
)
@pytest.mark.parametrize(
    ("suffix", "expected"),
    [
        ("/a.txt", True),
        (" other/a.txt", False),
        ("/Screenshot 2026-12-28 at 1.05.33\u202fPM.png", True),
        (" other/Screenshot 2026-12-28 at 1.05.33\u202fPM.png", False),
        ("/work👩\u200d💻.txt", True),
        (" other/work👩\u200d💻.txt", False),
        ("/می\u200cروم.txt", True),
        (" other/می\u200cروم.txt", False),
        (" other/a\tb.txt", False),
        (" other/a\nb.txt", False),
        (" other/a\\b.txt", False),
        ("\tother/a.txt", False),
        (42, False),
        ("/../outside/note", False),
        ("/escape/a.txt", False),
        ("other/a.txt", False),
        (None, False),
    ],
    ids=[
        "inside", "space", "screenshot", "other-screenshot", "zwj", "other-zwj",
        "zwnj", "other-zwnj", "tab", "newline", "backslash", "folder-tab",
        "non-string", "parent", "symlink", "prefix", "unrelated",
    ],
)
def test_project_path_boundary(session, tmp_path, tool, field, extra, suffix, expected):
    root, allowed = session
    path = root + suffix if isinstance(suffix, str) else suffix
    if path is None:
        path = str(tmp_path / "outside/note")
    assert allowed(tool, {field: path, **extra}) is expected


@pytest.mark.parametrize(
    ("tool", "field"),
    [("MultiEdit", "file_path"), ("NotebookRead", "notebook_path"), ("LS", "path")],
)
def test_exact_path_keeps_original_scan(session, tool, field):
    root, allowed = session
    assert not allowed(tool, {field: f"{root}/sub/../note"})


def test_multiedit_still_scans_nested_edits(session, tmp_path):
    root, allowed = session
    edit = {"old_string": "a", "new_string": "b"}
    for field in edit:
        edits = [edit, {**edit, field: str(tmp_path / "outside/note")}]
        assert not allowed("MultiEdit", {"file_path": f"{root}/a.txt", "edits": edits})


def test_scope_projection_keeps_other_targets(session):
    root, allowed = session
    assert allowed("Write", {"file_path": "missing/../note", "content": URL})
    assert allowed("Glob", {"path": root, "pattern": "missing/../note"})
    for name in [
        "missing/../escape/note",
        "missing/../loop",
        "missing/../../outside/note",
        "escape/../note",
        "alias",
        "loop/../note",
        "~/note",
    ]:
        assert not allowed("Write", {"file_path": name, "content": URL})
        assert not allowed("Glob", {"path": root, "pattern": name})
    assert allowed("Bash", {"command": "cat missing/../note"})
    assert not allowed("Bash", {"command": "cat missing/../escape/note"})
    for pattern in ["../*", "/outside/*", "escape/*", "**/../*", "{sub,../outside}/*"]:
        assert not allowed("Glob", {"path": root, "pattern": pattern})
    for cmd in [
        f"echo {URL} > ../outside/note",
        f"echo {URL} && curl {URL}",
        f"curl {URL}",
        "cd sub || cat ../note",
        "cd escape && cat ../note",
        "cat ../note",
    ]:
        assert not allowed("Bash", {"command": cmd})
    assert not allowed("Bash", {"command": "cd sub && cat ../note"}, cwd="/other")
    assert not allowed("Grep", {"path": root, "pattern": URL, "extra": {"url": URL}})
    assert not allowed("Write", {"file_path": "note", "content": {"url": URL}})
    assert not allowed("WebFetch", {"url": URL})
    assert not allowed("mcp__test__Write", {"file_path": "note", "content": URL})


def test_only_builtin_hosts_apply_file_schema(session, tmp_path):
    from vibap.codex_app_server_fixture import handle_host_event
    from vibap.gemini_cli_hook import handle_pre_tool_call
    from vibap.proxy import _check_resource_scope

    root, _ = session
    args = {"path": f"{root}/sub/../note", "content": URL}
    event = {"tool_name": "write_file", "tool_input": args, "cwd": root}
    keys = tmp_path / "keys"
    for handler in (handle_pre_tool_call, handle_host_event):
        assert handler(event, keys_dir=keys)["status"] == "allow"
        outside = {**event, "tool_input": {**args, "path": f"{root}/escape/../note"}}
        assert handler(outside, keys_dir=keys)["status"] == "deny"
    extension = {**event, "tool_source_class": "extension_owned"}
    assert handle_host_event(extension, keys_dir=keys)["status"] == "deny"
    spoof = {
        **args,
        "tool_name": "Write",
        "content_provenance": "gemini_cli_hook_input",
    }
    assert not _check_resource_scope(spoof, [root, f"{root}/*"], cwd=root)[0]


@pytest.mark.parametrize(
    "relative",
    [
        "app/[slug]/page.tsx",
        "routes/$slug.tsx",
        "app/(auth)/layout.tsx",
        "docs/100% done: next.md",
        "notes/cafe\u0301.md",
        "src/routes/[id]/+page.svelte",
    ],
)
def test_literal_project_names(session, relative):
    root, allowed = session
    path = Path(root) / relative
    assert allowed("Write", {"file_path": str(path), "content": URL})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    assert allowed("Read", {"file_path": str(path)})


def test_project_links(session):
    root, allowed = session
    project = Path(root)
    assert allowed("Read", {"file_path": str(project / "alias")})
    assert allowed("Edit", {"file_path": "alias", "old_string": "a", "new_string": "b"})
    (project / "sub/pkg").symlink_to("../sub")
    (project / "sub/index.js").touch()
    assert allowed("Read", {"file_path": "sub/pkg/index.js"})
    assert allowed("Write", {"file_path": "sub/pkg/new.js", "content": URL})
    assert not allowed("Read", {"file_path": "escape/new.js"})


@pytest.mark.parametrize("tool, pattern", [("Grep", "TODO"), ("Glob", "**/*.ts")])
def test_implicit_search_uses_host_directory(session, tmp_path, tool, pattern):
    root, allowed = session
    assert allowed(tool, {"pattern": pattern}, cwd=f"{root}/sub")
    for outside in (str(tmp_path / "outside"), f"{root}/escape"):
        assert not allowed(tool, {"pattern": pattern}, cwd=outside)


def test_middle_wildcards_and_directory_links(session, tmp_path):
    root, allowed = session
    src = Path(root) / "src"
    (src / "pkg/test").mkdir(parents=True)
    (src / "alias").symlink_to("pkg")
    for pattern in ("src/*/index.ts", "**/test/*.py"):
        assert allowed("Glob", {"path": root, "pattern": pattern})
        assert allowed("Grep", {"path": root, "glob": pattern, "pattern": URL})
    (src / "external").symlink_to(tmp_path / "outside")
    assert not allowed("Glob", {"pattern": "src/*/note"})
    assert not allowed("Grep", {"pattern": "x", "glob": "src/*/note"})


def test_missing_step_resumes_strict_resolution(session, monkeypatch):
    root, allowed = session
    (Path(root) / "broken").symlink_to("absent")
    (Path(root) / "plain").touch()
    original = Path.lstat

    def checked(path):
        if path.name == "unreadable":
            raise PermissionError
        return original(path)

    monkeypatch.setattr(Path, "lstat", checked)
    for suffix in ("broken", "plain/child", "loop", "unreadable/child"):
        assert not allowed("Write", {"file_path": f"absent/../{suffix}"})
    assert allowed("Write", {"file_path": "absent/deep/../../sub/new"})


def test_incomplete_projection_preserves_original_scan(session, monkeypatch):
    from vibap import hook_scope

    root, allowed = session

    def unavailable(path):
        raise PermissionError

    monkeypatch.setattr(hook_scope, "_resolve", unavailable)
    assert allowed("Read", {"file_path": f"{root}/note"})
    assert not allowed("Read", {"file_path": f"{root}/escape/note"})
    assert not allowed("Write", {"file_path": f"{root}/note", "content": URL})


@pytest.mark.parametrize(
    "tool,args",
    [
        ("Read", {"file_path": "~/.ssh/id_rsa"}),
        ("Read", {"file_path": " ~/x"}),
        ("Read", {"file_path": "~"}),
        ("Read", {"file_path": "$HOME/.ssh/id_rsa"}),
        ("Read", {"file_path": "${HOME}/x"}),
        ("Write", {"file_path": "~/.zshrc"}),
        ("Edit", {"file_path": "~/.zshrc"}),
        ("NotebookEdit", {"notebook_path": " ~/book "}),
        ("Grep", {"path": "~", "pattern": "PRIVATE KEY"}),
        ("Glob", {"pattern": "~/.ssh/*"}),
        ("Glob", {"path": ".", "pattern": " /etc/* "}),
        ("Grep", {"path": ".", "pattern": "x", "glob": " ~/* "}),
        ("Read", {"file_path": "escape/../note"}),
    ],
)
def test_ungranted_paths(session, tool, args, tmp_path, monkeypatch):
    _, allowed = session
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert not allowed(tool, args)


def test_home_scope_in_proxy_and_hooks(session, tmp_path, monkeypatch):
    from vibap.proxy import _check_resource_scope
    from vibap.codex_app_server_fixture import handle_host_event
    from vibap.gemini_cli_hook import handle_pre_tool_call

    root, allowed = session
    scope = [root, f"{root}/*"]
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    for value in (" ~ ", "~/note", "$HOME/note", "${HOME}/note", "~root/note"):
        for key in ("path", "file_path", "notebook_path"):
            assert not _check_resource_scope({key: value}, scope, cwd=root)[0]
    for handler in (handle_pre_tool_call, handle_host_event):
        event = {
            "tool_name": "read_file",
            "tool_input": {"file_path": " ~/note "},
            "cwd": root,
        }
        assert handler(event, keys_dir=tmp_path / "keys")["status"] == "deny"
    monkeypatch.delenv("HOME")
    assert not allowed("Read", {"file_path": "~/note"})
    assert not _check_resource_scope({"path": "$HOME/note"}, scope, cwd=root)[0]
    monkeypatch.setenv("HOME", root)
    assert allowed("Read", {"file_path": " ~/note "})
    assert _check_resource_scope({"file_path": "~/note"}, scope, cwd=root)[0]
    assert not allowed("Read", {"file_path": "~/escape/note"})
    assert allowed("Read", {"file_path": "routes/$slug.tsx"})


@pytest.mark.parametrize(
    "pattern", ["{a,b}/*/note", "a/[^z]*/note", "**/note", "**/door/note"]
)
def test_directory_selectors(session, tmp_path, pattern):
    root, allowed = session
    base = Path(root) / "sub"
    (base / "a").mkdir()
    (base / "a/door").symlink_to(tmp_path / "outside")
    assert not allowed("Glob", {"path": str(base), "pattern": pattern})
    assert not allowed("Grep", {"path": str(base), "pattern": "x", "glob": pattern})


def test_case_insensitive_directory_selector(session, tmp_path, monkeypatch):
    root, allowed = session
    (Path(root) / "sub/Door").symlink_to(tmp_path / "outside")
    monkeypatch.setattr("sys.platform", "darwin")
    assert not allowed("Glob", {"path": root, "pattern": "sub/d*/note"})


def test_glob_lists_final_link(session, tmp_path):
    root, allowed = session
    folder = Path(root) / ".venv/bin"
    folder.mkdir(parents=True)
    (folder / "python").symlink_to(tmp_path / "outside/note")
    assert allowed("Glob", {"path": root, "pattern": ".venv/bin/*"})
    assert allowed("Glob", {"path": root, "pattern": ".venv/bin/python"})
    assert not allowed("Read", {"file_path": ".venv/bin/python"})


def test_recursive_entry_budget(session, tmp_path):
    root, allowed = session
    folder = Path(root) / "sub/node_modules"
    folder.mkdir()
    for i in range(4100):
        (folder / str(i)).touch()
    args = {"path": "sub", "pattern": "**/*.ts"}
    assert allowed("Glob", args)
    (folder.parent / "external").symlink_to(tmp_path / "outside")
    assert not allowed("Glob", {"path": "sub", "pattern": "**/external/note"})


@pytest.mark.parametrize("tool", ["Grep", "Glob"])
def test_uncheckable_implicit_directory(session, tool):
    root, allowed = session
    for cwd in ("", "relative", f"{root}/loop", f"{root}/missing", f"{root}/alias"):
        assert not allowed(tool, {"pattern": "x"}, cwd=cwd)


def test_shell_forms(session, tmp_path):
    root, allowed = session
    assert not allowed("Bash", {"command": "cd .. && head outside/x"})
    assert allowed("Bash", {"command": "cat outside/x "})
    (Path(root) / "outside").symlink_to(tmp_path / "outside")
    assert not allowed("Bash", {"command": "cat outside/x "})
    assert allowed("Bash", {"command": "cd sub && head ../note"})
    assert allowed("Bash", {"command": "cat sub/x "})


@pytest.mark.parametrize("char", ["^", "#", "="])
def test_shell_expansion_retains_scan(session, char):
    _, allowed = session
    assert not allowed("Bash", {"command": f"echo {char}cmd /outside/note"})


@pytest.mark.parametrize(
    "name,extra",
    [
        ("shell", {}),
        ("run-shell-command", {}),
        ("RUN_SHELL_COMMAND", {}),
        ("run_shell_command", {"mcp_context": {}}),
        ("run_shell_command", {"tool_source_class": "extension_owned"}),
        ("write_file", {"mcp_context": {"server_name": "test"}}),
        ("write-file", {}),
        ("edit_file", {}),
    ],
)
def test_external_tools_keep_generic_scan(session, tmp_path, name, extra):
    from vibap.gemini_cli_hook import handle_pre_tool_call

    root, _ = session
    args = (
        {"command": "echo /outside/note"}
        if "shell" in name.lower()
        else {"file_path": "sub/../note"}
    )
    event = {"tool_name": name, "tool_input": args, "cwd": root, **extra}
    assert handle_pre_tool_call(event, keys_dir=tmp_path / "keys")["status"] == "deny"


def test_trimmed_link_and_selector(session):
    root, allowed = session
    assert not allowed("Read", {"file_path": " escape "})
    assert not allowed("Glob", {"path": root, "pattern": " escape/* "})
    assert not allowed("Grep", {"path": " escape ", "pattern": "x"})
    assert allowed("Glob", {"path": " sub ", "pattern": " *.py "})


def test_builtin_shell_and_file(session, tmp_path):
    from vibap.gemini_cli_hook import handle_pre_tool_call

    root, _ = session
    for name, args in (
        ("read_file", {"file_path": "sub/../note"}),
        ("write_file", {"file_path": "sub/../note"}),
        ("run_shell_command", {"command": "echo /outside/note"}),
    ):
        event = {"tool_name": name, "tool_input": args, "cwd": root}
        assert (
            handle_pre_tool_call(event, keys_dir=tmp_path / "keys")["status"] == "allow"
        )


# ECMAScript WhiteSpace and LineTerminator, including the byte order mark.
TRIM_CHARS = (
    "\t\n\v\f\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


@pytest.mark.parametrize("pad", TRIM_CHARS)
def test_path_padding(session, tmp_path, monkeypatch, pad):
    root, allowed = session
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert not allowed("Read", {"file_path": f"{pad}~/.ssh/id_rsa"})
    assert not allowed("Grep", {"path": f"{pad}~", "pattern": "x"})
    assert not allowed("Glob", {"pattern": f"{pad}~/*"})
    assert allowed("Read", {"file_path": f"{pad}{root}/sub{pad}"})


@pytest.mark.parametrize("prefix", ["\u200b", "\u200c", "\u200d", "\u2060", "\u202e"])
def test_ambiguous_path_prefix(session, prefix):
    _, allowed = session
    assert not allowed("Read", {"file_path": prefix + "~/note"})
    assert not allowed("Grep", {"path": prefix + "~", "pattern": "x"})


@pytest.mark.parametrize(
    "value", ["~~~", "~~x~~", "~ 5 min", "~$report.docx", "~draft"]
)
def test_tilde_text(session, value):
    from vibap.proxy import _check_resource_scope

    root, allowed = session
    assert allowed("Read", {"file_path": value})
    for scope in (["**"], [f"{root}/*"]):
        for key in ("content", "text", "metadata", "path"):
            assert _check_resource_scope({key: value}, scope, cwd=root)[0]


def test_proxy_home_patterns(tmp_path, monkeypatch):
    from vibap.proxy import _check_resource_scope

    home = tmp_path / "home"
    work = home / "work"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    scope = ["~/work/*"]
    for value in ("~/work/a", str(work / "a"), "$HOME/work/a", "${HOME}/work/a"):
        assert _check_resource_scope({"path": value}, scope)[0]
    assert not _check_resource_scope({"path": "~/other/a"}, scope)[0]
    (work / "link").symlink_to(tmp_path)
    assert not _check_resource_scope({"path": "~/work/link/a"}, scope)[0]
    for key in ("text", "content", "query", "message", "data", "pattern", "new_source"):
        assert _check_resource_scope(
            {key: "~/note"}, [str(work) + "/*"], cwd=str(work)
        )[0]
    monkeypatch.delenv("HOME")
    assert _check_resource_scope({"path": "~/a"}, ["**"])[0]
    assert not _check_resource_scope({"path": "~/a"}, ["~/work/*"])[0]


def test_unknown_user_is_relative(session):
    root, allowed = session
    user = "~no-such-scope-user"
    assert allowed("Read", {"file_path": f"{user}/x"})
    (Path(root) / user).symlink_to("escape")
    assert not allowed("Read", {"file_path": f"{user}/x"})


@pytest.mark.parametrize("adapter", ["gemini", "codex"])
def test_ambiguous_file_spelling(session, adapter, tmp_path):
    from vibap.codex_app_server_fixture import handle_host_event
    from vibap.gemini_cli_hook import handle_pre_tool_call

    root, _ = session
    handle = handle_host_event if adapter == "codex" else handle_pre_tool_call
    for value in (" sub ", "sub\ufeff", "\u00a0sub"):
        event = {
            "tool_name": "read_file",
            "tool_input": {"file_path": value},
            "cwd": root,
        }
        assert handle(event, keys_dir=tmp_path / "keys")["status"] == "deny"


def test_exact_host_directory(session, tmp_path):
    root, allowed = session
    sibling = root + " "
    Path(sibling).mkdir()
    assert not allowed("Grep", {"pattern": "x"}, cwd=sibling)
    assert not allowed("Read", {"file_path": "note"}, cwd=sibling)
    alias = tmp_path / "parent"
    alias.symlink_to(tmp_path)
    assert allowed("Grep", {"pattern": "x"}, cwd=str(alias / "project"))
    assert not allowed("Glob", {"pattern": "*"}, cwd=str(alias / "outside"))


@pytest.mark.parametrize(
    "cmd", ["cd ~ && cat .ssh/id_rsa", "grep -r KEY ~", "cat ~/note"]
)
def test_shell_home(session, cmd, monkeypatch, tmp_path):
    root, allowed = session
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert not allowed("Bash", {"command": cmd})
    monkeypatch.setenv("HOME", root)
    assert allowed("Bash", {"command": cmd})


@pytest.mark.parametrize(
    "cmd",
    ["echo '~'", 'echo "a ~ b"', "echo '~/.ssh/key'", "echo 'see ~/work/file here'"],
)
def test_shell_literal_tilde(session, cmd):
    _, allowed = session
    assert allowed("Bash", {"command": cmd})


def test_unrestricted_search_does_not_require_cwd(tmp_path):
    from vibap.hook_scope import HookScope

    args = {"pattern": "x"}
    hook = HookScope("claude", args, str(tmp_path / "absent"))
    assert hook.project("Grep", args, None, ["**"]) is args


def test_trim_matches_host_only():
    from vibap.hook_scope import path_input

    for ch in ("\x1c", "\x1d", "\x1e", "\x1f", "\x85"):
        assert path_input(ch + "note" + ch, "claude") == ch + "note" + ch


def test_unicode_directory_alias(tmp_path):
    from vibap.hook_scope import HookScope

    root = tmp_path / "caf\u00e9"
    alias = tmp_path / "cafe\u0301"
    root.mkdir()
    if not alias.exists():
        alias.symlink_to(root)
    args = {"pattern": "x"}
    hook = HookScope("claude", args, str(alias))
    projected = hook.project("Grep", args, None, [str(root), f"{root}/*"])
    assert Path(projected["path"]).samefile(root)


@pytest.mark.parametrize("key", ["path", "file_path", "notebook_path"])
def test_generic_ambiguous_home(key, tmp_path, monkeypatch):
    from vibap.proxy import _check_resource_scope

    root = str(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path.parent))
    for value in ("\ufeff~", "\ufeff~/note", "\u200b~/note"):
        assert not _check_resource_scope({key: value}, [root, f"{root}/*"], cwd=root)[0]


@pytest.mark.parametrize(
    "operand",
    ["$HOME", "${HOME}", '"$HOME"', '"${HOME}"', '"$HOME/note"', '"${HOME}/note"'],
)
def test_shell_home_variables(session, tmp_path, monkeypatch, operand):
    root, allowed = session
    args = {"command": f"grep -r KEY {operand}"}
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert not allowed("Bash", args)
    monkeypatch.setenv("HOME", root)
    assert allowed("Bash", args)


def test_bare_shell_account(session, monkeypatch, tmp_path):
    _, allowed = session
    expanduser = os.path.expanduser

    def account_home(name):
        if name == "~root":
            return str(tmp_path / "outside")
        return expanduser(name)

    monkeypatch.setattr(os.path, "expanduser", account_home)
    assert not allowed("Bash", {"command": "ls ~root"})
    assert allowed("Read", {"file_path": "~root"})
    assert allowed("Bash", {"command": "ls ~no-such-scope-user"})


@pytest.mark.parametrize(
    "cmd",
    [
        "echo ~",
        "echo ~/x",
        "echo ~root",
        "echo $HOME",
        'echo "${HOME}/x"',
        "printf %s ~",
        "printf %s ~/x",
        "printf '%s\\n' \"$HOME\"",
    ],
)
def test_print_home(session, cmd, monkeypatch, tmp_path):
    _, allowed = session
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert allowed("Bash", {"command": cmd})


@pytest.mark.parametrize(
    "cmd",
    [
        "echo ~ > $HOME/note",
        "echo ~ && ls $HOME",
        'echo ~/x; ls "$HOME"',
        "printf %s ~ | cat ~/note",
        "echo $(cat ~/note)",
    ],
)
def test_print_home_keeps_other_operations(session, cmd, monkeypatch, tmp_path):
    _, allowed = session
    monkeypatch.setenv("HOME", str(tmp_path / "outside"))
    assert not allowed("Bash", {"command": cmd})


def test_shell_display_target_is_not_a_path(session, tmp_path):
    root, allowed = session
    for cmd in (f"{root}/run.sh\n", f" {root}/run.sh", f"{root}/bin/env make "):
        assert allowed("Bash", {"command": cmd})
        assert not allowed(
            "Bash", {"command": cmd, "target": str(tmp_path / "outside")}
        )
    assert not allowed("Bash", {"command": f"{tmp_path}/outside/run.sh "})


def test_implicit_search_uses_directory_identity(tmp_path, monkeypatch):
    from vibap.hook_scope import OutsideScope, _search_directory

    root = tmp_path / "project"
    root.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(root)
    scope = [str(root), f"{root}/*"]
    resolve = Path.resolve

    # Simulate a filesystem that preserves two spellings after resolution.
    def preserve_alias(path, *args, **kwargs):
        return alias if path == alias else resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", preserve_alias)
    assert _search_directory(str(alias), scope) == root
    alias.unlink()
    alias.mkdir()
    with pytest.raises(OutsideScope):
        _search_directory(str(alias), scope)


def test_unset_home_invalidates_entire_scope(tmp_path, monkeypatch):
    from vibap.proxy import _check_resource_scope

    monkeypatch.delenv("HOME", raising=False)
    scope = [str(tmp_path), "~/work/*"]
    for args in ({}, {"command": "echo ok"}, {"path": str(tmp_path)}):
        assert not _check_resource_scope(args, scope)[0]
