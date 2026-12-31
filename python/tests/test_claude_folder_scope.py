"""Claude Code folder decisions at the native policy boundary."""

import re
from pathlib import Path

import pytest

from vibap.claude_code_telemetry import map_tool_call
from vibap.hook_scope import HookScope
from vibap.native_checks import _check_resource_scope


def denials(root, tool, args, *, extra=(), protected=False, include_project=True):
    scope = [str(root), f"{root}/*"] if include_project else []
    claims = {"cwd": str(root), "resource_scope": [*scope, *extra]}
    if protected:
        claims["hook_protect"] = {}
    arguments = map_tool_call(tool_name=tool, tool_input=args)
    return _check_resource_scope(
        claims, tool, arguments, arguments["target"], {},
        hook_scope=HookScope("claude", args, str(root)),
    )


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "app"
    root.mkdir()
    (root / "docs").mkdir()
    (root / "alias").symlink_to(tmp_path)
    return root


@pytest.mark.parametrize("command", [
    "ls '{root}-old/note'", 'wc -l "{root}2/note"', "sort --output={root}2/note",
    "cat <{root}-old/note", "ls '{root}/alias/note'", "ls '{other}/note'",
    "ls docs;ls {root}-old/note", "ls {root}2/note|head",
    "ls -d -- '{root}2'", "cc -I{root}-old/include",
    "ls {root}-old/note", "ls {root}/../other/note",
])
def test_command_folder(project, command):
    text = command.format(root=project, other=project.parent / "other")
    assert denials(project, "Bash", {"command": text})


@pytest.mark.parametrize("command", [
    "ls '{root}/docs/note'", "sort --output={root}/note", "ls docs/note",
    "cat docs/note | wc -l", "ls {root}/docs", "cd docs && head ../note",
])
def test_command_inside(project, command):
    assert not denials(project, "Bash", {"command": command.format(root=project)})

@pytest.mark.parametrize("value, denied_fields", [
    ("see '{root}-old/note'", ()), ("--file={root}2/note", ("body", "payload")),
    ("open:({other}/file)", ()), ("{root}/alias/note", ("body", "payload")),
    ("see {root}-old/file", ("body",)), ("{root}2/file", ("body", "payload")),
])
@pytest.mark.parametrize("field", ["body", "payload"])
def test_mcp_folder(project, value, denied_fields, field):
    text = value.format(root=project, other=project.parent / "other")
    result = denials(project, "mcp__files__read", {"items": [{field: text}]})
    assert bool(result) == (field in denied_fields)


def test_mcp_resource_key(project):
    assert denials(project, "mcp__files__read", {"items": [{f"{project}2/note": "x"}]})


@pytest.mark.parametrize("value", ["see '{root}/docs/note'", "docs/note", "ordinary text"])
def test_mcp_inside(project, value):
    assert not denials(project, "mcp__files__read", {"body": value.format(root=project)})

def search_args(tool, pattern):
    return {"pattern": pattern} if tool == "Glob" else {"pattern": "text", "glob": pattern}


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
@pytest.mark.parametrize("pattern", [
    "{a,/etc}/*.txt", "[/]etc/*", r"\/etc/*", r"\.\./note",
    "docs/{one,../../other}/note", "{a,/etc}", "[/]etc", r"\alias/note",
])
def test_search_pattern_folder(project, tool, pattern):
    reasons = denials(project, tool, search_args(tool, pattern))
    assert reasons and "pattern" in reasons[0].lower()


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
@pytest.mark.parametrize("pattern", ["docs/{a,b}.txt", "docs/[ab]*", "*.py", "docs/{a,b}/*"])
def test_search_pattern_inside(project, tool, pattern):
    assert not denials(project, tool, search_args(tool, pattern))

@pytest.mark.parametrize("extra", ["{parent}/*/docs/*", "relative/*", "https://example.org/*", "{parent}/absent/*"])
@pytest.mark.parametrize("tool, field", [
    ("Read", None), ("Bash", None), ("mcp__files__read", "body"),
    ("mcp__files__read", "payload"), ("Glob", None), ("Grep", None),
])
def test_mixed_folders(project, extra, tool, field):
    neighbour = f"{project} extra/note"
    args = {
        "Read": {"file_path": neighbour},
        "Bash": {"command": f"ls '{project}-old/note'"},
        "mcp__files__read": {field: f"see '{project}2/note'"},
        "Glob": {"path": neighbour, "pattern": "*.txt"},
        "Grep": {"path": neighbour, "pattern": "a"},
    }
    result = denials(project, tool, args[tool], extra=[extra.format(parent=project.parent)])
    assert bool(result) == (tool != "mcp__files__read")


@pytest.mark.parametrize("name, neighbour", [
    ("app*", "app2"), ("app?", "app2"), ("app[x]", "appx"), ("*", "other"),
])
@pytest.mark.parametrize("tool", ["Read", "Bash", "mcp__files__read", "Glob", "Grep"])
def test_literal_project_folder(tmp_path, name, neighbour, tool):
    root = tmp_path / name
    root.mkdir()
    path = str(tmp_path / neighbour / "note")
    args = {
        "Read": {"file_path": path},
        "Bash": {"command": f"ls {path}"},
        "mcp__files__read": {"file": path},
        "Glob": {"path": path, "pattern": "*.txt"},
        "Grep": {"path": path, "pattern": "a"},
    }
    assert denials(root, tool, args[tool])


def test_separate_pattern_grant(project):
    path = str(project.parent / "archive-1" / "note")
    grant = f"{project.parent}/archive-?/*"
    assert not denials(project, "Read", {"file_path": path}, extra=[grant])
    assert not denials(project, "Bash", {"command": f"ls {path}"}, extra=[grant])
    assert not denials(project, "mcp__files__read", {"path": path}, extra=[grant])


@pytest.fixture(params=["file", "symlink", "hardlink", "missing file", "missing folder", "~", "$HOME"])
def supplemental_grant(project, request):
    kind = request.param
    if kind in ("file", "symlink", "hardlink", "missing file"):
        file = project.parent / "config.json"
        neighbour = f"{file}.bak"
        if kind == "file":
            file.touch()
        elif kind in ("symlink", "hardlink"):
            target = project.parent / "original.json"
            target.touch()
            if kind == "symlink":
                file.symlink_to(target)
            else:
                file.hardlink_to(target)
                neighbour = str(target)
        grant = path = str(file)
    elif kind == "missing folder":
        grant = f"{project.parent}/out/*"
        path = f"{project.parent}/out/note"
        neighbour = f"{project.parent}/out2/note"
    else:
        grant = f"{kind}/shared/*"
        path = str(Path.home() / "shared/note")
        neighbour = str(Path.home() / "shared2/note")
    return kind, grant, path, neighbour


@pytest.mark.parametrize("tool, field", [
    ("Read", "file_path"), ("Edit", "file_path"), ("Glob", "path"),
    ("Glob", "pattern"), ("Grep", "glob"), ("Bash", "command"), ("mcp__files__read", "path"),
])
def test_supplemental_grant(project, supplemental_grant, tool, field):
    kind, grant, path, neighbour = supplemental_grant

    def check(value):
        args = {"pattern": "text"} if tool == "Grep" else {}
        if tool == "Glob" and field == "path":
            args["pattern"] = "*"
        args[field] = f"cat {value}" if tool == "Bash" else value
        return denials(project, tool, args, extra=[grant])

    # The original scan rejects a wildcard search rooted at an exact file
    # and checks the parent of a symlink used as a search pattern.
    if (tool == "Glob" and field == "path" and grant == path) or (
        field in ("pattern", "glob") and kind == "symlink"
    ):
        assert check(path)
    else:
        assert not check(path)
    assert check(neighbour)


@pytest.mark.parametrize("tool, field", [
    ("Read", "file_path"), ("Edit", "file_path"), ("Glob", "path"), ("Grep", "path"),
])
def test_supplemental_grant_alone(project, supplemental_grant, tool, field):
    kind, grant, path, neighbour = supplemental_grant

    def check(value):
        args = {"pattern": "."} if field == "path" else {}
        args[field] = value
        return denials(project, tool, args, extra=[grant], include_project=False)

    # Without a projected base, the original scan checks the combined path:pattern.
    if field == "path" and kind in ("hardlink", "missing file"):
        assert check(path)
    else:
        assert not check(path)
    assert check(neighbour)


def test_supplemental_search_paths(project, supplemental_grant):
    from vibap.hook_scope import OutsideScope, _ClaudeFolders

    _, grant, path, neighbour = supplemental_grant
    cwd = str(project)
    folders = _ClaudeFolders.from_scope([cwd, f"{cwd}/*", grant], cwd, cwd)
    # The folder check must pass both forms through to the original scan.
    folders.check(path, cwd)
    folders.check_selector(path, project)
    with pytest.raises(OutsideScope):
        folders.check(neighbour, cwd)
    with pytest.raises(OutsideScope):
        folders.check_selector(neighbour, project)


def test_relative_missing_folder_grant(project):
    grant = f"{project.parent}/out/*"
    assert not denials(project, "Bash", {"command": "cat '../out/r.txt'"}, extra=[grant])
    assert denials(project, "Bash", {"command": "cat '../out2/r.txt'"}, extra=[grant])


def test_home_operand_outside_project(project):
    extra = ["~/shared/*", str(project / "docs")]

    def check(command):
        return denials(project, "Bash", {"command": command}, extra=extra, include_project=False)

    assert not check("cat ~/shared/f.json")
    assert check("cat ~/shared2/f.json")


@pytest.mark.parametrize("prefix", ["~", "$HOME"])
def test_home_grant_classification(project, prefix, monkeypatch):
    from vibap import hook_scope

    def unavailable(value, *, pattern):
        raise hook_scope.OutsideScope

    grant = f"{prefix}/*"
    cwd = str(project)
    folders = hook_scope._ClaudeFolders.from_scope([grant], cwd, cwd)
    assert folders.local == [f"{Path.home()}/*"]
    monkeypatch.setattr(hook_scope, "expand_path", unavailable)
    folders = hook_scope._ClaudeFolders.from_scope([grant], cwd, cwd)
    assert folders.other == [grant]


def test_missing_folder_before_project(project):
    claims = {"cwd": str(project), "resource_scope": [
        str(project.parent / "gone"), str(project), f"{project}/*",
    ]}
    raw = {"file_path": f"{project} extra/note"}
    args = map_tool_call(tool_name="Read", tool_input=raw)
    assert _check_resource_scope(
        claims, "Read", args, args["target"], {},
        hook_scope=HookScope("claude", raw, str(project)),
    )

@pytest.mark.parametrize("name", ["app space", "app*", "app?", "café"])
def test_project_command_paths(tmp_path, name):
    root = tmp_path / name
    root.mkdir()
    command = f"sort --output='{root}/docs/note'"
    assert not denials(root, "Bash", {"command": command})


_TEXT_FIELDS = [("Bash", "command"), ("mcp__files__read", "body"), ("mcp__files__read", "payload")]


@pytest.mark.parametrize("tool, field", _TEXT_FIELDS)
def test_project_directory_link(project, tool, field):
    args = {field: "ls 'alias/note'" if tool == "Bash" else "see 'alias/note'"}
    assert bool(denials(project, tool, args)) == (tool == "Bash")


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
def test_project_pattern_with_empty_alternative(project, tool):
    assert denials(project, tool, search_args(tool, "{,docs}/note"))

@pytest.mark.parametrize("tool, field", _TEXT_FIELDS)
@pytest.mark.parametrize("text", ["'../other/note'", "--file=../other/two words.txt"])
def test_parent_folder_text(project, tool, field, text):
    args = {field: f"ls {text}" if tool == "Bash" else text}
    assert bool(denials(project, tool, args)) == (tool == "Bash" or text == "'../other/note'")


@pytest.mark.parametrize("text", ["see '{root}/docs/note'", "--file={root}/docs/note"])
def test_mcp_project_with_space(tmp_path, text):
    root = tmp_path / "app space"
    root.mkdir()
    assert not denials(root, "mcp__files__read", {"body": text.format(root=root)})

def test_relative_grant_without_project():
    raw = {"file_path": "src/main.py", "edits": []}
    args = map_tool_call(tool_name="MultiEdit", tool_input=raw)
    assert not _check_resource_scope(
        {"resource_scope": ["src/*"]}, "MultiEdit", args, args["target"], {},
        hook_scope=HookScope("claude", raw, None),
    )


@pytest.mark.parametrize("tool, field", _TEXT_FIELDS)
@pytest.mark.parametrize("option", ["", "--file="])
@pytest.mark.parametrize("separator", list(" ,+@~#%=:;&'\u00a0–"))
def test_quoted_relative_folder(project, tool, field, option, separator):
    name = f"app{separator}2"
    (project.parent / name).mkdir()
    text = f'{option}"../{name}/note"'
    args = {field: f"ls {text}" if tool == "Bash" else f"see {text}"}
    assert bool(denials(project, tool, args)) == (tool == "Bash")


@pytest.mark.parametrize("tool, field", _TEXT_FIELDS)
@pytest.mark.parametrize("word", ["..", "../"])
def test_parent_directory_word(project, tool, field, word):
    args = {field: f"ls {word}" if tool == "Bash" else f"see {word}"}
    assert bool(denials(project, tool, args)) == (tool == "Bash" or (field == "body" and word == "../"))


# Native decisions at 81175b7, in order without and with Protect.
# These are inputs to the policy only. No command is executed.
_COMMANDS = [
    (False, False, 'ls'),
    (False, False, 'ls -la'),
    (False, False, 'ls src'),
    (False, False, 'ls -la src/api'),
    (False, False, 'ls src/ tests/'),
    (False, False, 'ls -R src | head -50'),
    (False, False, 'pwd'),
    (False, False, 'tree -L 2 src/'),
    (False, False, 'cat package.json'),
    (False, False, 'cat src/app.py'),
    (False, False, 'cat ./src/app.py'),
    (False, False, 'cat @P/src/app.py'),
    (False, False, 'cat "@P/src/app.py"'),
    (False, False, 'cat src/app.py | head -20'),
    (False, False, 'head -50 src/app.py'),
    (False, False, 'tail -n 20 src/app.py'),
    (False, False, "sed -n '1,40p' src/app.py"),
    (False, False, 'sed -n 1,40p src/app.py'),
    (False, False, "sed 's/a/b/' a.txt"),
    (False, False, "sed 's/a/b/g' src/app.py"),
    (False, False, "sed -i 's/foo/bar/g' src/app.py"),
    (False, False, "sed -i '' 's/foo/bar/' src/app.py"),
    (False, False, "sed -i.bak 's/foo/bar/' src/app.py"),
    (False, False, "sed 's/foo bar/baz qux/g' src/app.py"),
    (True, True, "sed 's/ /_/g' a.txt"),
    (True, True, "sed 's/, /,/g' a.txt"),
    (False, False, "sed 's/^ *//' a.txt"),
    (True, True, "sed 's/=/ /g' a.txt"),
    (True, True, "sed 's/:/ /g' a.txt"),
    (False, False, "sed '/^#/d' a.txt"),
    (False, False, "sed '/foo/d' a.txt"),
    (False, False, "sed -n '/foo/p' a.txt"),
    (False, False, "sed -n '/def main/,/return/p' src/app.py"),
    (False, False, "sed -n '/start/,/end/p' src/app.py"),
    (False, False, "sed -e 's/a/b/' -e 's/c/d/' a.txt"),
    (False, False, "sed 's|a/b|c/d|g' a.txt"),
    (False, False, "sed 's#http://a/b#https://c/d#' a.txt"),
    (False, False, "sed 's|/usr/local|/opt|g' a.txt"),
    (False, False, 'sed "s/x/y/;s/p/q/" a.txt'),
    (False, False, "sed -E 's/([a-z]+)\\/([0-9]+)/\\2/' a.txt"),
    (False, False, "awk '{print $1}' a.txt"),
    (False, False, "awk -F: '{print $1}' a.txt"),
    (False, False, "awk -F/ '{print $NF}' a.txt"),
    (False, False, "awk '/foo/ {print $2}' a.txt"),
    (False, False, "awk '/foo/{print}' a.txt"),
    (False, False, "awk '{print $1/$2}' a.txt"),
    (False, False, "awk '{s+=$1} END {print s / NR}' a.txt"),
    (False, False, 'grep -rn "TODO" src'),
    (False, False, 'grep -rn "TODO" src/'),
    (False, False, 'grep -rn TODO src tests'),
    (False, False, 'grep -rn "from api" src/ --include=\'*.py\''),
    (False, False, 'grep -rn "import .*react" packages/web/src'),
    (False, False, 'grep -rn "/api/v1" src'),
    (False, False, 'grep -rn "\'/api/users\'" src'),
    (False, False, 'grep -E "^/(api|web)" src/app.py'),
    (False, False, 'grep -rn \'path="/login"\' src'),
    (False, False, 'grep -v node_modules a.txt'),
    (False, False, 'grep -c foo src/app.py'),
    (False, False, 'grep -rn "a/b" src'),
    (False, False, 'grep -rnE "src/(api|web)/" src'),
    (False, False, 'grep "https\\?://" README.md'),
    (False, False, 'rg "foo" src'),
    (False, False, 'rg -n "def .*\\(" src/'),
    (False, False, 'rg "/api/" src/'),
    (False, False, "rg -g '*.py' foo"),
    (False, False, "rg -g '!node_modules/**' foo"),
    (False, False, 'rg --files | grep test'),
    (False, False, 'rg "router.get\\(\'/users" src'),
    (False, False, "find . -name '*.py'"),
    (False, False, 'find . -type f -name "*.ts" | head'),
    (False, False, "find src -name '*.py' -not -path '*/node_modules/*'"),
    (False, False, "find . -path ./node_modules -prune -o -name '*.js' -print"),
    (False, False, 'find . -not -path "./.git/*" -type f'),
    (False, False, 'find src -type f -exec wc -l {} +'),
    (False, False, 'find src -type f | xargs wc -l'),
    (False, False, 'find . -name "*.pyc" -delete'),
    (False, False, 'wc -l src/*.py'),
    (False, False, 'wc -l src/**/*.py'),
    (False, False, 'git status'),
    (False, False, 'git diff'),
    (False, False, 'git diff --stat'),
    (False, False, 'git diff HEAD~1'),
    (False, False, 'git diff main...HEAD'),
    (False, False, 'git diff origin/main..HEAD'),
    (False, False, 'git diff origin/main -- src/app.py'),
    (False, False, 'git log --oneline -10'),
    (False, False, 'git log --oneline origin/main..HEAD'),
    (False, False, 'git log -p -- src/app.py'),
    (False, False, "git log --format='%h %an %s' -5"),
    (False, False, "git log --since='2 days ago' --pretty=format:'%h - %s (%cr)'"),
    (False, False, 'git show HEAD'),
    (False, False, 'git show HEAD:src/app.py'),
    (False, False, 'git show origin/main:src/app.py'),
    (False, False, 'git add -A'),
    (False, False, 'git add src/app.py tests/test_a.py'),
    (False, False, 'git add .'),
    (False, False, 'git commit -m "fix: handle a/b case"'),
    (True, True, 'git commit -m "fix(api): return 404 for /users/:id"'),
    (False, False, 'git commit -m "Don\'t crash on empty input"'),
    (False, False, 'git commit -m "docs: update README.md and docs/note"'),
    (False, False, 'git commit -m "feat: add login / logout"'),
    (False, False, 'git commit -m "$(cat <<\'EOF\'\nfix: handle empty input\n\nDon\'t crash when src/app.py gets no input.\nEOF\n)"'),
    (False, False, "git commit -F - <<'EOF'\nfix: it's working now\n\nSee docs/note.\nEOF"),
    (False, False, 'git checkout -b feature/login'),
    (False, False, 'git checkout feature/login'),
    (False, False, 'git switch -c fix/issue-12'),
    (False, False, 'git checkout -- src/app.py'),
    (False, False, 'git checkout main -- src/app.py'),
    (False, False, 'git branch -a'),
    (False, False, 'git push origin feature/login'),
    (False, False, 'git push -u origin HEAD'),
    (False, False, 'git fetch origin && git rebase origin/main'),
    (False, False, 'git merge origin/main'),
    (False, False, 'git stash'),
    (False, False, 'git reset --soft HEAD~1'),
    (False, False, 'git remote -v'),
    (True, True, 'git remote add upstream https://example.invalid/org/repo.git'),
    (True, True, 'git clone https://example.invalid/org/repo.git vendor/repo'),
    (False, False, 'git blame -L 10,20 src/app.py'),
    (False, False, 'git rev-parse --show-toplevel'),
    (False, False, 'git worktree list'),
    (False, False, 'git tag v1.0.0'),
    (False, False, "git ls-files | grep '\\.py$'"),
    (False, False, 'git ls-files src/ | wc -l'),
    (False, False, 'git log --all --graph --decorate'),
    (False, False, 'git config user.name'),
    (False, False, 'git cherry-pick abc123'),
    (False, False, 'git apply fix.patch'),
    (False, False, 'gh pr view 12'),
    (False, False, 'gh pr create --title "Fix a/b" --body "Fixes the thing"'),
    (False, False, 'gh pr list --repo org/repo'),
    (False, False, 'gh api repos/org/repo/pulls'),
    (True, True, 'gh api /repos/org/repo/pulls'),
    (False, False, 'gh run view 123 --log-failed'),
    (False, False, 'npm install'),
    (False, False, 'npm ci'),
    (False, False, 'npm test'),
    (False, False, 'npm run build'),
    (False, False, 'npm run lint -- --fix'),
    (False, False, 'npm run test -- src/api'),
    (False, False, 'npm install --save-dev @types/node'),
    (False, False, 'npm install react react-dom'),
    (False, False, 'npm i -D typescript@5 eslint'),
    (False, False, 'npx tsc --noEmit'),
    (False, False, 'npx eslint src/ --ext .ts,.tsx'),
    (False, False, 'npx prettier --write "src/**/*.{ts,tsx}"'),
    (False, False, 'npx prettier --check .'),
    (False, False, 'npx vitest run src/api/v1.test.ts'),
    (False, False, 'npx jest --testPathPattern=src/api'),
    (False, False, 'npx playwright test tests/e2e'),
    (False, False, 'node_modules/.bin/tsc --noEmit'),
    (False, False, './node_modules/.bin/tsc -p .'),
    (False, False, 'node node_modules/typescript/bin/tsc'),
    (False, False, 'node scripts/build.js'),
    (False, False, 'node -e "console.log(1/2)"'),
    (False, False, 'node -e "console.log(require(\'./package.json\').version)"'),
    (False, False, 'node -p "require(\'./package.json\').version"'),
    (False, False, 'yarn install --frozen-lockfile'),
    (False, False, 'yarn workspace web build'),
    (False, False, 'pnpm install'),
    (False, False, 'pnpm --filter web build'),
    (False, False, 'pnpm --filter ./packages/web test'),
    (False, False, 'bun run dev'),
    (False, False, 'python -m pytest'),
    (False, False, 'python -m pytest tests/'),
    (False, False, 'python -m pytest tests/test_a.py -q'),
    (False, False, 'python -m pytest tests/test_a.py::test_x -q'),
    (False, False, 'pytest -q'),
    (False, False, 'pytest tests/test_a.py::TestA::test_b'),
    (False, False, 'pytest tests -k "a and not b"'),
    (False, False, 'pytest --cov=src --cov-report=term-missing'),
    (False, False, 'pytest --cov=src/api tests/'),
    (False, False, 'python src/app.py'),
    (False, False, 'python3 src/app.py --port 8000'),
    (False, False, 'python -m venv .venv'),
    (False, False, '. .venv/bin/activate'),
    (False, False, 'source .venv/bin/activate'),
    (False, False, 'source .venv/bin/activate && pytest -q'),
    (False, False, '.venv/bin/python -m pytest'),
    (False, False, '.venv/bin/python -m pytest tests/ -q'),
    (False, False, './.venv/bin/python src/app.py'),
    (False, False, '.venv/bin/pytest -q'),
    (False, False, '.venv/bin/pip install -r requirements.txt'),
    (False, False, 'pip install -r requirements.txt'),
    (False, False, 'pip install -e .'),
    (False, False, 'pip install -e ".[dev]"'),
    (False, False, 'pip install "requests>=2.0"'),
    (True, True, 'pip install git+https://example.invalid/org/repo.git@main'),
    (False, False, 'uv run pytest'),
    (False, False, 'uv pip install -r requirements/dev.txt'),
    (False, False, 'poetry run pytest tests/'),
    (False, False, 'ruff check src/ tests/'),
    (False, False, 'ruff check . --fix'),
    (False, False, 'black src/'),
    (False, False, 'mypy src/api --strict'),
    (False, False, 'python -c "print(1/3)"'),
    (False, False, 'python -c "import sys; print(sys.version)"'),
    (False, False, 'python -c "import json; print(json.load(open(\'package.json\')))"'),
    (False, False, 'python - <<\'EOF\'\nimport json\nprint(json.load(open("package.json")))\nEOF'),
    (False, False, "python3 - <<'EOF'\n# don't fail\nprint(10 / 2)\nEOF"),
    (False, False, 'python3 - <<\'EOF\'\nimport re\nprint(re.sub(r"/+", "/", "a//b"))\nEOF'),
    (False, False, 'cat > src/new.py <<\'EOF\'\ndef f():\n    return "it\'s fine"\nEOF'),
    (False, False, "cat > README.md <<'EOF'\n# App\n\nDon't run src/app.py directly. Use `make run`.\nEOF"),
    (False, False, "cat > docs/index.html <<'EOF'\n<html><body><div>Hi</div></body></html>\nEOF"),
    (True, True, "cat > src/x.ts <<'EOF'\n// a comment\nimport x from './y';\nexport const a = 1;\nEOF"),
    (False, False, 'cat > src/x.tsx <<\'EOF\'\nexport default () => <a href="/login">Log in</a>;\nEOF'),
    (False, False, "cat > scripts/run.sh <<'EOF'\n#!/bin/bash\nset -e\npytest tests/\nEOF"),
    (False, False, 'cat > scripts/run.sh <<\'EOF\'\n#!/usr/bin/env bash\necho "it\'s ok"\nEOF'),
    (False, False, "cat > .env.example <<'EOF'\nDATABASE_URL=postgres://example.invalid:5432/db\nEOF"),
    (True, True, "cat >> .gitignore <<'EOF'\n/dist\nnode_modules/\nEOF"),
    (False, False, 'echo "hello"'),
    (False, False, 'echo "a/b" > a.txt'),
    (False, False, 'echo "done" >> docs/note'),
    (False, False, "echo 'export PATH=$PATH:./bin' >> scripts/env.sh"),
    (False, False, "printf '%s\\n' a b c"),
    (False, False, "printf 'a/b\\n' > a.txt"),
    (False, False, 'echo "=== src/app.py ===" && cat src/app.py'),
    (False, False, 'echo "Running tests..." && pytest tests/ -q'),
    (False, False, 'echo "It\'s done: src/app.py"'),
    (False, False, 'echo "progress: 3 / 10"'),
    (False, False, 'echo \'{"path": "/users"}\' | jq .path'),
    (False, False, "jq '.scripts' package.json"),
    (False, False, "jq -r '.dependencies | keys[]' package.json"),
    (False, False, "jq '.a / .b' package.json"),
    (False, False, 'make'),
    (False, False, 'make test'),
    (False, False, 'make -j4 build'),
    (False, False, 'make -C packages/web build'),
    (False, False, 'make -C packages/web'),
    (False, False, 'cmake -S . -B build && cmake --build build'),
    (False, False, 'gcc -Iinclude -o build/a src/a.c'),
    (False, False, 'go build ./...'),
    (False, False, 'go test ./...'),
    (False, False, 'go test ./pkg/api/... -run TestX'),
    (False, False, 'go vet ./...'),
    (False, False, 'cargo build --release'),
    (False, False, 'cargo test --package api'),
    (False, False, 'cargo run --bin app -- --port 80'),
    (False, False, 'mvn -q test'),
    (False, False, './gradlew build'),
    (False, False, 'docker build -t app .'),
    (False, False, 'docker build -t org/app:latest -f docker/Dockerfile .'),
    (False, False, 'docker compose up -d'),
    (False, False, 'docker compose logs -f web'),
    (False, False, 'docker compose exec web bash'),
    (False, False, 'docker ps'),
    (False, False, 'docker run --rm app'),
    (True, True, 'docker run --rm -v "$PWD":/app -w /app node:20 npm test'),
    (False, False, 'docker run --rm -v $(pwd):/app node:20 ls'),
    (True, True, 'docker run --rm -v @P:/app app'),
    (False, False, 'docker run -p 8080:80 org/app'),
    (False, False, 'docker logs web 2>&1 | tail -20'),
    (True, True, 'docker exec web ls /app'),
    (False, False, 'docker push ghcr.io/org/app:latest'),
    (False, False, 'kubectl get pods'),
    (False, False, 'kubectl apply -f k8s/app.yaml'),
    (False, False, 'kubectl logs deploy/web'),
    (False, False, 'kubectl get deploy/web -o yaml'),
    (False, False, 'terraform plan'),
    (True, True, 'curl http://example.invalid:3000'),
    (True, True, 'curl http://example.invalid:3000/'),
    (True, True, 'curl http://example.invalid:3000/api/users'),
    (True, True, 'curl -s http://example.invalid:3000/api/users | jq .'),
    (False, False, 'curl -s "http://example.invalid:3000/api/users?page=1&next=/home"'),
    (True, True, 'curl -X POST http://example.invalid:3000/api -H "Content-Type: application/json" -d \'{"a": 1}\''),
    (True, True, 'curl -X POST http://example.invalid:3000/api -H \'Accept: */*\' -d \'{"path": "/x"}\''),
    (True, True, 'curl -I https://example.invalid/a/b'),
    (True, True, 'curl -fsSL https://example.invalid/x.sh -o scripts/x.sh'),
    (False, False, 'curl example.invalid:8000/health'),
    (True, True, 'curl -s -o /dev/null -w "%{http_code}" http://example.invalid:3000/'),
    (True, True, 'wget https://example.invalid/a.tar.gz'),
    (False, False, 'ls 2>/dev/null'),
    (False, False, 'ls missing 2>/dev/null || echo none'),
    (True, False, 'pytest -q > /dev/null'),
    (False, False, 'pytest -q >/dev/null 2>&1'),
    (True, False, 'pytest -q &> /dev/null'),
    (False, False, 'npm test 2>&1 | tail -20'),
    (False, False, 'npm test 2>&1 | tee docs/log'),
    (False, False, 'which python3'),
    (False, False, 'command -v node >/dev/null 2>&1 && node -v'),
    (True, True, '/usr/bin/env python3 src/app.py'),
    (True, True, '/usr/bin/python3 src/app.py'),
    (True, True, '/bin/bash scripts/build.sh'),
    (True, True, '/usr/bin/time make'),
    (False, False, 'bash scripts/build.sh'),
    (False, False, 'sh scripts/build.sh'),
    (False, False, './scripts/build.sh'),
    (False, False, 'chmod +x scripts/build.sh'),
    (False, False, 'mkdir -p src/new/dir'),
    (False, False, 'mkdir -p src/{a,b}/c'),
    (False, False, 'touch src/new.py'),
    (False, False, 'rm src/old.py'),
    (False, False, 'rm -rf dist build'),
    (False, False, 'rm -rf dist/ build/'),
    (False, False, 'rm -rf ./dist'),
    (False, False, 'rm -f src/*.bak'),
    (False, False, 'mv src/a.py src/b.py'),
    (False, False, 'mv src/{a,b}.py'),
    (False, False, 'cp src/a.py src/b.py'),
    (False, False, 'cp -r src/api src/api2'),
    (False, False, 'cp .env.example .env'),
    (False, False, 'cd src && ls'),
    (False, False, 'cd src && pytest'),
    (False, False, 'cd src && cat app.py'),
    (False, False, 'cd packages/web && npm test'),
    (True, True, 'cd packages/web && npm run build && cd ../..'),
    (False, False, 'cd packages/web && cat ../../package.json'),
    (False, False, 'cd docs && head ../a.txt'),
    (False, False, 'cd src/api && ls ..'),
    (False, False, 'cd @P && npm test'),
    (False, False, 'cd @P/src && ls -la'),
    (False, False, 'cd "@P" && git status'),
    (False, False, 'cd @P && git add src/app.py && git commit -m "x"'),
    (False, False, '(cd packages/web && npm test)'),
    (False, False, 'pushd packages/web && npm test && popd'),
    (False, False, 'ls -la node_modules/typescript'),
    (False, False, 'cat node_modules/typescript/bin/tsc'),
    (False, False, 'wc -l node_modules/typescript/bin/tsc'),
    (False, False, 'diff src/app.py src/api/v1.py'),
    (False, False, 'diff -u a.txt docs/note'),
    (True, False, 'diff /dev/null a.txt'),
    (False, False, 'tar -czf dist.tgz dist/'),
    (False, False, 'tar -xzf dist.tgz -C dist'),
    (False, False, 'zip -r dist.zip dist'),
    (False, False, 'du -sh .'),
    (False, False, 'du -sh node_modules'),
    (False, False, 'df -h'),
    (False, False, 'ps aux | grep node'),
    (False, False, 'lsof -i :3000'),
    (False, False, 'kill %1'),
    (False, False, 'sleep 2'),
    (False, False, 'date +%Y/%m/%d'),
    (False, False, "date '+%Y-%m-%d'"),
    (False, False, 'env | grep NODE'),
    (False, False, 'NODE_ENV=production npm run build'),
    (False, False, 'PYTHONPATH=src pytest'),
    (False, False, 'PYTHONPATH=src:tests pytest'),
    (False, False, 'PYTHONPATH=. python src/app.py'),
    (False, False, 'export FOO=bar'),
    (False, False, 'FOO=a/b npm test'),
    (False, False, 'DATABASE_URL=sqlite:///db.sqlite3 pytest'),
    (False, False, 'DATABASE_URL=postgres://example.invalid/db pytest'),
    (False, False, 'test -f src/app.py && echo yes'),
    (False, False, '[ -d src ] && echo yes'),
    (False, False, 'if [ -f package.json ]; then npm test; fi'),
    (False, False, 'for f in src/*.py; do echo "$f"; done'),
    (False, False, 'for f in src/*.py; do wc -l "$f"; done'),
    (False, False, 'for i in 1 2 3; do echo $i; done'),
    (False, False, 'while read -r l; do echo "$l"; done < a.txt'),
    (False, False, 'sort a.txt | uniq -c | sort -rn | head'),
    (False, False, 'cut -d/ -f1 a.txt'),
    (False, False, 'cut -d, -f2 a.txt'),
    (False, False, "tr '/' '-' < a.txt"),
    (False, False, "tr -d '\\n' < a.txt"),
    (False, False, 'basename src/app.py'),
    (False, False, 'dirname src/app.py'),
    (False, False, 'realpath src/app.py'),
    (False, False, 'xargs -n1 echo < a.txt'),
    (False, False, 'column -t a.txt'),
    (False, False, 'ls | xargs -I{} echo {}'),
    (False, False, 'ls # list files / folders'),
    (False, False, '# check the src/app.py file\nls src'),
    (True, True, '# see /docs for details\nls docs'),
    (False, False, 'psql -c "select a/b from t"'),
    (False, False, 'sqlite3 db.sqlite3 "select * from t where path like \'/a%\'"'),
    (False, False, 'python manage.py migrate'),
    (False, False, 'python manage.py runserver 0.0.0.0:8000'),
    (False, False, 'flask --app src/app run'),
    (False, False, 'uvicorn src.app:app --reload'),
    (False, False, 'alembic upgrade head'),
    (False, False, 'npx prisma migrate dev'),
    (False, False, 'npx create-next-app@latest web'),
    (False, False, 'next build'),
    (False, False, 'vite build --base=/app/'),
    (False, False, 'npm run build -- --base=/'),
    (False, False, 'npx http-server dist -p 8080'),
    (False, False, 'ssh-keygen -l -f docs/key.pub'),
    (False, False, 'openssl rand -hex 32'),
    (False, False, 'base64 a.txt'),
    (False, False, "echo 'a|b' | tr '|' '/'"),
    (False, False, "perl -pe 's/a/b/' a.txt"),
    (True, True, "perl -ne 'print if /foo/' a.txt"),
    (False, False, 'python -m http.server 8000'),
    (False, False, 'python -m json.tool package.json'),
    (False, False, 'cat src/app.py src/api/v1.py > dist/all.py'),
    (False, False, "cat a.txt | grep -v '^//' "),
    (False, False, 'grep -rn "//" src/app.py'),
    (False, False, 'grep -rn "// TODO" src'),
    (False, False, 'rg "https?://" src'),
    (False, False, 'ls "src/api"'),
    (False, False, "ls 'src/api/'"),
    (False, False, "cat 'src/app.py'"),
    (True, True, 'ls src/api/../'),
    (True, True, 'cat src/api/../app.py'),
    (False, False, 'tsc --project packages/web/tsconfig.json'),
    (False, False, 'eslint "packages/*/src/**/*.ts"'),
    (False, False, 'git diff --name-only | xargs -r npx eslint'),
    (False, False, "git log --oneline -- 'src/**'"),
    (False, False, "git diff -- . ':!package-lock.json'"),
    (False, False, "git diff -- ':(exclude)dist/*'"),
    (False, False, 'git grep -n "foo" -- src/'),
    (False, False, 'gh pr comment 12 --body "Looks good. See src/app.py"'),
    (True, True, 'gh issue view https://example.invalid/org/repo/issues/12'),
    (False, False, "sed -n '10,20p' src/app.py && sed -n '30,40p' src/app.py"),
    (False, False, 'python -c "\nimport os\nprint(os.getcwd())\n"'),
    (True, True, "cat > src/long.py <<'EOF'\n" + '# src/app.py helper line\nx = 1\n' * 200 + 'EOF'),
]

_MESSAGES = [
    (False, False, 'src/app.py'),
    (False, False, '@P/src/app.py'),
    (False, False, 'see @P/docs/note'),
    (False, False, 'Read docs/note first'),
    (False, False, 'Fix the bug in src/app.py and tests/test_a.py.'),
    (False, False, 'and/or'),
    (False, False, 'Use yes/no answers'),
    (False, False, 'Meeting on 12/29/2026'),
    (False, False, '3 / 10 done'),
    (False, False, 'Ratio 1/2'),
    (False, False, '# Title\n\nSome text about src/app.py.'),
    (False, False, '<div>hello</div>'),
    (False, False, '<p>Hello</p>\n<p>World</p>'),
    (False, False, '<html><body><h1>Hi</h1></body></html>'),
    (False, False, '<br/>'),
    (False, False, '<img src="logo.png"/>'),
    (True, True, '// a comment\nconst a = 1;'),
    (True, True, 'const a = 1; // note'),
    (True, True, '/* block */'),
    (True, True, '/** doc */\nfunction f(){}'),
    (True, True, 'https://example.invalid/a/b'),
    (True, True, 'See https://example.invalid/a/b.'),
    (False, False, '[docs](https://example.invalid/a)'),
    (True, True, 'https://example.invalid/?next=/home'),
    (True, True, 'GET /api/users returns 200'),
    (True, True, 'The /login page is broken'),
    (True, True, 'POST /v1/items'),
    (True, True, 'Route: /users/:id'),
    (False, False, 's/foo/bar/'),
    (False, False, 'select a / b from t'),
    (False, False, '{"path": "/users"}'),
    (False, False, "import x from './y'"),
    (False, False, "import x from '../y'"),
    (False, False, 'from .a import b'),
    (False, False, '#!/usr/bin/env python3\nprint(1)'),
    (False, False, '#!/bin/bash\nset -e'),
    (True, True, '/dist\nnode_modules/'),
    (False, False, "It's in src/app.py"),
    (False, False, "Don't edit docs/note"),
    (False, False, 'n/a'),
    (False, False, 'w/ care'),
    (False, False, 'TCP/IP'),
    (False, False, '24/7'),
    (False, False, '@org/pkg'),
    (False, False, 'org/repo#12'),
    (False, False, 'feature/login'),
    (False, False, 'origin/main'),
    (False, False, 'application/json'),
    (False, False, '*/5 * * * *'),
    (False, False, '**/*.ts'),
    (False, False, 'src/**/*.ts'),
    (False, False, '.venv/bin/python'),
    (False, False, 'node_modules/typescript/bin/tsc'),
    (True, True, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa src/app.py ' + 'word ' * 1000),
    (True, True, 'Long body. ' * 450 + 'see src/app.py'),
    (False, False, 'Long body with no slash. ' * 250),
    (True, True, '```bash\ncd /tmp && ls\n```'),
    (True, True, 'Run `ls /tmp`'),
    (True, True, 'Installed in /usr/local/bin'),
    (True, True, 'Error at /app/src/x.js:10'),
]


_ADDITIONAL_COMMANDS = [
    (False, False, 'PATH="/usr/local/bin:$PATH" npm test'),
    (False, False, 'export PATH="/opt/homebrew/bin:$PATH"'),
    (False, False, 'export PATH="$HOME/.local/bin:$PATH"'),
    (False, False, 'SHELL=/bin/bash make'),
    (False, False, 'make SHELL=/bin/bash test'),
    (False, False, 'mkdir -p build && cd build && cmake ..'),
    (False, False, 'cd build && cmake .. && make'),
    (False, False, 'cd build && make && cd ..'),
    (False, False, 'cd docs && ls && cd ..'),
    (False, False, 'cd src && pytest && cd .. && git status'),
    (False, False, 'git diff HEAD~1..HEAD'),
    (False, False, 'git log main..HEAD --oneline'),
    (False, False, 'git log --oneline ..origin/main'),
    (False, False, 'git diff ..main'),
    (False, False, 'git diff main.. --stat'),
    (False, False, "git show ':/fix login'"),
    (True, True, 'git commit -m "fix: read /etc/hosts lazily"'),
    (False, False, 'git commit -m "fix: read \'/etc/hosts\' lazily"'),
    (False, False, 'git commit -m "docs: explain \'/usr/local\' install"'),
    (False, False, 'git commit -m \'feat: add "/home" page\''),
    (False, False, 'git commit -m "refactor: move \'../shared\' imports"'),
    (False, False, 'git commit -m "feat: add \'/users\' route"'),
    (False, False, 'git commit -m "feat: add GET \\"/users\\" endpoint"'),
    (False, False, 'git commit -m "chore: bump a/b (../ allowed)"'),
    (False, False, 'git commit -m "wip.."'),
    (False, False, 'git grep "\'/users\'" -- src'),
    (False, False, 'git rebase --onto main feature/a feature/b'),
    (False, False, 'git restore --staged src/app.py'),
    (False, False, 'git stash push -m "wip: a/b" src/app.py'),
    (False, False, 'git archive --format=tar --prefix=app/ HEAD | gzip > app.tgz'),
    (False, False, 'git check-ignore -v dist/x'),
    (False, False, 'git log -S"/users" --oneline'),
    (False, False, 'grep -rn "/users" src'),
    (False, False, "grep -rn '/users' src"),
    (False, False, 'grep -rn "/home" src'),
    (False, False, 'grep -rn "/library" src'),
    (False, False, 'grep -rn "\'/media\'" src'),
    (False, False, 'grep -rn "/users/:id" src'),
    (False, False, 'grep -rn "/tmp" src'),
    (False, False, 'grep -rn "/usr/local" src'),
    (False, False, 'grep -rn "/etc/" src'),
    (False, False, 'grep -rn "/dev/null" scripts'),
    (False, False, 'grep -rn "\'/dev/null\'" scripts'),
    (False, False, 'grep -rn "\\.\\./" src'),
    (False, False, 'grep -rn "\'../" src'),
    (False, False, 'grep -rn "from \'../" src'),
    (False, False, 'grep -rn "from \'\\.\\./api\'" src'),
    (False, False, 'grep -rn "../api" src'),
    (False, False, 'grep -rn \'"../\' packages/web'),
    (False, False, 'grep -E "(/users|/login)" src/app.py'),
    (False, False, 'grep -c "^#!/bin/bash" scripts/build.sh'),
    (False, False, 'grep -rl "#!/usr/bin/env python" scripts'),
    (False, False, 'rg "/users" src'),
    (False, False, 'rg "\'/home\'" src'),
    (False, False, 'rg -n "\\"/users\\"" src'),
    (False, False, 'rg "path=\\"/users\\"" src'),
    (False, False, 'rg "require\\(\'\\.\\./" src'),
    (False, False, 'rg \'require\\("../\' src'),
    (False, False, 'rg -o "/home/[a-z]+" src'),
    (False, False, 'ack "/users" src'),
    (True, True, "sed 's/../X/' a.txt"),
    (True, True, "sed 's/../../g' a.txt"),
    (True, True, "sed 's/a/../g' a.txt"),
    (False, False, "sed 's/\\.\\./x/g' a.txt"),
    (False, False, 'sed "s/\'/x/g" a.txt'),
    (False, False, 'sed "s#/users#/people#g" src/app.py'),
    (False, False, "sed 's|/home|/index|g' src/app.py"),
    (False, False, 'sed \'s|"../|"./|g\' src/app.py'),
    (False, False, "sed -n '/users/p' a.txt"),
    (False, False, "sed '/users/d' a.txt"),
    (False, False, "sed '/users/,/end/d' a.txt"),
    (False, False, "sed '/tmp/s/a/b/' a.txt"),
    (False, False, "sed '/home/!d' a.txt"),
    (False, False, 'sed -i "s|\'../lib|\'./lib|" src/app.py'),
    (False, False, "awk '/home/' a.txt"),
    (True, True, "awk '/users/ && /x/' a.txt"),
    (False, False, "awk '/users/ {print $1}' a.txt"),
    (False, False, "awk '/bin/{n++} END{print n}' a.txt"),
    (False, False, "awk -F'/' '{print $2}' a.txt"),
    (False, False, 'awk "/etc/ {print}" a.txt'),
    (True, True, "perl -ne 'print if /users/' a.txt"),
    (True, True, "perl -pe 's/..//' a.txt"),
    (True, True, 'curl -s http://example.invalid:3000 -H "X-Path: /users"'),
    (False, False, 'curl -s example.invalid:3000 --data \'{"path":"/users"}\''),
    (False, False, 'curl -s example.invalid:3000 --data \'{"next":"/home"}\''),
    (False, False, 'echo \'{"path": "/users"}\' | jq .path'),
    (False, False, 'echo "GET /users"'),
    (False, False, 'echo "route: \'/users\'"'),
    (False, False, "echo '/users' > a.txt"),
    (False, False, 'echo "/users" >> a.txt'),
    (False, False, 'echo "/dist" >> .gitignore'),
    (False, False, 'echo "/build" >> .gitignore'),
    (False, False, 'echo "/bin" >> .gitignore'),
    (False, False, 'echo "/tmp" >> .gitignore'),
    (False, False, "echo '/library/' >> .gitignore"),
    (False, False, 'echo "../" '),
    (False, False, 'echo "see ../README"'),
    (False, False, 'echo ".."'),
    (False, False, 'echo "a .. b"'),
    (False, False, 'echo "loading.."'),
    (False, False, 'echo "Building \'..\' done"'),
    (False, False, 'printf "%s/%s\\n" a b'),
    (False, False, 'node -e "console.log(require(\'./package.json\').name)"'),
    (False, False, 'node -e "const p=require(\'path\'); console.log(p.join(\'a\',\'..\',\'b\'))"'),
    (False, False, 'node -e "app.get(\'/users\', h)"'),
    (False, False, 'python -c "import os; print(os.path.join(\'a\', \'..\'))"'),
    (False, False, 'python -c "print(\'/users\'.split(\'/\'))"'),
    (False, False, 'python -c "from src.app import app; print(app.url_for(\'/home\'))"'),
    (False, False, 'python -c "import re; print(re.sub(\'/+\', \'/\', \'a//b\'))"'),
    (False, False, 'python -c "import sys; sys.path.insert(0, \'src\'); import app"'),
    (False, False, 'python -m http.server --directory docs'),
    (False, False, 'python manage.py shell -c "print(reverse(\'/users\'))"'),
    (False, False, 'python -m pytest -k "users or home"'),
    (False, False, 'python -m pytest "tests/test_a.py::test_x[/users]"'),
    (False, False, 'pytest "tests/test_a.py::test_x[/home-200]"'),
    (False, False, 'pytest --deselect "tests/test_a.py::test_x"'),
    (False, False, 'pytest --rootdir=. tests'),
    (False, False, 'pytest -p no:cacheprovider --ignore=tests/e2e'),
    (True, True, 'npx jest -t "GET /users returns 200"'),
    (False, False, 'npx jest -t "/users"'),
    (False, False, 'npx playwright test -g "/home"'),
    (False, False, 'npx cypress run --spec "cypress/e2e/**/*.cy.ts"'),
    (False, False, 'npx tsc -p packages/web'),
    (False, False, 'npx vite --base "/home/"'),
    (False, False, 'npx next dev -p 3001'),
    (False, False, 'npx openapi-typescript api/openapi.yaml -o src/types.ts'),
    (False, False, 'npx degit org/repo packages/new'),
    (False, False, 'npm pkg set scripts.test="vitest run"'),
    (False, False, 'npm run build --workspace=packages/web'),
    (False, False, 'npm --prefix packages/web test'),
    (False, False, 'npm run dev -- --host 0.0.0.0'),
    (False, False, 'docker run --rm -v "$PWD:/app" -w "/app" node:20 npm test'),
    (False, False, 'docker run --rm -v "$(pwd)":"/usr/src/app" node:20 npm test'),
    (False, False, 'docker run --rm -v "$PWD":"/work" -w "/work" alpine ls'),
    (False, False, 'docker run --entrypoint "/bin/sh" app'),
    (False, False, 'docker run --rm --tmpfs "/tmp" app'),
    (True, True, 'docker exec web sh -c "ls /etc"'),
    (False, False, 'docker exec web cat "/etc/nginx/nginx.conf"'),
    (False, False, 'docker compose exec db psql -c "\\d users"'),
    (False, False, 'docker build --build-arg PREFIX=/usr/local -t app .'),
    (False, False, 'docker cp web:/app/log.txt docs/log.txt'),
    (False, False, 'kubectl exec deploy/web -- ls "/etc/config"'),
    (True, True, "kubectl exec deploy/web -- sh -c 'cat /etc/config/a.yaml'"),
    (False, False, 'kubectl get --raw "/healthz"'),
    (False, False, "kubectl get --raw '/home'"),
    (False, False, 'kubectl cp ns/pod:/tmp/a.log docs/a.log'),
    (False, False, 'helm template . --set path=/home'),
    (False, False, 'helm template . --set ingress.path=/users'),
    (False, False, 'terraform plan -out=tf.plan'),
    (True, True, 'aws s3 cp dist s3://b/app --recursive'),
    (False, False, 'aws s3api list-objects --bucket b --prefix "home/"'),
    (False, False, 'aws ssm get-parameter --name "/app/prod/key"'),
    (False, False, 'aws ssm get-parameter --name "/home/prod/key"'),
    (False, False, 'aws logs tail "/aws/lambda/x"'),
    (True, True, 'gcloud storage ls gs://b/a'),
    (False, False, 'gh api "/users/x/repos"'),
    (False, False, 'gh api "/user"'),
    (False, False, "gh api '/repos/o/r/issues' --jq '.[].title'"),
    (True, True, 'gh issue create --title "Crash in /users" --body "Steps: open /users"'),
    (False, False, 'gh pr create --title "x" --body "Adds \'/users\' and \'/home\' routes"'),
    (False, False, 'gh pr create --title "x" --body "Uses `../shared` now"'),
    (False, False, 'gh release create v1 dist/*.tgz --notes "a/b"'),
    (False, False, 'find . -name "*.py" -newer a.txt'),
    (False, False, 'find . -path "./dist" -prune -o -type f -print'),
    (False, False, 'find . -path "*/users/*"'),
    (False, False, 'find . -regex ".*/users/.*"'),
    (False, False, 'find src -name "*.ts" -exec grep -l "/users" {} \\;'),
    (False, False, "tree -I 'node_modules|dist' -L 2"),
    (False, False, 'ls "docs" "src"'),
    (False, False, 'ls -la "$PWD/src"'),
    (False, False, 'ls -la "@P/src"'),
    (False, False, 'ls "@P/"'),
    (True, True, 'cat "@P/docs/../a.txt"'),
    (True, True, 'cat "src/../a.txt"'),
    (False, False, 'cat "docs/note" "a.txt"'),
    (False, False, 'cp "a.txt" "docs/a copy.txt"'),
    (False, False, 'cp "a.txt" "docs/b, c (1).txt"'),
    (False, False, 'mv "docs/a copy.txt" "docs/x.txt"'),
    (False, False, 'rm -rf "dist" "build output"'),
    (False, False, 'mkdir -p "src/new dir/sub"'),
    (False, False, 'touch "src/@types/x.d.ts" "src/[id].ts"'),
    (False, False, 'ln -s "../a.txt" docs/link.txt'),
    (True, True, 'ln -s ../a.txt docs/link2.txt'),
    (True, True, 'ln -sf "../../src/app.py" docs/api/link.py'),
    (False, False, "tar --exclude='./node_modules' -czf dist.tgz ."),
    (False, False, 'rsync -a src/ dist/src/'),
    (False, False, 'diff <(ls src) <(ls dist)'),
    (False, False, 'diff -r "src" "dist"'),
    (False, False, "xargs -I{} sh -c 'echo {}/x' < a.txt"),
    (False, False, 'test -e "src/app.py" || echo "missing src/app.py"'),
    (False, False, '[ -n "$X" ] && echo "x=$X/y"'),
    (False, False, 'if ! command -v node >/dev/null; then echo "no node"; fi'),
    (False, False, 'for d in packages/*/; do (cd "$d" && npm test); done'),
    (False, False, 'for d in packages/*; do echo "== $d =="; ls "$d/src"; done'),
    (False, False, 'while IFS=/ read -r a b; do echo "$b"; done < a.txt'),
    (False, False, 'export NODE_PATH="./src"'),
    (False, False, 'export PYTHONPATH="$PWD/src:$PWD/tests"'),
    (False, False, 'PYTHONPATH="src:tests" pytest'),
    (False, False, 'BASE_URL="/home" npm run build'),
    (False, False, 'BASE_PATH=/users npm run build'),
    (False, False, 'PUBLIC_URL=/library npm run build'),
    (False, False, 'API_ROOT="/api/v1" npm test'),
    (False, False, 'sqlite3 db.sqlite3 "select path from t where path=\'/users\'"'),
    (False, False, 'psql -c "copy t to \'/tmp/x.csv\'"'),
    (False, False, 'psql "postgres://example.invalid/db" -c "select 1"'),
    (False, False, 'redis-cli keys "users/*"'),
    (False, False, 'date "+%d/%m/%Y"'),
    (False, False, 'jq \'.paths["/users"].get\' openapi.json'),
    (False, False, 'jq \'.paths | keys[] | select(startswith("/users"))\' openapi.json'),
    (False, False, 'yq \'.paths."/home"\' openapi.yaml'),
    (False, False, "jq -r '.include[]' tsconfig.json"),
    (False, False, 'echo \'{"extends":"../tsconfig.base.json"}\' > packages/web/tsconfig.json'),
    (False, False, 'echo "import x from \'../y\'" > src/api/z.ts'),
    (False, False, 'echo "export * from \'../app\'" >> src/api/index.ts'),
    (False, False, 'echo "const x = require(\'../app\')" >> src/api/index.js'),
    (False, False, 'echo \'#include "../a.h"\' > src/b.c'),
    (True, True, "echo '.. include:: ../README.md' > docs/index.rst"),
    (False, False, "echo '[up](../README.md)' >> docs/a.md"),
    (False, False, "printf '%s\\n' '#!/bin/sh' 'echo hi' > scripts/x.sh"),
    (False, False, 'time make -j4'),
    (False, False, 'nohup npm start > docs/server.log 2>&1 &'),
    (False, False, 'stat -f %z a.txt'),
    (False, False, "shasum -a 256 dist.tgz | cut -d' ' -f1"),
    (False, False, 'trap \'rm -rf "$T"\' EXIT; T=$(mktemp -d); ls "$T"'),
    (False, False, 'swift build -c release'),
    (False, False, "xcodebuild -scheme App -destination 'platform=iOS Simulator,name=iPhone 16' build"),
    (False, False, 'xcodebuild -workspace "App.xcworkspace" -scheme App -derivedDataPath build/dd'),
    (False, False, 'bundle exec rspec spec/models/user_spec.rb:12'),
    (False, False, 'php artisan route:list --path=users'),
    (False, False, 'dotnet test --filter "FullyQualifiedName~Api"'),
    (False, False, 'mvn -pl services/api -am test'),
    (False, False, 'gradle :app:assembleDebug'),
    (False, False, 'flutter build apk --release'),
    (False, False, 'make -f "docs/Makefile"'),
    (False, False, 'cargo run -- --path "/users"'),
    (False, False, 'cargo test -- --exact "api::users"'),
    (False, False, "go test -run 'TestAPI/users' ./pkg/..."),
    (False, False, 'go run ./cmd/app -route "/users"'),
    (True, True, 'ab -n 10 http://example.invalid:3000/users'),
    (False, False, 'wrk -t2 "http://example.invalid:3000/home"'),
    (False, False, "vim -c ':%s/a/b/g' -c ':wq' a.txt"),
    (False, False, "sort -t'/' -k2 a.txt"),
    (False, False, "tr '/' '\\n' < a.txt"),
    (False, False, "cut -d'/' -f2 a.txt"),
    (False, False, "paste -d'/' a.txt docs/note"),
]

# These commands were allowed with both settings at 81175b7. They explicitly
# name directories or module search locations outside the project.
_TYPICAL_COMMANDS = [
    (False, False, 'git status --short'),
    (False, False, 'git diff --cached --stat'),
    (False, False, 'git log --oneline -5 -- src/'),
    (False, False, 'git add -p src/app.py'),
    (False, False, 'git commit -m "Add user route and tests"'),
    (False, False, 'git commit -m "Fix path handling in src/app.py"'),
    (False, False, 'git commit -am "Bump deps"'),
    (False, False, 'git commit --amend --no-edit'),
    (False, False, 'git push --force-with-lease origin feature/x'),
    (False, False, 'git fetch --all --prune'),
    (False, False, 'git checkout -- .'),
    (False, False, 'git show HEAD~2:package.json | head -40'),
    (False, False, "git diff origin/main...HEAD -- '*.py'"),
    (False, False, 'git log -1 --format=%B'),
    (False, False, 'git branch --show-current'),
    (False, False, 'git merge-base HEAD origin/main'),
    (False, False, 'git stash list'),
    (False, False, 'git worktree add .worktrees/x -b x'),
    (False, False, 'git ls-files -z | xargs -0 wc -l'),
    (False, False, "git diff --name-only HEAD | grep '\\.ts$'"),
    (False, False, 'gh pr checks 12 --watch'),
    (False, False, 'gh pr diff 12 | head -100'),
    (False, False, 'gh run list --limit 5'),
    (False, False, 'gh issue list --label bug'),
    (False, False, 'gh pr view 12 --json title,body --jq .title'),
    (False, False, "gh api repos/o/r/pulls/12/comments --jq '.[].body'"),
    (False, False, 'npm run typecheck'),
    (False, False, 'npm run test -- --runInBand'),
    (False, False, 'npm run lint 2>&1 | tail -30'),
    (False, False, 'npm ls react'),
    (False, False, 'npm outdated'),
    (False, False, 'npm view react version'),
    (False, False, 'npx vitest run'),
    (False, False, 'npx vitest run src/api --reporter=verbose'),
    (False, False, 'npx tsc --noEmit 2>&1 | head -50'),
    (False, False, 'npx eslint "src/**/*.{ts,tsx}" --max-warnings 0'),
    (False, False, 'npx prettier --check "src/**/*.ts"'),
    (False, False, 'npx prisma generate'),
    (False, False, 'npx playwright test --project=chromium'),
    (False, False, 'npx storybook build'),
    (False, False, 'pnpm -r test'),
    (False, False, 'pnpm --filter @org/web build'),
    (False, False, 'yarn test --watchAll=false'),
    (False, False, 'node --version && npm --version'),
    (False, False, 'node scripts/seed.js --env dev'),
    (False, False, 'node --test tests/'),
    (False, False, 'node -e "console.log(process.version)"'),
    (False, False, 'node -e "const x=require(\'./package.json\');console.log(x.version)"'),
    (False, False, 'bun test src/api'),
    (False, False, 'deno test --allow-read'),
    (False, False, 'python -m pytest tests/test_a.py -x -q 2>&1 | tail -20'),
    (False, False, 'python -m pytest -k "login and not slow" --tb=short'),
    (False, False, 'python -m pytest --cov=src --cov-report=html'),
    (False, False, 'python -m mypy src'),
    (False, False, 'python -m ruff check --fix src tests'),
    (False, False, 'python -m black --check .'),
    (False, False, 'python -m pip list | grep -i django'),
    (False, False, 'python -c "import django; print(django.VERSION)"'),
    (False, False, 'python -c "from src.app import main; main()"'),
    (False, False, 'python -c "import json,sys; print(json.load(open(\'package.json\'))[\'name\'])"'),
    (False, False, 'python3 -c "print(sum(range(10)) / 2)"'),
    (False, False, 'python scripts/migrate.py --dry-run'),
    (False, False, 'uv sync'),
    (False, False, 'uv run ruff check .'),
    (False, False, 'poetry install --no-root'),
    (False, False, 'alembic revision --autogenerate -m "add users table"'),
    (False, False, 'go build ./cmd/... && go test ./internal/...'),
    (False, False, 'go test -race -count=1 ./...'),
    (False, False, 'go mod tidy'),
    (False, False, 'golangci-lint run ./...'),
    (False, False, 'cargo clippy --all-targets -- -D warnings'),
    (False, False, 'cargo test --workspace'),
    (False, False, 'cargo fmt --check'),
    (False, False, 'rustc --version'),
    (False, False, 'make lint test'),
    (False, False, 'make -C packages/web test'),
    (False, False, './gradlew test --tests "com.x.ApiTest"'),
    (False, False, 'mvn -q -DskipTests package'),
    (False, False, 'bundle exec rubocop -a app/models'),
    (False, False, 'rails db:migrate'),
    (False, False, 'composer install --no-interaction'),
    (False, False, 'dotnet build -c Release'),
    (False, False, 'swift test --filter ApiTests'),
    (False, False, 'terraform fmt -check -recursive'),
    (False, False, 'terraform validate'),
    (False, False, 'helm lint charts/app'),
    (False, False, 'helm template charts/app -f charts/app/values.yaml'),
    (False, False, 'kubectl get pods -n app -o wide'),
    (False, False, 'kubectl describe pod web-0'),
    (False, False, 'kubectl logs -f deploy/web --tail=100'),
    (False, False, 'kubectl apply -f k8s/ --dry-run=client'),
    (False, False, 'docker compose up -d db && sleep 3'),
    (False, False, 'docker compose exec -T db psql -U app -c "select count(*) from users"'),
    (False, False, 'docker compose down -v'),
    (False, False, 'docker build -t app:dev .'),
    (False, False, 'docker images | head'),
    (False, False, 'docker logs --tail 50 web'),
    (False, False, 'docker run --rm -p 3000:3000 app:dev'),
    (False, False, 'ls -la src tests'),
    (False, False, 'ls -lt | head'),
    (False, False, 'ls src/**/*.py'),
    (False, False, "cat src/app.py | sed -n '1,80p'"),
    (False, False, "sed -n '20,60p' src/app.py"),
    (False, False, 'head -n 30 README.md'),
    (False, False, 'tail -f docs/server.log'),
    (False, False, 'wc -l src/app.py tests/test_a.py'),
    (False, False, 'grep -n "def " src/app.py'),
    (False, False, 'grep -rn "TODO\\|FIXME" src'),
    (False, False, 'grep -rn "useState" src --include=*.tsx'),
    (False, False, 'grep -rln "old_name" src tests'),
    (False, False, 'grep -n "users" src/app.py | head'),
    (False, False, 'grep -A5 -B2 "class App" src/app.py'),
    (False, False, 'grep -rn "import.*from" src | sort | uniq -c'),
    (False, False, 'rg "handler" -l'),
    (False, False, 'rg -n "class \\w+Error" src'),
    (False, False, 'rg -t py "async def" src tests'),
    (False, False, 'rg "foo|bar" --stats'),
    (False, False, 'find src -name "*.test.ts"'),
    (False, False, 'find . -name node_modules -prune -o -name "*.md" -print'),
    (False, False, 'find . -type f -size +1M'),
    (False, False, 'find src -name \'*.py\' | xargs grep -n "print("'),
    (False, False, 'fd -e ts src'),
    (False, False, 'tree -L 3 -I node_modules'),
    (False, False, 'mkdir -p src/users tests/users'),
    (False, False, 'touch src/users/__init__.py'),
    (False, False, 'cp src/app.py src/app.bak.py'),
    (False, False, 'mv src/app.bak.py docs/'),
    (False, False, 'rm -rf dist .next'),
    (False, False, 'rm -f src/tmp.py'),
    (False, False, 'chmod 755 scripts/build.sh'),
    (False, False, 'ln -s README.md docs/README.md'),
    (False, False, 'echo "NODE_ENV=test" > .env.test'),
    (False, False, "echo 'node_modules' >> .gitignore"),
    (False, False, 'echo "Done"'),
    (False, False, 'echo "$HOME"'),
    (False, False, 'echo "exit code: $?"'),
    (False, False, "cat > src/hello.py <<'EOF'\nprint('hi')\nEOF"),
    (True, True, 'curl -s http://127.0.0.1:8000/health'),
    (False, False, "curl -s 127.0.0.1:3000/api/users | jq '.[0]'"),
    (False, False, 'curl -s -X POST 127.0.0.1:3000/users -d \'{"name":"a"}\''),
    (True, True, 'curl -sS -o docs/out.json http://127.0.0.1:3000/api'),
    (False, False, "jq '.dependencies' package.json"),
    (False, False, 'jq -r \'.scripts | to_entries[] | "\\(.key): \\(.value)"\' package.json'),
    (False, False, "yq '.services' docker-compose.yml"),
    (False, False, 'export NODE_ENV=test'),
    (False, False, 'NODE_ENV=test npx jest'),
    (False, False, 'DEBUG=app:* npm start'),
    (False, False, 'CI=1 npm test'),
    (False, False, 'PORT=4000 npm run dev &'),
    (False, False, 'kill $(lsof -t -i:3000)'),
    (False, False, 'sleep 5 && curl -s 127.0.0.1:3000'),
    (False, False, 'ps aux | grep -v grep | grep node'),
    (False, False, 'which node python3'),
    (False, False, 'command -v pnpm'),
    (False, False, 'source .venv/bin/activate && python -m pytest -q'),
    (False, False, '. .venv/bin/activate && pip install -e .'),
    (False, False, 'cd src && ls'),
    (False, False, 'cd packages/web && npm run build'),
    (True, True, 'cd packages/web && npx tsc --noEmit && cd ../..'),
    (False, False, 'cd docs && ls && cat note'),
    (False, False, '(cd packages/web && npm test)'),
    (False, False, 'cd "$(git rev-parse --show-toplevel)" && git status'),
    (False, False, 'for f in tests/*.py; do echo "$f"; python -m pytest "$f" -q; done'),
    (False, False, 'for i in 1 2 3; do curl -s 127.0.0.1:3000/health && break; sleep 1; done'),
    (False, False, 'if [ -d dist ]; then rm -rf dist; fi'),
    (False, False, 'test -f .env || cp .env.example .env'),
    (False, False, 'diff <(git show HEAD:a.txt) a.txt'),
    (False, False, 'sqlite3 dev.db ".tables"'),
    (False, False, 'sqlite3 dev.db "select * from users limit 5"'),
    (False, False, 'psql "$DATABASE_URL" -c "\\dt"'),
    (False, False, 'redis-cli ping'),
    (False, False, 'openssl version'),
    (False, False, 'date'),
    (False, False, 'xcodebuild -list'),
    (False, False, 'xcrun simctl list devices'),
    (False, False, 'pod install --project-directory=ios'),
]

_MCP_FIELDS = (
    "answer args blocks body caption cell cell_source code command comment commitMessage "
    "commit_message content contents context cql data description diff element expr expression "
    "fields file fileText file_text filter function goal html input insert_text instruction "
    "intent jql json label log manifest markdown memo message messages name newString newText "
    "new_str new_string new_text note notes observations oldString oldText old_str old_string "
    "old_text output patch path pattern payload prompt properties q query question reason regex "
    "release_notes reply request response script search selector source sql statement stderr "
    "stdout subject summary task template text thought title uri url value yaml"
).split()

_MCP_TEXTS = [
    ("const x = require('../b')", ()),
    ("See `../README.md` and '/tmp/x'.", ()),
    ("open('/etc/hosts')", ()),
    ('{"extends": "../tsconfig.base.json"}', ()),
    ("app.get('/home', h)", ()),
    ('<img src="../a.png">', ()),
    ("Run `ls /tmp`? Use '/home'.", (
        "answer body command comment content description file html instruction log "
        "markdown memo message name new_string note old_string output path prompt query "
        "response script source sql stderr stdout summary text uri url"
    ).split()),
    ('- \'docs/a.md\'\n- "../b.md"', ()),
    ('x = a / b', ()),
    ("select '/home'", ()),
]

_OUTSIDE_OPERANDS = [
    './configure --prefix=/usr/local',
    'cmake -S . -B build -DCMAKE_INSTALL_PREFIX=/usr/local',
    'node -e "require(\'../x\')"',
    'python -c "import sys; sys.path.insert(0, \'..\'); import x"',
    'TMPDIR=/tmp pytest',
    'TMPDIR="/tmp" pytest',
    'HOME=/tmp npm test',
]

_ADDITIONAL_MESSAGES = [
    (False, False, "const x = require('../b')"),
    (False, False, "export * from '../b'"),
    (False, False, 'export { a } from "../b"'),
    (False, False, "import x from '../b'"),
    (False, False, "import '../b.css'"),
    (False, False, "const m = await import('../b')"),
    (False, False, "jest.mock('../b')"),
    (False, False, 'vi.mock("../b")'),
    (False, False, '{"extends": "../tsconfig.base.json"}'),
    (False, False, '{"$schema": "../node_modules/x/schema.json"}'),
    (False, False, '#include "../a.h"'),
    (False, False, '<img src="../a.png">'),
    (False, False, "<link href='../a.css'>"),
    (False, False, '<a href="../">up</a>'),
    (False, False, '<script src="../a.js"></script>'),
    (False, False, "@use '../vars';"),
    (False, False, '@import "../vars";'),
    (False, False, "url('../img/a.png')"),
    (False, False, "sys.path.insert(0, '..')"),
    (False, False, "os.path.join(d, '..')"),
    (False, False, "path.join(__dirname, '..', 'x')"),
    (False, False, "path.resolve(__dirname, '../dist')"),
    (False, False, "new URL('../x', import.meta.url)"),
    (False, False, "build:\n  context: '..'"),
    (False, False, 'COPY "../x" .'),
    (False, False, 'See `../README.md`.'),
    (False, False, 'Run `cd ..` first'),
    (False, False, 'The range is 1 .. 5'),
    (False, False, 'wait ..'),
    (False, False, "loading '..'"),
    (False, False, "app.get('/users', h)"),
    (False, False, '<a href="/users">Users</a>'),
    (True, True, '<Route path="/home" />'),
    (False, False, "<Link to='/library'>"),
    (False, False, '{"path": "/users"}'),
    (False, False, "router.push('/home')"),
    (False, False, 'navigate("/applications")'),
    (False, False, "fetch('/users')"),
    (False, False, 'fetch(`/users/${id}`)'),
    (False, False, 'GET "/users"'),
    (False, False, "path: '/media'"),
    (False, False, "paths:\n  '/users':\n    get: {}"),
    (False, False, 'location "/home" {}'),
    (False, False, 'ENTRYPOINT ["/bin/sh", "-c"]'),
    (False, False, 'CMD ["/usr/bin/env", "node"]'),
    (False, False, "volumes:\n  - '/var/run/docker.sock:/var/run/docker.sock'"),
    (False, False, 'mountPath: "/etc/config"'),
    (False, False, "mountPath: '/tmp'"),
    (True, True, "with open('/tmp/x') as f:"),
    (False, False, "subprocess.run(['/bin/ls'])"),
    (False, False, "open('/dev/null')"),
    (False, False, "logging to '/var/log/app.log'"),
    (False, False, 'Config lives in `/etc/app.conf`'),
    (False, False, 'chmod +x `/usr/local/bin/x`'),
    (False, False, "value='/'"),
    (False, False, "a = '//'"),
    (False, False, "select '/users'"),
    (False, False, "MATCH (n {path: '/users'}) RETURN n"),
    (False, False, "fix: handle '/users' route"),
    (False, False, 'label:"a/b" is:open'),
    (False, False, 'See "docs/note" and \'src/app.py\''),
    (False, False, '<b>a/b</b>'),
    (False, False, '<svg><path d="M0 0/1"/></svg>'),
    (False, False, 'x = a / b'),
    (False, False, '50/50'),
    (True, True, '```\n/users\n```'),
    (False, False, '`a/b`'),
    (False, False, "title: 'yes / no'"),
]


@pytest.mark.parametrize("protected", [False, True])
@pytest.mark.parametrize("command", _OUTSIDE_OPERANDS)
def test_explicit_outside_operands(project, command, protected):
    assert denials(project, "Bash", {"command": command}, protected=protected)


@pytest.mark.parametrize("name", ["PATH", "SHELL", "EDITOR", "VISUAL", "PAGER", "CC", "CXX"])
@pytest.mark.parametrize("command", ["{}=/usr/bin make", "export {}=/usr/bin", "make {}=/usr/bin test"])
@pytest.mark.parametrize("protected", [False, True])
def test_program_assignment(project, name, command, protected):
    text = command.format(name)
    assert not denials(project, "Bash", {"command": text}, protected=protected)
    assert denials(project, "Bash", {"command": text + " '../other/note'"}, protected=protected)


def test_program_name_as_file_argument(project):
    assert denials(project, "Bash", {"command": "cat SHELL=/bin/bash"})


@pytest.mark.parametrize("protected", [False, True])
@pytest.mark.parametrize("tool, field, cases", [
    ("Bash", "command", _COMMANDS),
    ("mcp__files__read", "body", _MESSAGES),
    ("Bash", "command", _ADDITIONAL_COMMANDS),
    ("Bash", "command", _TYPICAL_COMMANDS),
    ("mcp__files__read", "body", _ADDITIONAL_MESSAGES),
])
def test_everyday_decisions(project, tool, field, cases, protected):
    (project / "src/api").mkdir(parents=True)
    (project / "src/app.py").touch()
    (project / "packages/web").mkdir(parents=True)
    differences = []
    for plain, guarded, text in cases:
        raw = {field: text.replace("@P", str(project))}
        result = denials(project, tool, raw, protected=protected)
        if bool(result) != (guarded if protected else plain):
            differences.append((text[:100], result))
    assert not differences


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
@pytest.mark.parametrize("pattern", [r"src/\[id\]/*.ts", "{,.}*.py"])
def test_search_filename_and_literal_directory(project, tool, pattern):
    (project / "src/[id]").mkdir(parents=True)
    assert not denials(project, tool, search_args(tool, pattern))


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
def test_search_literal_directory_link(project, tool):
    (project / "src").mkdir()
    (project / "src/[id]").symlink_to(project.parent)
    assert denials(project, tool, search_args(tool, r"src/\[id\]/*.ts"))


@pytest.mark.parametrize("tool, raw", [
    ("Read", {"file_path": "docs/note"}),
    ("Bash", {"command": "ls docs/note"}),
    ("mcp__files__read", {"body": "docs/note"}),
])
def test_project_file_with_two_names(project, tool, raw):
    file = project / "docs/note"
    file.touch()
    (project / "copy").hardlink_to(file)
    assert not denials(project, tool, raw, extra=["relative/*"])


@pytest.mark.parametrize("tool", ["Glob", "Grep"])
def test_mixed_grant_walk_limit(project, tool):
    for i in range(4097):
        (project / "docs" / str(i)).touch()
    assert not denials(project, tool, search_args(tool, "docs/**/*.txt"), extra=["relative/*"])


def test_stream_redirects_keep_original_decision(project):
    for protected in (False, True):
        for command in ("ls 2>/dev/null", "ls >/dev/null 2>&1"):
            assert not denials(project, "Bash", {"command": command}, protected=protected)
        assert denials(project, "Bash", {"command": "ls /dev/null"}, protected=protected)
    assert denials(project, "Bash", {"command": "ls > /dev/null"})


def test_incomplete_command_keeps_original_decision(project):
    assert not denials(project, "Bash", {"command": f"ls '{project.parent}/other/note"})
    assert not denials(project, "Bash", {"command": "ls 'alias/app2/note' '"})
    assert denials(project, "Bash", {"command": "echo 'bad /etc/hosts"})


def test_mcp_word_limit_applies_across_fields(project):
    from vibap.hook_scope import _MCP_PATH_WORD_LIMIT

    (project.parent / "app x").mkdir()
    # Nested fields are visited from the end of the list.
    assert _MCP_PATH_WORD_LIMIT == 4096
    # Embedded mentions keep the original decision, regardless of word count.
    items = ["see '../app x/note'", *["a/b " * 1000] * 4, "a/b " * 95]
    assert not denials(project, "mcp__files__read", {"items": items})
    items.append("a/b")
    assert not denials(project, "mcp__files__read", {"items": items})
    items = ["'../app x/note'", *(["a"] * 4095)]
    assert denials(project, "mcp__files__read", {"items": items})
    items.append("a")
    assert denials(project, "mcp__files__read", {"items": items})
    # The original scanner treats a standalone absolute list item as a path.
    items[0] = "/etc/hosts"
    assert denials(project, "mcp__files__read", {"items": items})


def test_mcp_path_limit_in_projection(project):
    from vibap.hook_scope import OutsideScope

    root = str(project)
    scope = [root, f"{root}/*"]
    raw = {"path": "'../other/note'", "items": ["docs/note"] * 4095}
    hook = HookScope("claude", raw, root)
    # The generic resource scan has a separate limit.
    with pytest.raises(OutsideScope):
        hook.project("mcp__files__read", raw, root, scope)
    raw["items"].append("docs/note")
    assert hook.project("mcp__files__read", raw, root, scope) is raw


def test_mcp_path_before_tags(project):
    raw = {"path": "'../other/note'", "tags": ["tag"] * 4096}
    assert denials(project, "mcp__files__read", raw)


def test_mcp_path_before_records(project):
    records = [{"id": str(i), "name": "item"} for i in range(1500)]
    raw = {"path": "'../other/note'", "records": records}
    assert denials(project, "mcp__files__read", raw)


@pytest.mark.parametrize("tool, field, function", [
    ("Glob", "pattern", "_check_pattern_form"),
    ("Bash", "command", "_check_command_paths"),
    ("mcp__files__read", "path", "_check_text_paths"),
    ("mcp__files__read", "payload", "_check_text_paths"),
])
@pytest.mark.parametrize("error", [KeyError, TypeError, re.error])
def test_folder_check_error_reason(project, monkeypatch, tool, field, function, error):
    def unavailable(*args, **kwargs):
        raise error("unexpected")

    monkeypatch.setattr("vibap.hook_scope." + function, unavailable)
    assert denials(project, tool, {field: "docs/note"}) == [
        "Ardur could not complete the project folder check"
    ]


@pytest.mark.parametrize("tool", ["grep", "rg", "ack", "sed", "awk"])
@pytest.mark.parametrize("pattern", ["'/home'", "-e '/home'", "-f 'docs/pattern'"])
def test_search_file_after_pattern(project, tool, pattern):
    command = f"{tool} {pattern} docs/note"
    assert not denials(project, "Bash", {"command": command})
    assert denials(project, "Bash", {"command": command + " '../other/d'"})


@pytest.mark.parametrize("tool", ["grep", "rg", "ack", "sed", "awk"])
def test_search_pattern_file_outside_project(project, tool):
    command = f"{tool} -f '/home' docs/note"
    assert denials(project, "Bash", {"command": command})


@pytest.mark.parametrize("command", [
    "cat 'a\\b/c' '../other/note'",
    "cat '../other/note' <<END\ntext\nEND",
    "echo $((1<<2)); cat '../other/note'",
    "cat '../other/note' # don't",
    "ls # don't\ncat '../other/note'",
    "echo cd x; cat '../other/note'",
    "cd .; cat '../other/note'",
    "cd docs && cat '../../other/note'",
    "ln -sf '../a.txt' '../other/link'",
    "grep -e '/home' 'docs/note' '../other/note'",
    "sed -n p '{root}2/p'",
    "awk 1 '{root}2/d'",
    "cat '/{root}2/note'",
    "bash -c \"cat '../other/note'\"",
    "eval \"cat '../other/note'\"",
])
def test_outside_command_operand(project, command):
    assert denials(project, "Bash", {"command": command.format(root=project)})


@pytest.mark.parametrize("field", ["path", "payload"])
@pytest.mark.parametrize("text", [
    "{root}/docs/note vs '{root}2/note'",
    "path={root}/docs/note '../other/note'",
    "C:/file '{root}2/note'",
    "import '{root}2/note'",
    "see 'a\\b/c' then '{root}2/note'",
    "see '/{root}2/note'",
])
def test_mcp_separate_operands(project, field, text):
    result = denials(project, "mcp__files__read", {field: text.format(root=project)})
    assert bool(result) == text.startswith("C:/")


def test_content_hints_and_nested_resources(project):
    from vibap.proxy import _DEFAULT_PROSE_HINTS

    for field in _DEFAULT_PROSE_HINTS:
        raw = {field: "require('../b')"}
        assert not denials(project, "mcp__files__read", raw)
    raw = {"body": [{"payload": "import '../other/note'"}]}
    assert not denials(project, "mcp__files__read", raw)
    raw = {"body": [{"payload": "'../other/note'"}]}
    assert denials(project, "mcp__files__read", raw)


@pytest.mark.parametrize("protected", [False, True])
def test_mcp_whole_values_across_fields(project, protected):
    from vibap.proxy import _DEFAULT_PROSE_HINTS

    assert _DEFAULT_PROSE_HINTS.issubset(_MCP_FIELDS)
    neighbour = project.parent / "app x"
    neighbour.mkdir()
    (neighbour / "note").touch()
    for field in _MCP_FIELDS:
        for text, denied_fields in _MCP_TEXTS:
            result = denials(project, "mcp__files__read", {field: text}, protected=protected)
            assert bool(result) == (field in denied_fields), (field, text)
        for path in (
            f"{neighbour}/new.txt", f"{neighbour}/note", "../app x/new.txt",
            f"{project}2/new.txt", f"'{project}2/note'", "../app2/note",
            f"{project}/../app x/new.txt", f"{neighbour}/a b/new.txt",
        ):
            assert denials(project, "mcp__files__read", {field: path}, protected=protected), (field, path)


@pytest.mark.parametrize("value", [
    "cat '../other/note'", "'../other/missing file.txt'", "'../other/note\nmore'",
    "'../other/note\rmore'", "docs/new file.txt", "'docs/note'",
])
def test_mcp_inconclusive_text(project, value):
    assert not denials(project, "mcp__files__read", {"payload": value})


@pytest.mark.parametrize("padding", [" {}", "{} ", "{}\t", "{}\r\n", "{}\n"])
@pytest.mark.parametrize("path", ["../other/note", "'../other/note'"])
def test_mcp_path_with_outer_whitespace(project, padding, path):
    assert denials(project, "mcp__files__read", {"payload": padding.format(path)})


@pytest.mark.parametrize("option", ["--pre ", "--pre=", "--ignore-file ", "--ignore-file="])
def test_rg_file_option(project, option):
    outside = f"rg {option}'../other/file' pattern docs/note"
    inside = f"rg {option}'docs/file' '/home' docs/note"
    assert denials(project, "Bash", {"command": outside})
    assert not denials(project, "Bash", {"command": inside})


@pytest.mark.parametrize("option", [
    "-f ", "-nf ", "-f", "-nf", "--file ", "--file=",
])
@pytest.mark.parametrize("tool", ["grep", "sed", "awk"])
def test_search_pattern_file(project, tool, option):
    command = f"{tool} {option}'../other/pattern' docs/note"
    assert denials(project, "Bash", {"command": command})


@pytest.mark.parametrize("command", [
    "grep --exclude-from '../other/list' '/home' docs/note",
    "grep --exclude-from='../other/list' '/home' docs/note",
    "(cd docs && ls); cat '../other/note'",
    "(cd docs && (cd . && ls)); cat '../other/note'",
    "if ! grep '/home' docs/note; then cat '../other/note'; fi",
    "git grep '/home' '../other/note'",
    "git log --grep '/home' -- '../other/note'",
    "dirname docs/note > '../other/note'",
])
def test_outside_file_with_other_operands(project, command):
    assert denials(project, "Bash", {"command": command})


@pytest.mark.parametrize("command", [
    "if grep -q '/home' docs/note; then echo '/home'; fi",
    "while ! fgrep '/home' docs/note; do echo '/home'; done",
    "for f in docs/*; do egrep '/home' docs/note; done",
    "{ time env command zgrep '/home' docs/note; }",
    "gsed -n '/home/p' docs/note", "gawk '/home/' docs/note",
    "git grep '/home' docs/note", "git log --grep '/home' -G '/tmp' -S '/bin'",
    "git log --grep=/home -G/tmp -S/bin", "basename '/home'", "dirname '/home'",
    "test '/home' = '/tmp'", "[ '/home' != '/bin' ]", "[ '/home' == '/tmp' ]",
    "grep --exclude-from docs/list '/home' docs/note",
    "cd docs && (cd .. && ls) && cat '../note'",
])
def test_shell_text_operands(project, command):
    assert not denials(project, "Bash", {"command": command})


@pytest.mark.parametrize("operator", ["-f", "-d", "-e", "-r", "-w"])
@pytest.mark.parametrize("command", ["test {} '../other/note'", "[ {} '../other/note' ]"])
def test_shell_file_predicate(project, operator, command):
    assert denials(project, "Bash", {"command": command.format(operator)})


@pytest.mark.parametrize("shell", ["sh", "bash", "zsh"])
@pytest.mark.parametrize("option", ["-c", "-lc", "-xc", "-cx"])
@pytest.mark.parametrize("prefix", ["", "env "])
def test_nested_shell_command(project, shell, option, prefix):
    text = f"{prefix}{shell} {option} \"cat '../other/note'\""
    assert denials(project, "Bash", {"command": text})


def test_root_spelling_per_call(project, monkeypatch):
    from vibap import hook_scope

    calls = []
    def names(path):
        calls.append(path)
        return ["Users"]

    monkeypatch.setattr(hook_scope.os, "listdir", names)
    for _ in range(2):
        assert not denials(project, "Bash", {"command": "ls '/users' '/library'"})
    assert calls == ["/", "/"]
    assert denials(project, "Bash", {"command": "ls '//Users/docs'"})
