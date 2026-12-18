"""Classify visible shell syntax without running it or expanding shell code."""

from __future__ import annotations

import os
import re
import shlex
import stat
from pathlib import Path

from .hook_protect import CHANGE, DELETE, PUBLISH, READ, SEND, Block, Rules, _prefix

_REDIRECT = {">", ">>", "<", ">|", "&>", "&>>", ">&"}
_SEPARATE = {";", "&&", "||", "|", "&", "|&", "(", ")"}
_PUNCT = ";&|<>()"
_OPERATORS = re.compile(r"&>>|&>|>>|>\||>&|&&|\|\||\|&|[;&|<>()]")

_DELETE = {"rm", "rmdir", "unlink", "shred", "truncate"}
_NETWORK = {
    "curl",
    "wget",
    "ssh",
    "scp",
    "sftp",
    "nc",
    "ncat",
    "socat",
    "telnet",
    "ftp",
}
_PUBLISH = {
    ("npm", "publish"),
    ("pnpm", "publish"),
    ("yarn", "publish"),
    ("cargo", "publish"),
    ("twine", "upload"),
    ("poetry", "publish"),
    ("gem", "push"),
    ("docker", "push"),
    ("gh", "release", "create"),
    ("gh", "release", "upload"),
    ("gh", "pr", "merge"),
}
_PRINT = {"echo", "printf", "pwd", "ls"}
_READ = {
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "rg",
    "ag",
    "ack",
    "base64",
    "xxd",
    "od",
    "strings",
    "which",
    "type",
    "wc",
    "sort",
    "uniq",
    "cut",
    "paste",
    "diff",
    "cmp",
    "file",
    "stat",
    "du",
    "df",
    "date",
}
_LINTERS = {
    "eslint",
    "mypy",
    "flake8",
    "pyright",
    "pylint",
    "shellcheck",
    "tslint",
    "clippy",
}
_RUNNERS = {
    *_LINTERS,
    "pytest",
    "ruff",
    "tsc",
    "black",
    "vitest",
    "jest",
    "gofmt",
    "prettier",
    "rustfmt",
    "clang-format",
}
_RUN = {
    "npm": {"test", "t"},
    "yarn": {"test"},
    "pnpm": {"test"},
    "go": {"build", "test", "vet"},
    "golangci-lint": {"run"},
    "cargo": {"test", "build", "check", "clippy", "fmt"},
    "git": {"status", "diff", "log", "show"},
}


def _redirects(rules: Rules, tokens: list[str]) -> list[str]:
    words = []
    stream = iter(tokens)
    for word in stream:
        if re.fullmatch(r"[;&|<>()]+", word):
            if word not in _REDIRECT:
                rules.ask()
                continue
            target = next(stream)
            if word != "<" and target.startswith("!"):
                rules.ask()
                target = target[1:] or next(stream)
            if target in _REDIRECT or target in _SEPARATE:
                rules.ask()
            if word == ">&" and target.isdigit():
                continue
            if target == "/dev/null" or (
                word != "<" and target in {"/dev/stdout", "/dev/stderr"}
            ):
                continue
            rules.check(target, READ if word == "<" else CHANGE)
        else:
            words.append(word)
    return words


def _copy(rules: Rules, cmd: str, args: list[str], files: list[str]) -> None:
    directory = None
    flags = {"cp": "rRpav", "mv": "nv", "install": "v", "ln": "sv"}[cmd]
    symbolic = recursive = False
    stream = iter(args)
    for arg in stream:
        if arg == "--":
            break
        if arg in ("-t", "--target-directory"):
            directory = next(stream)
        elif arg.startswith("--target-directory="):
            directory = arg.split("=", 1)[1]
        elif arg.startswith("-t") and len(arg) > 2:
            directory = arg[2:]
        elif cmd == "install" and arg.startswith("-m"):
            mode = arg[2:] or next(stream)
            if not re.fullmatch(r"[0-7]{3,4}", mode):
                rules.ask()
            if arg == "-m":
                files.remove(mode)
        elif re.fullmatch(f"-[{flags}]+", arg):
            symbolic |= cmd == "ln" and "s" in arg
            recursive |= cmd == "cp" and bool(set(arg) & set("rRa"))
        elif arg.startswith("-"):
            rules.ask()
    if directory:
        if directory in files:
            files.remove(directory)
    else:
        directory = files.pop()
    dest = rules.check(directory, CHANGE)
    if any(word != word.strip() for word in args):
        rules.ask()
    if not files or (len(files) > 1 and not dest.is_dir()):
        rules.ask()
    if cmd == "mv" and DELETE in rules.lines:
        rules.ask(f"{DELETE} — move removes the source name")
    for source in files:
        target = dest / Path(source).name if dest.is_dir() else dest
        if dest.is_dir():
            rules.check(str(target), CHANGE)
        if symbolic:
            # Relative link contents are resolved from the link's parent.
            source = str(target.parent / source)
        base = rules.tree(source, READ)
        if cmd in {"mv", "ln"}:
            rules.tree(source, CHANGE)
        if recursive or base.is_dir():
            rules.tree(str(target), CHANGE)
            # A directory merge may also write directly into the destination.
            if source.endswith(("/", "/.")) or source == ".":
                rules.tree(directory, CHANGE)


def _find(rules: Rules, args: list[str]) -> None:
    """Only recognize positive, read-only predicates with known arity."""
    stop = next((i for i, arg in enumerate(args) if arg.startswith("-")), len(args))
    for path in args[:stop] or ["."]:
        rules.tree(path, READ)
    stream = iter(args[stop:])
    for arg in stream:
        if arg in {"-name", "-iname", "-type", "-size", "-maxdepth", "-mindepth"}:
            next(stream)
        elif arg == "-newer":
            rules.check(next(stream), READ)
        elif arg not in {"-print", "-print0", "-a", "-o", "-empty"}:
            rules.ask()
            return


# Recognize a small output-only grammar. Anything else still goes through
# the output checks, including scripts given via options or script files.
_SED_PRINT = re.compile(
    r"(?:\d+(?:,\d+)?|/[^/\\\n]+/)?(?:p|s/[^/\\\n]*/[^/\\\n]*/[gip0-9]*)"
)
_AWK_PRINT = re.compile(
    r'(?:BEGIN|END)?\s*\{\s*print(?:\s+(?:\$\d+|"[^"\\>|]*"|\d+)'
    r'(?:\s*,\s*(?:\$\d+|"[^"\\>|]*"|\d+))*)?\s*;?\s*\}'
)


def _print_only(rules: Rules, cmd: str, args: list[str]) -> bool:
    if cmd == "sed" and args[:1] == ["-n"]:
        args = args[1:]
    if cmd == "sed" and args[:1] == ["-e"]:
        args = args[1:]
    if not args or not (_SED_PRINT if cmd == "sed" else _AWK_PRINT).fullmatch(args[0]):
        return False
    for path in args[1:]:
        if path.startswith("-") and path != "-":
            return False
        rules.check(path, READ)
    return True


_COMPRESSION = {"gzip": ".gz", "gunzip": ".gz", "bzip2": ".bz2", "xz": ".xz"}


def _compression(rules: Rules, cmd: str, options: list[str], files: list[str]) -> None:
    # Only infer derived names for ordinary flags. Suffixes, stored names
    # and implementation-specific options require review.
    flags = set()
    for arg in options:
        if arg in {"--stdout", "--to-stdout", "--test", "--list"}:
            flags.add("c")
        elif arg == "--decompress":
            flags.add("d")
        elif arg == "--keep":
            flags.add("k")
        elif re.fullmatch(r"-[1-9cdfkltqv]+", arg):
            flags.update(arg[1:])
        else:
            return
    suffix = _COMPRESSION[cmd]
    for source in files:
        if source in {"-", "/dev/stdin"}:
            continue
        rules.check(source, READ)
        if flags & {"c", "l", "t"}:
            continue
        if "k" not in flags:
            rules.check(source, CHANGE)
            rules.forbid(DELETE)
        if cmd == "gunzip" or "d" in flags:
            if source.endswith(suffix):
                rules.check(source.removesuffix(suffix), CHANGE)
        else:
            rules.check(source + suffix, CHANGE)


def _archive(rules: Rules, cmd: str, args: list[str]) -> None:
    # An archive can select additional files that aren't in the command.
    if cmd == "unzip":
        stream = iter(args)
        archive = None
        for arg in stream:
            if arg.startswith("-d"):
                rules.check(arg[2:] or next(stream), CHANGE)
            elif archive is None and not arg.startswith("-"):
                archive = rules.check(arg, READ)
        return
    if args and re.fullmatch(r"[a-zA-Z]*f", args[0]):
        args = ["-" + args[0], *args[1:]]
    extract = any(
        a in {"--extract", "--get"} or re.match(r"^-[^-f]*x", a) for a in args
    )
    write = any(
        a in {"--create", "--append", "--update", "--delete", "--concatenate"}
        or re.match(r"^-[^-f]*[cruA]", a)
        for a in args
    )
    stream = iter(args)
    for arg in stream:
        if match := re.fullmatch(r"(?:-[^-f]*f|--file=?)(.*)", arg):
            archive = match[1] or next(stream)
            if archive != "-":
                rules.check(archive, CHANGE if write else READ)
        elif match := re.fullmatch(r"(?:-C|--directory=?)(.*)", arg):
            rules.check(match[1] or next(stream), CHANGE if extract else READ)
        elif not arg.startswith("-"):
            rules.check(arg, CHANGE if extract else READ)


def _review_outputs(
    rules: Rules, cmd: str, args: list[str], files: list[str], stop: int
) -> None:
    """Keep mandatory review, but deny visible protected writes first."""
    rules.ask()
    options = [a for a in args[:stop] if a.startswith("-") and a != "-"]
    if cmd in _COMPRESSION:
        _compression(rules, cmd, options, files)
    elif cmd in {"tar", "unzip"}:
        _archive(rules, cmd, args)
    elif cmd in {"comm", "join"}:
        # join -o selects fields, not a destination.
        for path in files[-2:]:
            if path != "-":
                rules.check(path, READ)
    elif cmd == "split":
        if len(files) >= 2:
            rules.check(files[-1], CHANGE)
    elif cmd in {"iconv", "csplit"}:
        short, long = ("-o", "--output") if cmd == "iconv" else ("-f", "--prefix")
        for i, arg in enumerate(args[:stop]):
            if arg.startswith(short):
                rules.check(arg[2:] or args[i + 1], CHANGE)
            elif arg.partition("=")[0] == long:
                rules.check(arg.partition("=")[2] or args[i + 1], CHANGE)
    elif cmd == "sed":
        if any(re.match(r"^-[a-zA-Z]*i|^--in-place", a) for a in options):
            for path in files:
                rules.check(path, CHANGE)
        for arg in args:
            # Standalone w, addressed w and the w flag on a substitution.
            for path in re.findall(r"(?:^|-e|[;\s/0-9])w\s+([^;\n]+)", arg):
                rules.check(path, CHANGE)
    elif cmd == "awk":
        for arg in args:
            for target in re.findall(r'>>?\s*"([^"\\]+)"', arg):
                rules.check(target, CHANGE)


def _git_subcommand(args: list[str]) -> str:
    """Skip global flags and their values, never branch names or pathspecs."""
    stream = iter(args)
    for arg in stream:
        if arg in {
            "-C",
            "-c",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--config-env",
            "--super-prefix",
            "--attr-source",
        }:
            next(stream, None)
        elif not arg.startswith("-"):
            return arg
    return ""


def _global_rules(rules: Rules, cmd: str, args: list[str], verbs: list[str]) -> None:
    if (
        cmd in _DELETE
        or (
            cmd == "find"
            and (
                "-delete" in args
                or any(
                    arg in {"-exec", "-execdir", "-ok", "-okdir"}
                    and os.path.basename(args[i + 1]) in _DELETE
                    for i, arg in enumerate(args[:-1])
                )
            )
        )
        or (cmd == "git" and any(a in {"rm", "clean"} for a in verbs))
    ):
        rules.forbid(DELETE)
    if (
        cmd in _NETWORK
        or (cmd == "rsync" and any(":" in a for a in args))
        or (
            cmd
            in {
                "aws",
                "gsutil",
                "rclone",
                "az",
                "http",
                "httpie",
                "git",
                "gh",
                "docker",
                "npm",
                "pnpm",
                "yarn",
                "twine",
                "poetry",
                "cargo",
                "gem",
            }
            and any("://" in a for a in args)
        )
    ):
        rules.forbid(SEND)
    if cmd == "git" and "push" in verbs:
        rules.forbid(PUBLISH)
        rules.forbid(SEND)
    for tool, *parts in _PUBLISH:
        if cmd == tool and any(
            verbs[i : i + len(parts)] == parts for i in range(len(verbs))
        ):
            rules.forbid(PUBLISH)


def _grep(rules: Rules, cmd: str, args: list[str]) -> list[str]:
    recursive = cmd != "grep"
    explicit = False
    operands = []
    stream = iter(args)
    for arg in stream:
        if arg == "--":
            operands.extend(stream)
            break
        if not arg.startswith("-") or arg == "-":
            operands.append(arg)
            continue
        if arg.startswith("--"):
            flag, eq, value = arg.partition("=")
            if flag in {"--recursive", "--dereference-recursive"}:
                recursive = True
            elif flag == "--files":
                explicit = True
            elif flag in {"--file", "--ignore-file", "--regexp", "--directories"}:
                if not eq:
                    value = next(stream)
                if flag in {"--file", "--ignore-file"}:
                    rules.check(value, READ)
                if flag == "--directories":
                    recursive |= value == "recurse"
                explicit |= flag in {"--file", "--regexp"}
            elif flag not in {
                "--line-number",
                "--fixed-strings",
                "--ignore-case",
                "--hidden",
            }:
                rules.ask()
            continue
        for i, letter in enumerate(arg[1:], 2):
            if letter in "rR":
                recursive = True
                if cmd != "grep":
                    rules.ask()
            elif letter in "efd":
                value = arg[i:] or next(stream)
                if letter == "f":
                    rules.check(value, READ)
                if letter == "d":
                    recursive |= value == "recurse"
                else:
                    explicit = True
                if cmd in {"ack", "ag"} or (letter == "d" and cmd != "grep"):
                    rules.ask()
                break
            elif letter not in "iInhHlsvFwoxEq":
                rules.ask()
    paths = operands if explicit else operands[1:]
    if not paths and recursive:
        if cmd != "rg":
            rules.check(".", READ, search=True, implicit_tree=True)
        return ["."]
    return paths


def _positional_filter(rules: Rules, cmd: str, args: list[str]) -> None:
    """uniq and xxd take [input [output]], including a stdin placeholder."""
    operands = []
    stream = iter(args)
    for arg in stream:
        if arg == "--":
            operands.extend(stream)
            break
        if arg == "-" or not arg.startswith("-"):
            operands.append(arg)
            continue
        if cmd == "xxd" and operands:
            # xxd stops parsing switches at its input.
            operands.append(arg)
            continue
        if cmd == "uniq":
            if re.fullmatch(r"-[cdiuzD]+|--(count|repeated|unique|ignore-case)", arg):
                continue
            numeric = re.fullmatch(
                r"-[fsw](\d*)|--(?:skip-fields|skip-chars|check-chars)(?:=(\d+))?", arg
            )
        else:
            if arg in {"-r", "-revert", "-p", "-ps", "-i", "-a", "-b", "-e", "-u"}:
                continue
            # -o is an offset here, unlike sort -o.
            numeric = re.fullmatch(r"-[cglos]([+-]?(?:0x[\da-fA-F]+|\d+))?", arg)
        if numeric:
            if not any(numeric.groups()) and not re.fullmatch(
                r"[+-]?(?:0x[\da-fA-F]+|\d+)", next(stream, "")
            ):
                rules.ask()
        else:
            rules.ask()
    if len(operands) > 2:
        rules.ask()
    for output in operands[1:]:
        rules.check(output, CHANGE)
    if operands and operands[0] not in {"-", "/dev/stdin"}:
        rules.check(operands[0], READ)


_OUTPUT_FLAGS = {
    "--output",
    "--log-file",
    "--LOG-FILE",
    "--output-directory",
    "--temporary-directory",
}


def _without_counts(args: list[str]) -> list[str]:
    """Strip only recognizable head/tail counts before the first operand."""
    remaining = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--" or arg == "-" or not arg.startswith("-"):
            break
        if arg in {"-n", "-c", "--lines", "--bytes"} and i + 1 < len(args):
            if re.fullmatch(r"[+-]?[0-9]+", args[i + 1]):
                i += 2
                continue
        if not re.fullmatch(r"(?:-[nc]|--(?:lines|bytes)=)[+-]?[0-9]+", arg):
            remaining.append(arg)
        i += 1
    return remaining + args[i:]


def _read(rules: Rules, cmd: str, args: list[str], files: list[str], stop: int) -> None:
    if cmd in {"uniq", "xxd"}:
        _positional_filter(rules, cmd, args)
        return
    grep = cmd in {"grep", "rg", "ag", "ack"}
    if grep:
        files = _grep(rules, cmd, args)
    else:
        separate_output = False
        for i, arg in enumerate(args[:stop]):
            flag, equals, value = arg.partition("=")
            if len(arg) == 3 and (cmd, arg[:2]) in {
                ("cut", "-d"),
                ("sort", "-t"),
                ("paste", "-d"),
            }:
                continue
            if flag in _OUTPUT_FLAGS:
                rules.check(value if equals else args[i + 1], CHANGE)
                if cmd == "base64" and flag == "--output" and not equals:
                    separate_output = True
            elif cmd == "base64" and (io := re.match(r"^-[dD]*([io])(.*)", arg)):
                target = io[2] or args[i + 1]
                if io[1] == "o" and not io[2]:
                    separate_output = True
                if target.startswith("="):
                    rules.ask()
                    target = target[1:]
                rules.check(target, READ if io[1] == "i" else CHANGE)
            elif cmd == "sort" and (output := re.match(r"^-[^-oT]*[oT](.*)", arg)):
                rules.check(output[1] or args[i + 1], CHANGE)
            elif cmd == "less" and (output := re.match(r"^-[^-oO]*[oO](.*)", arg)):
                rules.check(output[1] or args[i + 1], CHANGE)
            elif cmd == "less" and arg.startswith("+"):
                rules.ask()
            elif flag in {
                "--files0-from",
                "--files-from",
                "--file",
                "--input",
                "--reference",
                "--from-file",
                "--to-file",
                "--magic-file",
            }:
                rules.check(value if equals else args[i + 1], READ)
            elif (
                cmd in {"date", "file"}
                and arg.startswith(("-f", "-r", "-m"))
                and len(arg) > 2
            ):
                rules.check(arg[2:], READ)
            elif (
                (cmd in {"sort", "base64", "less"} and flag.startswith("--"))
                or (equals and flag.startswith("-"))
                or arg.startswith(("--compress-program", "--to-command"))
                or (cmd == "file" and re.match(r"^-[^-]*C|^--compile", arg))
            ):
                rules.ask()
                # GNU tools accept unambiguous long option prefixes.
                if flag.startswith("--") and any(
                    name.startswith(flag) for name in _OUTPUT_FLAGS
                ):
                    rules.check(value if equals else args[i + 1], CHANGE)
            elif re.match(r"^-[^-].", arg) and (
                _path_like(rules, arg[2:])
                or (cmd == "base64" and not arg[2:].isdigit())
            ):
                # An unfamiliar short option could take either a source or a sink.
                rules.ask()
                _operand(rules, arg[2:], change=True, tree=True)
        # Don't mistake a separate macOS output argument for a second input.
        if cmd == "base64" and len(files) > 1 + int(separate_output):
            rules.ask()
        if (
            stop < len(args)
            and cmd in {"base64", "sort", "less"}
            and any(a.startswith("-") for a in args[:stop])
        ):
            # An option can consume the apparent end-of-options marker.
            rules.ask()
    recursive = grep or (
        cmd == "diff"
        and any(a == "--recursive" or re.match(r"^-[^-]*r", a) for a in args[:stop])
    )
    for f in files:
        if cmd in {"diff", "cmp"} and f == "/dev/null":
            continue
        if recursive:
            rules.search({"path": f}, "grep")
        else:
            rules.check(f, READ)


_GIT_READ = {
    "add",
    "commit",
    "branch",
    "fetch",
    "status",
    "log",
    "diff",
    "show",
    "blame",
    "grep",
    "cat-file",
    "archive",
    "rev-parse",
}
_GIT_WRITE = {"checkout", "restore", "pull", "merge", "rebase", "cherry-pick", "apply"}
_INSTALL = {
    "npm": {"install", "ci"},
    "pnpm": {"install", "ci"},
    "yarn": {"install", "ci"},
    "pip": {"install"},
    "pip3": {"install"},
    "poetry": {"install"},
    "cargo": {"fetch"},
    "uv": {"sync"},
}
_INSTALL_TARGETS = {
    "npm": ("package.json", "package-lock.json", "node_modules/"),
    "pnpm": ("package.json", "pnpm-lock.yaml", "node_modules/"),
    "yarn": ("package.json", "yarn.lock", "node_modules/"),
    "poetry": ("pyproject.toml", "poetry.lock"),
    "uv": ("pyproject.toml", "uv.lock", ".venv/"),
    "cargo": ("Cargo.toml", "Cargo.lock", "target/"),
    "go": ("go.mod", "go.sum"),
}


def _install_writes(rules: Rules, cmd: str, args: list[str]) -> None:
    if not any(line.startswith(CHANGE + ":") for line in rules.lines):
        return
    targets = _INSTALL_TARGETS.get(cmd, ())
    definite = set()
    if cmd in {"pip", "pip3"} or (cmd == "uv" and args[0] == "pip"):
        if args == ["pip"]:
            return
        targets = (".venv/",) if cmd == "uv" else ()
        env = os.environ.get("VIRTUAL_ENV") or os.environ.get("CONDA_PREFIX")
        if env and Path(env).is_relative_to(rules.root):
            rules.check(env, CHANGE, search=True)
    elif cmd in {"npm", "pnpm", "yarn"}:
        if cmd == "npm" and args[0] == "ci":
            targets = ("node_modules/",)
        # A plain package addition uses the default save and lock behavior.
        # Options, existing dependencies and alternate layouts can change it.
        if (
            args[0] == "install"
            and len(args) > 1
            and all(not a.startswith("-") for a in args[1:])
        ):
            definite.update(targets)
        elif len(args) == 1:
            definite.add("node_modules/")
    elif cmd == "uv" and args == ["sync"]:
        definite.add(".venv/")

    # Project discovery can select a parent of the invocation directory.
    directory = rules.cwd
    while directory.is_relative_to(rules.root):
        for target in targets:
            try:
                rules.check(
                    str(directory / target), CHANGE, search=target.endswith("/")
                )
            except Block as exc:
                if directory == rules.cwd and target in definite:
                    raise
                rules.ask(f"{exc} — installation may change this path")
        if directory == rules.root:
            break
        directory = directory.parent


def _git(args: list[str]) -> tuple[bool, bool]:
    """Recognized operation and whether it can replace working-tree files."""
    verb, *rest = args
    if (
        verb in _GIT_WRITE
        or (verb == "reset" and "--hard" in rest)
        or (verb == "stash" and rest[:1] in (["pop"], ["apply"]))
    ):
        return True, True
    if verb == "switch":
        # An explicit start point or discard option can replace local files.
        new = (
            len(rest) == 2
            and rest[0] in {"-c", "--create"}
            and not rest[1].startswith("-")
        )
        return True, not new
    if verb == "tag":
        return rest[:1] in (["-l"], ["--list"]), False
    if verb == "remote":
        return rest in (["-v"], ["--verbose"]), False
    return verb in _GIT_READ, False


def _install(cmd: str, args: list[str]) -> bool:
    return (
        bool(args and args[0] in _INSTALL.get(cmd, ()))
        or (cmd == "go" and args[:2] == ["mod", "download"])
        or (
            cmd == "uv"
            and (args == ["pip"] or args[:2] in (["pip", "install"], ["pip", "sync"]))
        )
    )


_CONFIG_LIMIT = 1024 * 1024


def _ruff_config_writes(text: str, name: str) -> bool:
    try:
        import tomllib
    except ImportError:
        # Python 3.10 has no standard TOML reader. Err on the side of a
        # write for escaped keys, extensions or possible fixes in any table.
        return "\\" in text or any(
            re.search(r"""(?:fix(?:-only)?|extend)["']?\s*=(?!\s*false\b)""", line)
            for line in text.splitlines()
            if not line.lstrip().startswith("#")
        )
    config = tomllib.loads(text)
    if name == "pyproject.toml":
        config = config.get("tool", {}).get("ruff", {})
    return any(config.get(key) for key in ("fix", "fix-only", "extend"))


def _ruff_fixes(rules: Rules) -> bool:
    """Only ordinary, readable project configs can rule out automatic fixes."""
    for name in ("pyproject.toml", "ruff.toml", ".ruff.toml"):
        path = rules.root / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            return True
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return True
        rules.check(str(path), READ)
        try:
            # Bound the work in the pre-call hook, even for untrusted projects.
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            with os.fdopen(os.open(path, flags), "rb") as stream:
                if not os.path.samestat(info, os.fstat(stream.fileno())):
                    return True
                data = stream.read(_CONFIG_LIMIT + 1)
            if len(data) > _CONFIG_LIMIT or _ruff_config_writes(data.decode(), name):
                return True
        except (OSError, ValueError, AttributeError):
            return True
    return False


def _checker(cmd: str, args: list[str]) -> bool:
    """Only these modes qualify for narrower checks on input directories."""
    if cmd == "tsc":
        options = args[: args.index("--")] if "--" in args else args
        return "--noEmit" in options and "false" not in options
    return (
        cmd in _LINTERS | {"black", "prettier", "gofmt", "rustfmt", "clang-format"}
        or (cmd == "ruff" and args[:1] in (["check"], ["format"]))
        or (cmd == "cargo" and args[:1] in (["clippy"], ["fmt"]))
        or (cmd == "go" and args[:1] == ["vet"])
        or (cmd == "golangci-lint" and args[:1] == ["run"])
    )


def _writes_tree(rules: Rules, cmd: str, args: list[str]) -> bool:
    options = args[: args.index("--")] if "--" in args else args
    flags = {a.partition("=")[0] for a in options}
    if flags.intersection(
        {"--fix", "--fix-only", "--unsafe-fixes", "--write", "-w", "--install-types"}
    ):
        return True
    if cmd == "ruff" and args[:1] == ["check"]:
        return bool(flags & {"--add-noqa", "--config"}) or _ruff_fixes(rules)
    if cmd == "black" or (cmd == "ruff" and "format" in options):
        return not {"--check", "--diff"}.intersection(options)
    if cmd == "cargo" and args[:1] == ["fmt"]:
        return "--check" not in args
    if cmd == "rustfmt":
        return "--check" not in options
    if cmd == "clang-format":
        return "-i" in flags
    return False


_OUTPUT = {
    "-o",
    "--output",
    "--output-file",
    "--outputFile",
    "--outFile",
    "--junitxml",
    "--junit-xml",
    "--basetemp",
    "--log-file",
    "--result-log",
    "--outDir",
    "--cache-dir",
    "--emit",
    "-coverprofile",
    "-cpuprofile",
    "-memprofile",
    "-trace",
    "--target-dir",
    "--report-file",
}
_GO_EXEC = {
    "test": {"-exec", "-toolexec", "-vettool", "-extld"},
    "build": {"-toolexec", "-extld"},
    "vet": {"-vettool", "-toolexec", "-extld"},
}
# These can select programs even if the value looks like a harmless word.
_EXEC_OPTION = re.compile(
    r"(?:^|[-_])(?:exec(?:utable)?|runner|wrapper|linker|compiler|command|shell|"
    r"pager|editor|plugins?|require|loader|preload|interpreter|rustc|rustdoc|"
    r"node-options|external-diff|exec-path|ssh|import|module|processor|"
    r"pythonpath|parser|parser-options|resolver|"
    r"rustflags|toolexec|vettool|testRunner|testEnvironment|setupFiles|"
    r"setupFilesAfterEnv|globalSetup|globalTeardown|transform|reporters?)$",
    re.IGNORECASE,
)
_EXEC_BY_TOOL = {
    "pytest": {"--pyargs"},
    "jest": {"--snapshotResolver", "--testSequencer", "--testResultsProcessor"},
    "eslint": {"--rulesdir", "--resolve-plugins-relative-to"},
    "go": {"-gccgoflags", "-asmflags"},
}
_EXCLUSIONS = {
    "pytest": {"--ignore", "--ignore-glob", "--deselect"},
    "jest": {"--testPathIgnorePatterns"},
    "ruff": {"--exclude", "--extend-exclude"},
}
_SELECTION = {
    "pytest": {"-k", "-m"},
    "go": {"-run"},
    "jest": {"-t"},
    "cargo": {"--skip"},
}
_RUNNER_VALUES = {
    "pytest": {"--maxfail"},
    "go": {"-count", "-timeout"},
    "black": {"-l", "--line-length"},
}
_CONFIG = {
    "-c",
    "--config",
    "--config-file",
    "--manifest-path",
    "--stdin-filename",
    "--file",
    "--ignore-path",
    "--settings-path",
    "-p",
    "--project",
    "-F",
}


def _git_contents(rules: Rules, args: list[str]) -> None:
    verb, *rest = args
    if verb == "log":
        if not any(
            a.startswith(("--patch", "--full-diff", "--word-diff", "-L"))
            or re.match(r"^-[^-]*p", a)
            for a in rest
        ):
            return
    elif verb not in {"show", "diff", "blame", "grep", "cat-file", "archive"}:
        return
    rule = next((line for line in rules.lines if line.startswith(READ + ":")), None)
    if not rule:
        return
    # Only a positive pathspec after -- unambiguously bounds a revision
    # walk. An exclusion or magic pathspec can select the rest of the tree.
    if "--" in rest:
        paths = rest[rest.index("--") + 1 :]
        if paths and all(not p.startswith((":", "!")) for p in paths):
            return
    elif verb == "blame" and rest and not rest[-1].startswith("-"):
        return
    elif (
        verb in {"show", "cat-file"}
        and len(rest) == 1
        and re.fullmatch(r"[^:-][^:]*:.+", rest[0])
    ):
        return
    rules.ask(f"{rule} — Git contents have no clear path limit")


def _git_revision(rules: Rules, arg: str, *, change: bool) -> None:
    """Git resolves REV:path from the worktree, except explicit ./ and ../."""
    path = arg.partition(":")[2] or "."
    if path.startswith(("./", "../")):
        _operand(rules, path, change=change, tree=True)
        return
    cwd = rules.cwd.resolve(strict=True)
    for directory in (cwd, *cwd.parents):
        try:
            mode = (directory / ".git").stat().st_mode
        except FileNotFoundError:
            continue
        except OSError:
            break
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            _operand(rules, str(directory / path), change=change, tree=True)
            return
    rules.ask("Protect — cannot locate Git worktree for revision path")
    # Keep visible violations even when the host supplied no repository.
    _operand(rules, path, change=change, tree=True)
    if rules.cwd != rules.root:
        _operand(rules, str(rules.root / path), change=change, tree=True)


def _operand(
    rules: Rules, value: str, *, change: bool, tree: bool, check_only: bool = False
) -> None:
    if not value:
        rules.ask()
        return
    if "://" in value:
        rules.forbid(SEND)
        rules.ask()
        return
    if value.startswith("~") or any(c in value for c in "*?["):
        rules.ask()
    # Check history against the read rules even for absent directories.
    directory = tree and (value.endswith("/") or (rules.cwd / value).is_dir())
    if change:
        # Keep direct denials. Only the possible descendants of an input
        # folder are exempt from change checks in a read-only mode.
        rules.check(value, CHANGE, search=directory and not check_only)
    if tree:
        rules.search({"path": value}, "grep")
    else:
        rules.check(value, READ)


def _path_like(rules: Rules, value: str) -> bool:
    return "/" in value or value.startswith((".", "~")) or (rules.cwd / value).exists()


_COMMAND_SYNTAX = re.compile(r"""[\s;&|<>()$`'"\\!*?{}\[\]]""")


def _runner_value(rules: Rules, value: str) -> None:
    if not value or _COMMAND_SYNTAX.search(value):
        rules.ask()
    if value:
        # Even a plain word may name a protected output that does not exist yet.
        _operand(rules, value, change=True, tree=True)


def _cargo_config(rules: Rules, value: str) -> None:
    # Cargo accepts executable TOML overrides in the same slot as a file.
    if not re.fullmatch(r"[\w./+-]+", value) or value.startswith("-"):
        rules.ask()
    elif not rules.check(value, READ).is_file():
        rules.ask()


def _pytest_override(rules: Rules, override: str, depth: int) -> None:
    key, sep, value = override.partition("=")
    key = key.strip()
    value = value.strip()
    if not sep or not value:
        rules.ask()
        if not sep and key:
            # Preserve explicit path denials for a malformed -o operand.
            _operand(rules, key, change=True, tree=True)
    elif key == "addopts":
        rules.ask()
        # Find direct violations without ever trusting nested options for an allow.
        if depth < 3:
            _project_command(rules, "pytest", shlex.split(value), depth=depth + 1)
    elif key in {"cache_dir", "basetemp"}:
        rules.check(value, CHANGE, search=True)
    elif key in {"log_file", "junitxml", "junit_xml", "junit_path", "junit_xml_path"}:
        rules.check(value, CHANGE)
    elif key in {"rootdir", "testpaths"}:
        paths = shlex.split(value) if key == "testpaths" else [value]
        for path in paths:
            _operand(rules, path, change=False, tree=True)
    else:
        rules.ask()


_FORMATTERS = {
    "prettier",
    "black",
    "gofmt",
    "rustfmt",
    "clang-format",
    "ruff",
    "eslint",
}


def _file_glob(arg: str) -> bool:
    return (
        not arg.startswith(("-", "~", "/"))
        and ".." not in Path(arg).parts
        and any(c in arg for c in "*?[")
        and bool(re.fullmatch(r"(?:[\w./*?-]|\[[\w-]+\])+", arg))
    )


def _forwarded_write(arg: str) -> bool:
    flag, assigned, value = arg.partition("=")
    # Unknown values cannot rule out writes. Disabling a dry run also
    # requires review, just as an explicit write does.
    if flag == "--fix-dry-run":
        return bool(assigned) and value.casefold() not in {"true", "1", "yes", "on"}
    if flag in {"--fix", "--fix-only", "--write", "-w"}:
        return value.casefold() not in {"false", "0", "no", "off"}
    return False


def _project_command(
    rules: Rules, cmd: str, args: list[str], *, depth: int = 0
) -> bool:
    """Check operands separately from option values and implicit targets."""
    if re.fullmatch(r"python[0-9.]*", cmd) and len(args) >= 2 and args[0] == "-m":
        if args[1] not in _RUNNERS | {"pip", "pip3"}:
            return False
        cmd, args = args[1], args[2:]
    if cmd == "cargo":
        # Global configuration can also precede the subcommand.
        while args and args[0].partition("=")[0] == "--config":
            _, equals, value = args[0].partition("=")
            if not equals:
                value = args[1] if len(args) > 1 else ""
            _cargo_config(rules, value)
            args = args[1 if equals else 2 :]
    if cmd in {"npm", "yarn", "pnpm"}:
        scripts = args[1:] if args[:1] == ["run"] else args
        if scripts and scripts[0] in {"test", "lint", "typecheck"}:
            # A script can append forwarded flags to its own default targets.
            # Check the whole working tree as well as any named operands.
            if any(_forwarded_write(arg) for arg in scripts[1:]):
                rules.tree(".", CHANGE)
            # Use the same operand and forwarded-option checks as test.
            args = ["test", *scripts[1:]]
    install = _install(cmd, args)
    if install or (cmd in _INSTALL_TARGETS and args and args[0] in {"install", "sync"}):
        # Unrecognized modes still fall through to mandatory review below.
        _install_writes(rules, cmd, args)
    git, rewrite = _git(args) if cmd == "git" and args else (False, False)
    broad = rewrite or cmd == "patch"
    runner = not git and (
        cmd in _RUNNERS or bool(args and args[0] in _RUN.get(cmd, ()))
    )
    if not (install or git or runner or broad):
        return False
    checker = runner and _checker(cmd, args)
    writes = broad or ((checker or cmd == "ruff") and _writes_tree(rules, cmd, args))
    check_only = checker and not writes
    if (install and not (cmd == "uv" and args == ["pip"])) or (
        git and args[0] in {"fetch", "pull"}
    ):
        for line in rules.lines:
            if line == SEND or line.startswith(READ + ":"):
                rules.ask(f"{line} — may contact remotes or run third-party code")
                break
    if git:
        _git_contents(rules, args)
    subcommand = (
        git
        or install
        or cmd in {"cargo", "go", "golangci-lint", "npm", "pnpm", "yarn"}
        or (cmd == "ruff" and args[:1] in (["format"], ["check"]))
    )
    change = writes or runner
    options = True
    forwards = cmd in {"npm", "pnpm", "yarn", "cargo"}
    operands = 0
    stream = iter(args[1:] if subcommand else args)
    for arg in stream:
        if options and arg == "--":
            options, forwards = forwards, False
            continue
        if options and arg.startswith("-") and arg != "-":
            flag, equals, value = arg.partition("=")
            if cmd == "pytest" and (arg.startswith("-o") or flag == "--override-ini"):
                if arg.startswith("-o") and len(arg) > 2:
                    value = arg[2:].removeprefix("=")
                elif not equals:
                    value = next(stream, "")
                _pytest_override(rules, value, depth)
                continue
            if cmd == "cargo" and flag == "--config":
                _cargo_config(rules, value if equals else next(stream, ""))
                continue
            if (
                (_EXEC_OPTION.search(flag) and (cmd, flag) != ("tsc", "--module"))
                or flag in _EXEC_BY_TOOL.get(cmd, ())
                or (cmd == "go" and "-extld" in arg)
                or (cmd == "pytest" and arg.startswith("-p"))
            ):
                rules.ask()
            if flag in _EXCLUSIONS.get(cmd, ()):
                if not equals:
                    value = next(stream, "")
                if (
                    not value
                    or value.startswith("-")
                    or _COMMAND_SYNTAX.search(value)
                    or "://" in value
                ):
                    rules.ask()
                    if value:
                        _operand(rules, value, change=True, tree=True)
                continue
            if (
                not equals
                and len(flag) > 2
                and (
                    flag[:2] in {"-o", "-F"}
                    or (flag[:2] == "-c" and cmd != "go")
                    or (install and flag[:2] in {"-t", "-r"})
                    or (cmd == "patch" and flag[:2] == "-i")
                )
            ):
                flag, equals, value = flag[:2], "attached", flag[2:]
            if git and args[0] == "log" and arg.startswith("-L"):
                spec = arg[2:] or next(stream, "")
                # A range or function regex may itself contain colons.
                # Check the visible filename and ask on ambiguous syntax.
                _, sep, path = spec.rpartition(":")
                if not sep or spec.lstrip(":").count(":") != 1:
                    rules.ask()
                if path:
                    _operand(rules, path, change=False, tree=True)
                continue
            go_exec = cmd == "go" and ("-" + flag.lstrip("-")) in _GO_EXEC.get(
                args[0], ()
            )
            if (
                go_exec
                or flag == "--pre"
                or arg.startswith(("--ext-diff", "--textconv", "--upload"))
            ):
                rules.ask()
                if go_exec:
                    # Explicitly visible violations still take priority.
                    nested = value if equals else next(stream, "")
                    if nested:
                        classify(
                            Rules(rules.root, rules.cwd, rules.adapter, rules.lines),
                            nested,
                        )
                continue
            if (
                flag in _OUTPUT
                or flag == "--cov-report"
                or (
                    install
                    and flag
                    in {"--target", "--prefix", "--root", "-t", "--report", "--log"}
                )
            ):
                if not equals:
                    value = next(stream, "")
                if flag == "--cov-report":
                    _, sep, value = value.partition(":")
                    if not sep:
                        rules.ask()
                        continue
                if value.startswith("-"):
                    rules.ask()
                _operand(rules, value, change=True, tree=True)
                continue
            selection = flag in _SELECTION.get(cmd, ()) and (
                (cmd != "go" or args[0] == "test")
                and (cmd != "cargo" or (args[0] == "test" and not forwards))
            )
            if runner and (selection or flag in _RUNNER_VALUES.get(cmd, ())):
                if not equals:
                    value = next(stream, "")
                if value.startswith("-"):
                    rules.ask()
                if selection and re.fullmatch(
                    r"[\w .:+^-]+(?:\|[\w .:+^-]+)*\$?", value
                ):
                    # shlex keeps spaces together only inside quotes or escapes.
                    # Escapes and shell operators are independently reviewed.
                    _operand(rules, value, change=True, tree=True)
                else:
                    _runner_value(rules, value)
                continue
            if flag in _CONFIG and not (git and flag == "-p"):
                if not equals:
                    value = next(stream, "")
            elif not equals:
                if git and re.match(r"^-[^-].*[/.:]", arg):
                    # An unfamiliar attached short option may contain a path.
                    rules.ask()
                if runner and re.match(r"^-[^-].", arg):
                    # Single-dash long flags (such as Go -race) have no value.
                    if _path_like(rules, arg[2:]) or _COMMAND_SYNTAX.search(arg):
                        _runner_value(rules, arg[2:])
                continue
            elif runner:
                _runner_value(rules, value)
                continue
            # A configuration value cannot take the place of an input file.
            project_dir = flag in {"-p", "--project"} and cmd in {"tsc", "pyright"}
            _operand(
                rules,
                value,
                change=change,
                tree=not install,
                check_only=check_only and project_dir,
            )
            continue
        operands += 1
        if git and ":" in arg and "://" not in arg:
            _git_revision(rules, arg, change=writes)
            if options and args[0] in {"show", "cat-file"} and not arg.startswith(":"):
                # REV:path has already been checked at the worktree root.
                continue
        if checker and cmd in _FORMATTERS and _file_glob(arg):
            rules.check(arg, READ)
            rules.check(arg, CHANGE)
            prefix = str(_prefix(Path(arg)))
            rules.tree(prefix, READ)
            rules.tree(prefix, CHANGE)
            continue
        if runner and options and _COMMAND_SYNTAX.search(arg):
            rules.ask()
        if "::" in arg and cmd == "pytest":
            _operand(rules, arg.split("::")[0], change=True, tree=True)
        _operand(rules, arg, change=change, tree=not install, check_only=check_only)

    if writes and not broad and not operands:
        _operand(rules, ".", change=True, tree=True)
    if broad:
        for line in rules.lines:
            if line == DELETE or line.startswith(CHANGE + ":"):
                rules.ask(f"{line} — command may rewrite working-tree files")
                break
    return True


_WRAPPERS = {
    "env",
    "sudo",
    "command",
    "builtin",
    "nohup",
    "time",
    "exec",
    "nice",
    "ionice",
    "timeout",
    "stdbuf",
    "xargs",
    "then",
    "do",
    "else",
    "!",
}
_WRAPPER_VALUES = {
    "sudo": {"-u", "-g"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "--class", "--classdata"},
    "timeout": {"-k", "-s", "--kill-after", "--signal"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-a"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "time": {"-f", "--format", "-o", "--output"},
    "exec": {"-a"},
}


def _unwrap(rules: Rules, words: list[str]) -> None:
    while words:
        wrapper = os.path.basename(words[0])
        # Any assignment can alter execution (including tool-specific wrappers).
        if re.match(r"^[A-Za-z_]\w*\+?=", words[0]):
            words.pop(0)
            rules.ask()
            continue
        if wrapper not in _WRAPPERS:
            return
        # Options, environment changes and runtime xargs inputs remain unknown.
        # Still inspect the visible command so an explicit denial wins.
        rules.ask()
        words.pop(0)
        while words and words[0].startswith("-"):
            opt = words.pop(0)
            if opt == "--":
                break
            if opt in _WRAPPER_VALUES.get(wrapper, ()):
                words.pop(0)
        if wrapper == "timeout":
            words.pop(0)


def _simple(rules: Rules, tokens: list[str], *, final: bool = False) -> None:
    for i, token in enumerate(tokens):
        if re.match(r"^[A-Za-z_]\w*\+?=(?:.*:)?~", token):
            rules.ask()
        prefix, _, tail = token.partition("/")
        if prefix == "~+":
            rules.ask()
            tokens[i] = str(rules.cwd / tail)
        elif prefix == "~-":
            rules.ask()
            # A hook's inherited OLDPWD need not belong to the caller.
            if rules.previous is not None:
                tokens[i] = str(rules.previous / tail)
        elif prefix.startswith("~") and prefix != "~":
            if (
                re.fullmatch(r"~[+-]?\d+", prefix)
                or os.path.expanduser(prefix) == prefix
            ):
                rules.ask()
            elif token == prefix:
                tokens[i] = os.path.expanduser(prefix)
    words = _redirects(rules, tokens)
    if (
        words
        and words[0] == "env"
        and all(
            arg in {"-i", "--ignore-environment", "-0", "--null"} for arg in words[1:]
        )
    ):
        return
    _unwrap(rules, words)
    if not words:
        return
    executable, *args = words
    cmd = os.path.basename(executable)
    # A bare cd may have selected a home outside the grant. A simple
    # listing or printing needs no file operand. Recheck before other uses.
    if not rules.cwd.is_relative_to(rules.root) and not (
        cmd in {"pwd", "echo", "printf", "true", "false"}
        or (cmd == "cd" and args in ([], ["-"]))
        or (cmd == "ls" and all(re.fullmatch(r"-[alh]+", a) for a in args))
    ):
        rules.check(".", READ)
    if "/" in executable and not executable.startswith(("/bin/", "/usr/bin/")):
        rules.ask()
    if cmd in {"head", "tail"}:
        args = _without_counts(args)
    stop = args.index("--") if "--" in args else len(args)
    files = [
        a for i, a in enumerate(args) if i > stop or a == "-" or not a.startswith("-")
    ]
    # Subcommands after global options matter. A filename in a diff does not.
    verbs = files
    if cmd == "git":
        verbs = [_git_subcommand(args)]
    elif args and args[0] in _RUN.get(cmd, set()):
        verbs = [args[0]]
    _global_rules(rules, cmd, args, verbs)
    if cmd == "git" and verbs[:1] == ["rm"]:
        for path in files[1:]:
            rules.check(path, CHANGE)

    if cmd == "git" and len(args) >= 3 and args[0] == "-C":
        # Scope the relative path change to this single command.
        previous = rules.cwd
        rules.cwd = rules.check(args[1], READ)
        try:
            _simple(rules, ["git", *args[2:]])
        finally:
            rules.cwd = previous
        return
    if cmd in {"mkdir", "touch"}:
        for f in files:
            rules.check(f, CHANGE)
        for i, arg in enumerate(args[:stop]):
            if arg.startswith("--reference="):
                rules.check(arg.partition("=")[2], READ)
            elif arg in {"--reference", "-r"}:
                rules.check(args[i + 1], READ)
            elif arg.startswith("-r") and len(arg) > 2:
                rules.check(arg[2:], READ)
        return
    if cmd in {"true", "false", "env"} and not args:
        return
    if (
        cmd == "tr"
        and len(args) == 2
        and args[0] == "-d"
        and re.fullmatch(r"\\[rnt]|[^-]", args[1])
    ):
        return
    if cmd == "cd" and (len(args) <= 1 or (len(args) == 2 and args[0] == "--")):
        if final and (not args or args[-1] == "-"):
            # No later command depends on HOME or the caller's OLDPWD.
            return
        target = args[-1] if args else "~"
        if target == "-":
            if rules.previous is None:
                rules.ask("Protect — previous directory unknown")
                return
            target = str(rules.previous)
        if not args and (home := os.environ.get("HOME")) and os.path.isabs(home):
            directory = Path(home).resolve(strict=True)
            if directory.is_relative_to(rules.root):
                directory = rules.check(target, READ)
        else:
            directory = rules.check(target, READ)
        if (
            not directory.is_dir()
            or (args and os.environ.get("CDPATH"))
            or directory.is_symlink()
        ):
            rules.ask()
        rules.previous, rules.cwd = rules.cwd, directory
        return
    if cmd in {"find", "awk", "sed"} and any(arg != arg.strip() for arg in args):
        rules.ask()
    if cmd == "find":
        _find(rules, args)
        return
    if cmd in {"sed", "awk"} and _print_only(rules, cmd, args):
        return
    if cmd in {"cp", "mv", "install", "ln"}:
        _copy(rules, cmd, args, files)
        return
    if cmd in {
        "comm",
        "join",
        "iconv",
        "sed",
        "awk",
        "split",
        "csplit",
        "tar",
        "unzip",
        *_COMPRESSION,
    }:
        _review_outputs(rules, cmd, args, files, stop)
        return
    if cmd == "dd":
        for arg in args:
            option, _, value = arg.partition("=")
            if option in {"of", "if"}:
                rules.check(value, CHANGE if option == "of" else READ)
    if cmd in {"tee", "chmod", "chown", "truncate", *_DELETE} or (
        cmd == "perl" and any(re.match(r"^-[a-zA-Z]*i|^--in-place", a) for a in args)
    ):
        for f in files:
            rules.check(f, CHANGE)
    if cmd in _READ:
        _read(rules, cmd, args, files, stop)
        return
    if cmd in _PRINT:
        if cmd == "printf" and "-v" in args:
            rules.ask()
        return
    if not _project_command(rules, cmd, args):
        rules.ask()


_GO_TEST_PATTERN = re.compile(
    r"""^\s*go\s+test\s+(?:-[\w=-]+\s+)*-run(?:=|\s+)(['"])([\w .:+^-]+(?:\|[\w .:+^-]+)*\$?)\1(?=\s|$)"""
)
_QUOTED_SELECTION = re.compile(
    r"""\b(?:pytest|go\s+test|jest|cargo\s+test)\s+.*?(?:-k|-m|-run|-t|--skip)(?:=|\s+)(['"])[^'"]*\1"""
)


def _tokens(rules: Rules, command: str, pattern: tuple[int, int]):
    # Only strip a comment at an unquoted word boundary. Leave hashes in
    # filenames alone. Never let a quote in a comment consume the next line.
    boundary = True
    quote = ""
    escaped = False
    cleaned = []
    comment = False
    unquoted_glob = False
    for index, c in enumerate(command):
        if c == "\n":
            rules.ask()
            comment = False
        if comment:
            if c in _PUNCT + "'\"\\$" or c == chr(96):
                rules.ask()
            continue
        if escaped:
            escaped = False
            boundary = False
        elif c == "\\" and quote != "'":
            escaped = True
            rules.ask()
        elif quote:
            if c == quote:
                quote = ""
            elif c in _PUNCT and not (pattern[0] <= index < pattern[1]):
                rules.ask()
        elif c in "'\"":
            quote = c
            boundary = False
        elif c == "#" and boundary:
            comment = True
            continue
        else:
            unquoted_glob |= c in "*?["
            boundary = c in " \t\n" + _PUNCT
        cleaned.append(" ; " if c == "\n" and not quote else c)
    lexer = shlex.shlex("".join(cleaned), posix=True, punctuation_chars=_PUNCT)
    lexer.whitespace_split = True
    lexer.commenters = ""
    for token in lexer:
        if unquoted_glob and token in {"-name", "-iname"}:
            # Expansion before find runs can introduce additional predicates.
            rules.ask()
        if re.fullmatch(r"[;&|<>()]+", token) and token not in _REDIRECT | _SEPARATE:
            # shlex merges arbitrary runs. Keep looking for a concrete
            # denial, but never trust this recovery for an allow.
            rules.ask()
            yield from _OPERATORS.findall(token)
        else:
            yield token


def classify(rules: Rules, command: str) -> None:
    if not isinstance(command, str) or not command.strip():
        raise ValueError
    # Never interpolate substitutions, variables, nested shell syntax or
    # unbounded path expansions. A later explicit denial still wins.
    # Mask only recognized literal expressions. Keep tokens for path checks.
    match = _GO_TEST_PATTERN.match(command)
    if not match:
        # Only single quotes suppress shell expansion of awk field numbers.
        awk = re.match(r"^\s*awk\s+(')([^']+)'(?=\s|$)", command)
        if awk and _AWK_PRINT.fullmatch(awk[2]):
            match = awk
    pattern = match.span(2) if match else (0, 0)
    syntax = command[: pattern[0]] + command[pattern[1] :]
    if _QUOTED_SELECTION.search(command) and re.search(r"[;&|<>]", syntax):
        rules.ask()
    syntax = re.sub(r"\$(?:HOME\b|\{HOME\})", "", syntax)
    # Git's upstream revision is literal. Keep other brace syntax uncertain.
    if re.match(r"^\s*git\s+(diff|show|log|rev-parse)\s", syntax):
        syntax = re.sub(r"(?<!\S)@\{u\}(?=~\d+(?:\s|$))", "HEAD", syntax)
    if re.search(r"[$\x60(){}\r]", syntax):
        rules.ask()
    tokens = []
    for token in _tokens(rules, command, pattern):
        if token in _SEPARATE:
            if token in {"&", "|&", "(", ")"} or (
                tokens and tokens[0] == "cd" and token != "&&"
            ):
                rules.ask()
            _simple(rules, tokens)
            tokens = []
        else:
            pattern_operand = (
                len(tokens) >= 2
                and tokens[0] == "find"
                and tokens[-1] in {"-name", "-iname"}
            ) or (
                tokens
                and tokens[0] in _FORMATTERS
                and _file_glob(token)
                and tokens[-1] not in _REDIRECT
            )
            if (
                not pattern_operand
                and any(c in token for c in "*?[")
                and (
                    not tokens
                    or tokens[0] not in _PRINT
                    or tokens[-1].startswith(("<", ">", "&"))
                )
            ):
                rules.ask()
            tokens.append(token)
    _simple(rules, tokens, final=True)
