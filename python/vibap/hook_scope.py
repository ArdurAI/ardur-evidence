"""Project typed hook inputs onto resources without changing receipt evidence."""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
import stat
import sys
import unicodedata
from dataclasses import dataclass
from functools import cached_property
from itertools import islice
from pathlib import Path
from typing import Any, Iterator, Mapping

# Only scalar strings in these positions are literal payloads. Never filter by
# key recursively, or infer a tool schema from caller-supplied telemetry.
_FILE_DATA = {
    "Read": (),
    "Write": ("content",),
    "Edit": ("old_string", "new_string"),
    "MultiEdit": (),
    "NotebookEdit": ("new_source",),
    "NotebookRead": (),
    "LS": (),
    "Grep": ("pattern",),
    "Glob": (),
}
_HOST_FILES = {
    "read_file": (),
    "readfile": (),
    "write_file": ("content",),
    "edit_file": ("old_string", "new_string"),
    "delete_file": (),
}


class OutsideScope(Exception):
    """A concrete resource escapes the project's grants."""

    reason = "target resolves outside resource_scope"


class _OutsideFolder(OutsideScope):
    """The resolved path is outside every local grant."""


class FolderCheckError(OutsideScope):
    reason = "Ardur could not complete the project folder check"


class UnsafeSearchPattern(FolderCheckError):
    reason = "Ardur cannot confine this search pattern to the project folder"


class _UnreadableFileTarget(OutsideScope):
    reason = (
        "Ardur's folder check cannot read this path "
        "(for example a tab, a newline or a backslash in it)"
    )


# ECMA-262 WhiteSpace and LineTerminator. Python's default strip also
# removes controls such as U+0085 and leaves U+FEFF untouched.
_JS_TRIM = (
    "\t\v\f \xa0\ufeff\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000\n\r\u2028\u2029"
)


def path_input(value: str, adapter: str) -> str:
    """Normalize only at the host input boundary, never filesystem names."""
    stripped = value.strip(_JS_TRIM)
    if stripped and unicodedata.category(stripped[0]) == "Cf":
        raise OutsideScope
    if adapter == "claude":
        return stripped
    if stripped != value and (
        adapter != "proxy" or home_reference(stripped) or stripped.startswith("/")
    ):
        raise OutsideScope
    return value


def home_reference(value: str) -> bool:
    prefix, slash, _ = value.partition("/")
    return prefix in ("~", "$HOME", "${HOME}") or bool(
        slash and re.fullmatch(r"~[A-Za-z0-9._-]+", prefix)
    )


def expand_path(value: str, *, pattern: bool = False) -> str:
    """Expand a validated leading home component, preserving literal names."""
    if not home_reference(value):
        return value
    prefix, slash, suffix = value.partition("/")
    if prefix in ("~", "$HOME", "${HOME}"):
        home = os.environ.get("HOME")
    else:
        home = os.path.expanduser(prefix)
        if home == prefix:
            return value  # No such account. Check the relative path as usual.
    if not home or not os.path.isabs(home):
        raise OutsideScope
    if pattern and any(c in home for c in "*?["):
        raise OutsideScope  # A directory name must never introduce a glob.
    return home.rstrip("/") + slash + suffix or "/"


class _UnreadablePath(ValueError):
    """The exact check cannot use this path spelling."""


def _literal(value: str, *, claude_file: bool = False) -> None:
    """Check the path without changing its spelling."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN, _sanitize_value

    if (
        not value
        or len(value) > _RESOURCE_TOKEN_MAX_LEN
        or (
            any(unicodedata.category(c) in {"Cc", "Cs", "Zl", "Zp"} for c in value)
            if claude_file else not value.isprintable()
        )
        or value.startswith("//")
        or "://" in value
        or "\\" in value
    ):
        raise _UnreadablePath
    # The generic scanner still owns encoded traversal and malformed input.
    # Literal parent components are checked in filesystem order below.
    probe = "/".join("parent" if part == ".." else part for part in value.split("/"))
    if _sanitize_value(probe)[1] is not None:
        raise _UnreadablePath


def _resolve(path: Path) -> Path:
    """Resolve existing prefixes strictly, resuming after missing/.. pairs."""
    try:
        resolved = path.resolve(strict=True)
        path.stat()
        return resolved
    except FileNotFoundError:
        pass
    except (OSError, RuntimeError) as exc:
        raise OutsideScope from exc

    current = Path(path.anchor)
    missing = 0
    try:
        for index, part in enumerate(path.parts[1:], 1):
            if part == "..":
                current = current.parent
                missing = max(0, missing - 1)
                continue
            current /= part
            if missing:
                missing += 1
                continue
            try:
                info = current.lstat()
            except FileNotFoundError:
                missing = 1
                continue
            # A dangling link exists. Its target must resolve strictly too.
            if stat.S_ISLNK(info.st_mode):
                current = current.resolve(strict=True)
                info = current.stat()
            if index < len(path.parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise OutsideScope
    except (OSError, RuntimeError) as exc:
        raise OutsideScope from exc
    return current


def _local(
    value: str, cwd: str | None, scope: list[str], *, claude_file: bool = False
) -> Path:
    """Require the literal, lexical and physical paths under the same grant."""
    _literal(value, claude_file=claude_file)
    path = Path(value)
    if not path.is_absolute():
        if not cwd or not os.path.isabs(cwd):
            raise ValueError
        _literal(cwd, claude_file=claude_file)
        path = Path(cwd) / path
    lexical = Path(os.path.normpath(path))
    physical = _resolve(path)
    inside = False
    for grant in scope:
        subtree = grant.endswith("/*")
        root = Path(grant[:-1] if subtree else grant)
        real_root = root.resolve(strict=True)
        if physical != real_root and not (
            subtree and physical.is_relative_to(real_root)
        ):
            continue
        inside = True
        if not path.is_relative_to(root) or not lexical.is_relative_to(root):
            continue
        if not subtree and lexical != root:
            continue
        if ".." in path.parts and physical != _resolve(lexical):
            raise ValueError
        # A path grant says nothing about other names for this inode. Preserve
        # the original decision in both directions for multiply linked files.
        try:
            info = physical.stat()
        except FileNotFoundError:
            return lexical
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise ValueError
        return lexical
    if inside:
        raise ValueError
    raise _OutsideFolder


def _search_directory(cwd: str, scope: list[str]) -> Path:
    """Check the host spelling first, then a physical alias of the same grant."""
    from .proxy import _check_resource_scope

    try:
        try:
            return _local(cwd, None, scope)
        except (ValueError, OutsideScope):
            # A parent may be a symlink. Translate the physical directory
            # back to the grant spelling for both the scan and glob checks.
            physical = Path(cwd).resolve(strict=True)
            for grant in scope:
                root = Path(grant.removesuffix("/*") or "/")
                real = root.resolve(strict=True)
                # Normalization-insensitive filesystems can preserve distinct
                # Unicode spellings even after resolving both directories.
                if physical.samefile(real):
                    candidate = root
                elif grant.endswith("/*") and physical.is_relative_to(real):
                    candidate = root / physical.relative_to(real)
                else:
                    continue
                if _check_resource_scope({"path": str(candidate)}, scope)[0]:
                    return candidate
    except (OSError, ValueError, RuntimeError) as exc:
        raise OutsideScope from exc
    raise OutsideScope


def _matches_directory(name: str, segment: str) -> bool:
    # Host dialects disagree about character classes and brace expansion.
    if "[" in segment or "{" in segment:
        return True
    if sys.platform == "darwin":
        return fnmatch.fnmatchcase(name.casefold(), segment.casefold())
    return fnmatch.fnmatchcase(name, segment)


def _check_walk(root: Path, parts: tuple[str, ...], scope: list[str]) -> None:
    """Check directory steps only. Never enumerate an outside directory."""
    pending = [(root, parts)]
    remaining = 4096
    incomplete = False
    while pending:
        directory, suffix = pending.pop()
        segment, rest = suffix[0], suffix[1:]
        recursive = segment == "**"
        if not rest and not recursive:
            continue  # Listing a final name does not follow its link.
        # **/name and **/* could need every linked directory. For a
        # filtered recursive search, check explicit directory steps but
        # never enumerate a linked tree just to test a filename filter.
        check_links = (
            not recursive
            or not rest
            or (
                len(rest) == 1
                and (rest[0] == "*" or not any(c in rest[0] for c in "*?[{"))
            )
        )
        if not directory.is_dir():
            continue
        with os.scandir(directory) as entries:
            for entry in entries:
                remaining -= 1
                if remaining < 0:
                    raise ValueError  # Retain the generic scan on exhaustion.
                if not recursive and not _matches_directory(entry.name, segment):
                    continue
                if entry.is_symlink():
                    if not check_links:
                        continue
                    try:
                        if not entry.is_dir():
                            continue
                    except OSError:
                        # An unreadable link must not prevent checking siblings.
                        incomplete = True
                        continue
                    _local(entry.path, None, scope)
                    if recursive:
                        continue
                if entry.is_dir():
                    pending.append((Path(entry.path), suffix if recursive else rest))
        if recursive and rest:
            # Try the zero-directory step before a large child can exhaust us.
            pending.append((directory, rest))
    if incomplete:
        raise ValueError


def _check_pattern_form(pattern: str) -> str | None:
    """Reject ambiguous boundaries and return any escaped literal directory."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN

    if len(pattern) > _RESOURCE_TOKEN_MAX_LEN:
        return None
    if re.search(r"\[[^]]*/[^]]*\]", pattern):
        raise UnsafeSearchPattern
    directory = pattern.rpartition("/")[0]
    if re.search(r"\\(?![\[\]])", directory) or re.search(r"\\(?![*?\[\]])", pattern):
        raise UnsafeSearchPattern
    if "\\" in directory and re.search(r"[*?{}]|(?<!\\)[\[\]]", directory):
        raise UnsafeSearchPattern
    if "{" in pattern:
        leading = re.match(r"^\{([^{}]*)\}/", pattern)
        if leading and "" in leading[1].split(","):
            raise UnsafeSearchPattern
        # Brace alternatives that can introduce a root or a parent cannot
        # be checked by splitting the unexpanded expression into components.
        if re.search(r"[{,]\s*(?:/|~|\$HOME|\.\.)", pattern):
            raise UnsafeSearchPattern
        # A leading optional dot on a filename cannot change its directory.
        parts = pattern.split("/")
        if parts[-1].startswith("{,.}*"):
            parts[-1] = parts[-1].removeprefix("{,.}")
        if any(
            "{" in part and "," in part and re.search(r"(?:^|[{,])\.(?:[,}]|$)", part)
            for part in parts
        ):
            raise UnsafeSearchPattern
    if "\\" in directory:
        return directory.replace(r"\[", "[").replace(r"\]", "]")
    return None


def _glob(pattern: str, base: Path, scope: list[str]) -> None:
    """Check the fixed prefix before any wildcard, including absolute selectors."""
    pattern = expand_path(path_input(pattern, "claude"))
    _literal(pattern)
    prefix = Path()
    parts = Path(pattern).parts
    for index, part in enumerate(parts):
        if any(c in part for c in "*?[{"):
            suffix = parts[index:]
            if any(
                ".." == p or (".." in p and any(c in p for c in "{}[]")) for p in suffix
            ):
                raise ValueError
            target = _local(str(prefix), str(base), scope)
            if not any(
                p.endswith("/*") and target.is_relative_to(p[:-1]) for p in scope
            ):
                raise ValueError
            _check_walk(target, suffix, scope)
            return
        prefix /= part
    if (base / prefix).is_symlink() and not pattern.endswith("/"):
        _local(str(prefix.parent), str(base), scope)
    else:
        _local(str(prefix), str(base), scope)


def simple_shell_output(command: str) -> bool:
    """Recognize plain printing without redirects, substitutions or chaining."""
    if not command.startswith(("echo ", "printf ")) or not command.isprintable():
        return False
    # A single-quoted argument is literal even if it contains metacharacters.
    if "~" in command and re.fullmatch(r"echo '[^']*'", command):
        return True
    # Expanding a home name here only prints its value.
    syntax = re.sub(r"\$(?:HOME\b|\{HOME\})", "", command)
    if re.search(r"[$`|;&<>()[\]{}*?!^#=]", syntax):
        return False
    if "\\" in command.replace("'%s\\n'", ""):
        return False
    words = shlex.split(command)
    return words[0] == "echo" or (
        len(words) > 1
        and not words[1].startswith("-")
        and ("%" not in words[1] or words[1] in ("%s", "%s\\n"))
    )


def _missing_parent_paths(
    command: str, cwd: str | None, scope: list[str]
) -> list[Path] | None:
    """Project plain operands only when each parent step cancels a missing name."""
    if not cwd or not os.path.isabs(cwd) or ".." not in command:
        return None
    if not re.fullmatch(r"(?:cat|head|touch|cp|mv|ln|install)(?: +[\w./-]+)+", command):
        return None
    paths = []
    collapsed = False
    tool, *words = command.split()
    if words[0] in {"cp": {"-r", "-R"}, "install": {"-m"}, "ln": {"-s"}}.get(tool, ()):
        words.pop(0)
    for word in words:
        if word.startswith("-"):
            return None
        paths.append(_local(word, cwd, scope))
        path = Path(cwd) / word
        prefix = Path(path.anchor)
        for part in path.parts[1:]:
            if part == "..":
                try:
                    prefix.lstat()
                except FileNotFoundError:
                    collapsed = True
                else:
                    return None
                prefix = prefix.parent
            else:
                prefix /= part
    return paths if collapsed else None


def _stream_command(command: str, protected: bool) -> str:
    # The generic scanner sees a spaced redirect as an absolute
    # operand. Project only literal stream devices, preserving
    # the rest of the command and every other field for scanning.
    if protected and not any(c in command for c in "\\`$#"):
        if re.fullmatch(r"\s*(?:diff|cmp)(?:[ \t]+[\w./-]+)+\s*", command):
            # Project just the literal device. The scanner must
            # still see the other operand and all option paths.
            projected = re.sub(
                r"(?<=\s)/dev/null(?=\s|$)", "stream", command
            )
            if projected != command:
                return projected
        # Skip quoted text so a literal '>' cannot hide a path.
        projected = re.sub(
            r"""'[^']*'|"[^"]*"|([<>][ \t]*)/dev/(?:null|stdout|stderr)(?=$|[ \t;&|<>])""",
            lambda m: m[1] + "stream"
            if m[1] and (m[1][0] == ">" or m[0].endswith("/null"))
            else m[0],
            command,
        )
        if projected != command:
            return projected
    return command


def _claude_path_key(name: str) -> str:
    return {
        "NotebookEdit": "notebook_path",
        "NotebookRead": "notebook_path",
        "Grep": "path",
        "Glob": "path",
        "LS": "path",
    }.get(name, "file_path")


@dataclass
class _ClaudeFolders:
    """Literal grants from the mission, independent of the host working directory."""

    local: list[str]
    other: list[str]
    supplemental: bool
    cwd: str | None

    @cached_property
    def root_names(self) -> frozenset[str]:
        """Use the spelling in this call's directory listing, even on case-folding volumes."""
        try:
            return frozenset(os.listdir("/"))
        except OSError:
            return frozenset()

    @classmethod
    def from_scope(
        cls, scope: list[str], cwd: str | None, host_cwd: str | None
    ) -> _ClaudeFolders:
        local, other = [], []
        supplemental = False
        for grant in scope:
            if not isinstance(grant, str):
                supplemental = True
                continue
            if home_reference(grant):
                supplemental = True
                try:
                    grant = expand_path(grant, pattern=True)
                except (OutsideScope, OSError, ValueError):
                    other.append(grant)
                    continue
            project = grant in (cwd, f"{cwd}/*")
            root = grant if grant == cwd else grant.removesuffix("/*") or "/"
            if (
                not root.startswith("/")
                or ".." in Path(root).parts
                or (not project and any(c in root for c in "*?["))
                or not Path(root).is_dir()
            ):
                # Leave matching non-directory grants to the original scan.
                other.append(grant)
                supplemental = True
                continue
            if project and any(c in root for c in "*?["):
                supplemental = True
            # A literal last component named * is not a subtree marker.
            local.append(grant + "/." if grant == cwd and grant.endswith("/*") else grant)
        return cls(local, other, supplemental, host_cwd)

    def _matches_other(self, value: str, cwd: str | None) -> bool:
        """A match defers to the original scan, which still checks the call."""
        if not self.other:
            return False
        names = {value}
        if os.path.isabs(value) or (cwd and os.path.isabs(cwd)):
            names.add(os.path.normpath(os.path.join(cwd or "/", value)))
        return any(
            name == grant or fnmatch.fnmatchcase(name, grant)
            for grant in self.other for name in names
        )

    def check(self, value: str, cwd: str | None = None) -> Path | None:
        """Supplement the original scan. A separate pattern still needs that scan."""
        try:
            return _local(value, cwd, self.local, claude_file=True)
        except (OutsideScope, ValueError):
            if self._matches_other(value, cwd):
                return None
            raise

    def check_selector(self, selector: str, base: Path) -> None:
        try:
            _glob(selector, base, self.local)
        except _OutsideFolder:
            value = expand_path(path_input(selector, "claude"))
            if not self._matches_other(value, str(base)):
                raise


# Bound the number of path-like keys and values checked per MCP call.
_MCP_PATH_WORD_LIMIT = 4096
_TEXT_WORD = re.compile(r"""'([^']*)'|"([^"]*)"|`([^`]*)`|([^\s'"`<>()]+)""")
_OPTION_PATH = re.compile(r"^[\w.-]+=(.+)$")


def _check_text_paths(word: str, folders: _ClaudeFolders, cwd: str | None) -> None:
    """Inspect a complete literal operand, including punctuation in its components."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN

    if len(word) > _RESOURCE_TOKEN_MAX_LEN or "://" in word:
        return
    values = [word]
    if option := _OPTION_PATH.fullmatch(word):
        values.append(option[1])
    elif re.match(r"^-[a-zA-Z]/", word):
        values.append(word[2:])
    for value in values:
        if value.startswith("/"):
            value = "/" + value.lstrip("/")
            parts = Path(value).parts
            if len(parts) < 2 or parts[1] not in folders.root_names:
                continue
        elif not cwd or ("/" not in value and value != ".."):
            continue
        elif home_reference(value) and ".." not in value.split("/"):
            # The original scan expands home operands independently of cwd.
            continue
        try:
            folders.check(value, cwd)
        except (_OutsideFolder, UnsafeSearchPattern):
            raise
        except (OSError, RuntimeError, ValueError, OutsideScope):
            # An inconclusive operand says nothing about the next one.
            continue


def _path_words(text: str) -> Iterator[str]:
    """Keep quoted spans intact while finding path-like words in prose."""
    for match in _TEXT_WORD.finditer(text):
        word = match[match.lastindex]
        if "/" not in word and word != ".." and not word.endswith("=.."):
            continue
        if match[4] and match.start() and text[match.start() - 1] == "<" and word.count("/") == 1:
            continue  # Closing markup tag.
        yield word


def _mcp_path_words(args: Mapping[str, Any], cwd: str | None) -> Iterator[str]:
    """Inspect whole values and mapping keys, regardless of the field name."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN

    for value in _mcp_strings(args):
        value = value.strip()
        if len(value) > 1 and value[0] in "'\"`" and value[-1] == value[0]:
            value = value[1:-1]
        if len(value) > _RESOURCE_TOKEN_MAX_LEN or "\n" in value or "\r" in value:
            continue
        if ("/" not in value and value != "..") or re.match(r"^[A-Za-z]:/", value):
            continue
        if " " in value:
            # A later component can be a new file. Only the first component
            # with a space needs to distinguish this path from prose.
            option = _OPTION_PATH.fullmatch(value)
            path = option[1] if option else value
            end = path.find("/", path.index(" "))
            prefix = path if end == -1 else path[:end]
            if not os.path.isabs(prefix):
                if not cwd or not os.path.isabs(cwd):
                    continue
                prefix = os.path.join(cwd, prefix)
            if not os.path.exists(prefix):
                continue
        yield value


# Keep quoted and escaped characters opaque while locating shell boundaries.
_SHELL_PART = re.compile(
    r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|(?<![^\s;|&()])\#[^\n]*|\(\(|\)\)|<{2,}|\n"""
)


def _command_words(command: str) -> list[str]:
    """Tokenize complete input before inspecting any operand."""
    parts = []
    start = depth = 0
    for match in _SHELL_PART.finditer(command):
        token = match[0]
        if token == "((":
            depth += 1
        elif token == "))":
            depth = max(0, depth - 1)
        elif token == "<<" and not depth:
            command = command[:match.start()]
            break
        elif token.startswith("#") or token == "\n":
            parts.append(command[start:match.start()])
            if token == "\n":
                parts.append(" ; ")
            start = match.end()
    parts.append(command[start:])
    lexer = shlex.shlex("".join(parts), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    words = []
    for word in lexer:
        # shlex groups adjacent shell punctuation, including a subshell
        # boundary followed immediately by a redirect.
        if re.fullmatch(r"[;&|()<>]+", word) and ("(" in word or ")" in word):
            words.extend(re.findall(r"[()]|[^()]+", word))
        else:
            words.append(word)
    return words


def _search_operands(tool: str, args: list[str]) -> Iterator[str]:
    """Separate the implicit program or explicit pattern options from input files."""
    pattern = True
    options = True
    words = iter(args)
    for word in words:
        if options and word == "--":
            options = False
        elif options and word.startswith("-") and word != "-":
            if word in {"--regexp", "--expression", "--source"}:
                next(words, None)
                pattern = False
            elif word.startswith(("--regexp=", "--expression=", "--source=")):
                pattern = False
            elif word in {"--file", "--exclude-from"} or (
                tool == "rg" and word in {"--pre", "--ignore-file"}
            ):
                yield next(words, "")
                if word == "--file":
                    pattern = False
            elif word.startswith(("--file=", "--exclude-from=")) or (
                tool == "rg" and word.startswith(("--pre=", "--ignore-file="))
            ):
                yield word.partition("=")[2]
                if word.startswith("--file="):
                    pattern = False
            elif option := re.match(r"^-[a-zA-Z]*?([ef])", word):
                operand = word[option.end():] or next(words, "")
                if option[1] == "f":
                    yield operand
                pattern = False
            elif (tool == "awk" and word in {"-F", "-v"}) or word in {
                "-A", "-B", "-C", "-m", "-g", "--glob", "--include", "--exclude",
            }:
                next(words, None)
            else:
                yield word
        elif pattern:
            pattern = False
        else:
            yield word


# These values name remote resources, output text or URL routes.
_VALUE_OPTIONS = {
    "aws": {"--name"},
    "docker": {"--entrypoint", "--tmpfs", "--build-arg", "-w", "--workdir"},
    "helm": {"--set", "--set-string"},
    "kubectl": {"--raw"},
    "npx": {"-g", "-t", "--base"},
}


def _program_paths(tool: str, program: str) -> Iterator[str]:
    if tool in {"sh", "bash", "zsh", "eval"}:
        yield from _path_words(program)
    else:
        # Recognise literal file arguments, not arbitrary strings such as
        # routes or individual components passed to a path builder.
        for match in re.finditer(
            r"""\b(?:open|Path|chdir|require|sys\.path\.insert)\(\s*(?:\d+,\s*)?(['"])(.*?)\1""",
            program,
        ):
            yield match[2]


_PROGRAM_ASSIGNMENTS = ("PATH=", "SHELL=", "EDITOR=", "VISUAL=", "PAGER=", "CC=", "CXX=")
_SHELL_PREFIXES = {
    "if", "then", "elif", "else", "fi", "do", "done", "while", "until",
    "for", "!", "{", "}", "time", "env", "command",
}
_SEARCH_ALIASES = {
    "egrep": "grep", "fgrep": "grep", "zgrep": "grep", "gsed": "sed", "gawk": "awk",
}


def _shell_operands(tool: str, args: list[str]) -> Iterator[str]:
    if tool == "git" and args[:1] == ["grep"]:
        tool, args = "grep", args[1:]
    tool = _SEARCH_ALIASES.get(tool, tool)
    if tool in {"grep", "rg", "ack", "sed", "awk"}:
        yield from _search_operands(tool, args)
        return
    if tool in {"echo", "printf", "basename", "dirname"}:
        return
    if tool in {"test", "["}:
        comparisons = {"=", "!=", "=="}
        for index, word in enumerate(args):
            if index and args[index - 1] in comparisons:
                continue
            if index + 1 < len(args) and args[index + 1] in comparisons:
                continue
            yield word
        return

    git_log = tool == "git" and args[:1] == ["log"]
    symbolic = False
    options = True
    words = iter(args)
    for word in words:
        if options and word == "--":
            options = False
        elif tool in {"export", "make"} and word.startswith(_PROGRAM_ASSIGNMENTS):
            continue
        elif tool == "ln" and options and word.startswith("-"):
            if word == "--symbolic" or re.fullmatch(r"-[a-zA-Z]*s[a-zA-Z]*", word):
                symbolic = True
            yield word
        elif symbolic:
            # The first operand is interpreted from the link's directory.
            symbolic = False
        elif tool in {"docker", "kubectl"} and word == "exec":
            # The command that follows runs in the target container.
            return
        elif options and (
            word in _VALUE_OPTIONS.get(tool, ())
            or word in {"--message", "--body", "--title"}
            or (tool == "git" and word == "-m")
        ):
            next(words, None)
        elif options and word.startswith(("--message=", "--body=", "--title=")):
            continue
        elif options and git_log and word in {"--grep", "-G", "-S"}:
            next(words, None)
        elif options and git_log and word.startswith(("--grep=", "-G", "-S")):
            continue
        elif options and (
            word in {"-c", "-e"}
            or (tool in {"sh", "bash", "zsh"} and re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", word))
        ):
            program = next(words, "")
            if tool != "psql":
                yield program
                yield from _program_paths(tool, program)
        elif tool == "eval":
            yield from _program_paths(tool, word)
        else:
            yield word


def _after_cd(cwd: str | None, args: list[str], operator: str) -> str | None:
    """Only carry a known directory through a successful literal change."""
    if args == ["."]:
        return cwd
    if not cwd or operator != "&&" or len(args) != 1 or os.environ.get("CDPATH"):
        return None
    if not re.fullmatch(r"[\w./][\w./ -]*", args[0]):
        return None
    path = Path(cwd) / args[0]
    try:
        resolved = path.resolve(strict=True)
        if resolved.is_dir() and resolved == Path(os.path.normpath(path)):
            return str(resolved)
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _check_command_paths(command: str, folders: _ClaudeFolders) -> None:
    """Check literal operands of each simple command, including redirects."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN

    if len(command) > _RESOURCE_TOKEN_MAX_LEN or ("/" not in command and ".." not in command):
        return
    words = _command_words(_stream_command(command, protected=True))
    cwd = folders.cwd
    saved_dirs = []
    tool = ""
    args = []
    redirect = False
    for word in [*words, ";"]:
        if re.fullmatch(r"[;&|()]+", word):
            for value in _shell_operands(tool, args):
                _check_text_paths(value, folders, cwd)
            if tool == "cd":
                cwd = _after_cd(cwd, args, word)
            if word == "(":
                saved_dirs.append(cwd)
            elif word == ")" and saved_dirs:
                cwd = saved_dirs.pop()
            tool = ""
            args = []
            redirect = False
        elif re.fullmatch(r"[&<>]*[<>][&<>]*", word):
            redirect = True
        elif redirect:
            _check_text_paths(word, folders, cwd)
            redirect = False
        elif tool:
            args.append(word)
        elif word in _SHELL_PREFIXES:
            continue
        elif re.match(r"^[a-zA-Z_]\w*=", word):
            if not word.startswith(_PROGRAM_ASSIGNMENTS + ("BASE_URL=", "PUBLIC_URL=")):
                _check_text_paths(word, folders, cwd)
        else:
            _check_text_paths(word, folders, cwd)
            tool = word.rsplit("/", 1)[-1]


def _shell(command: str, cwd: str | None, scope: list[str]) -> list[Path] | None:
    """Project only simple output, reads or checked literal parent steps."""
    from .proxy import _RESOURCE_TOKEN_MAX_LEN

    if len(command) > _RESOURCE_TOKEN_MAX_LEN or not command.isprintable():
        return None
    command = command.rstrip(" ")
    if simple_shell_output(command):
        return []
    if paths := _missing_parent_paths(command, cwd, scope):
        return paths
    match = re.fullmatch(r"(?:cd ([\w./-]+) && )?(?:cat|head) ([\w./-]+)", command)
    if not match:
        return None
    directory, file = match.groups()
    if not directory and not os.path.isabs(file) and not cwd:
        return None
    paths = []
    if directory:
        if directory.startswith("-"):
            raise ValueError
        if not os.path.isabs(directory) and os.environ.get("CDPATH"):
            raise ValueError
        base = _local(directory, cwd, scope)
        if not base.is_dir() or base.resolve(strict=True) != base:
            raise ValueError
        paths.append(base)
        cwd = str(base)
    elif not os.path.isabs(file) and ".." in Path(file).parts:
        raise ValueError
    paths.append(_local(file, cwd, scope))
    return paths


_REMOTE_URL = re.compile(r"(?!file:)[a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def _mcp_words(text: str) -> Iterator[str]:
    """Keep standalone filenames intact. Extract visible references in prose."""
    if not any(c.isspace() for c in text) and not (
        "://" in text and not _REMOTE_URL.match(text)
    ):
        yield text
        return
    for match in re.finditer(r"""[^\s`'"<>()]+""", text):
        word = match[0].rstrip(",;:!")
        if word.startswith("...") and not word.strip("."):
            continue
        if word not in (".", ".."):
            word = word.removesuffix(".")
        if "/" in word or word.startswith((".", "~")) or "=" in word:
            yield word


def _mcp_url(word: str) -> str | None:
    # A URL query is part of the URL, not another local argument.
    if _REMOTE_URL.match(word):
        return word
    prefix, _, option = word.partition("=")
    if "/" not in prefix and _REMOTE_URL.match(option):
        return option
    return None


def _mcp_references(word: str, cwd: Path) -> Iterator[str]:
    if url := _mcp_url(word):
        yield url
        return
    for value in (word, word.partition("=")[2]):
        name = value.strip(_JS_TRIM)
        if not name:
            continue
        if "/" in name or name.startswith((".", "~")):
            yield value
            continue
        # lstat also catches dangling links.
        if len(os.fsencode(name)) > 255 or "\x00" in name:
            continue
        try:
            (cwd / name).lstat()
        except FileNotFoundError:
            continue
        yield value


def _mcp_strings(args: Mapping[str, Any]) -> Iterator[str]:
    pending = [args]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
        elif isinstance(item, str):
            yield item


def mcp_resources(args: Mapping[str, Any], cwd: Path) -> Iterator[str]:
    """Project visible resource names from both sides of nested mappings."""
    for item in _mcp_strings(args):
        for word in _mcp_words(item):
            yield from _mcp_references(word, cwd)


def listed_mcp(
    claims: Mapping[str, Any], name: str, args: Mapping[str, Any]
) -> str | None:
    allowed = claims.get("allowed_tools")
    if not isinstance(allowed, list) or name not in allowed:
        return None
    if name.count("__") != 2:
        return None
    match = re.fullmatch(r"mcp__[a-zA-Z0-9_.-]+__([a-zA-Z0-9_.-]+)", name)
    if not match:
        return None
    # Without Protect, preserve the original mapping for non-URL calls.
    if "hook_protect" not in claims and not any(
        _mcp_url(word)
        for text in _mcp_strings(args)
        if "://" in text
        for word in _mcp_words(text)
    ):
        return None
    return match[1]


def _mcp_projection(
    args: Mapping[str, Any], cwd: str, scope: list[str], adapter: str
) -> dict[str, Any]:
    from .proxy import (
        _WINDOWS_DRIVE_RE,
        _contains_slash_like,
        _extract_path_tokens,
        _iter_resource_values,
    )

    # Only local paths undergo filesystem resolution. URL grants may be
    # interleaved with local grants and are never directory names.
    local = [grant for grant in scope if grant.startswith("/")]
    paths = []
    for value in mcp_resources(args, Path(cwd)):
        if (
            _REMOTE_URL.match(value)
            or _WINDOWS_DRIVE_RE.match(value)
            or _contains_slash_like(value.replace("/", ""))
        ):
            paths.append(value)
        else:
            paths.append(str(_local(path_input(value, adapter), cwd, local)))

    # The filesystem walk does not see bare path-hint values, backslashes
    # or Unicode-only separators. Preserve native tokenization and scan bounds.
    exhausted = {"v": False}
    for key, raw in _iter_resource_values(args, exhausted=exhausted):
        for token in _extract_path_tokens(raw, key, exhausted=exhausted):
            if "/" not in token:
                paths.append(token)
    if exhausted["v"]:
        raise OutsideScope
    return {"path": paths}


@dataclass(frozen=True)
class HookScope:
    """Passed out of band by the adapter. A proxy request cannot opt in."""

    adapter: str
    raw: Mapping[str, Any]
    host_cwd: object

    def project(
        self,
        name: str,
        arguments: dict[str, Any],
        cwd: str | None,
        scope: list[str],
        *,
        protected: bool = False,
        listed: bool = False,
    ) -> dict[str, Any]:
        if scope == ["**"]:
            return arguments
        from .proxy import _check_resource_scope

        mission_cwd = cwd
        if self.host_cwd is not None:
            cwd = self.host_cwd if isinstance(self.host_cwd, str) else None
        cwd = cwd if isinstance(cwd, str) else None
        if (
            self.adapter == "claude" and os.name == "posix" and scope
            and (name in _FILE_DATA or name == "Bash" or name.startswith("mcp__"))
        ):
            try:
                literal_directory = None
                if name in {"Grep", "Glob"}:
                    pattern = self.raw.get("pattern" if name == "Glob" else "glob")
                    if isinstance(pattern, str):
                        literal_directory = _check_pattern_form(pattern)
                folders = _ClaudeFolders.from_scope(scope, mission_cwd, cwd)
                if name.startswith("mcp__") and folders.local:
                    for word in islice(_mcp_path_words(self.raw, cwd), _MCP_PATH_WORD_LIMIT):
                        _check_text_paths(word, folders, cwd)
                if name == "Bash" and folders.local:
                    command = self.raw.get("command")
                    if isinstance(command, str):
                        _check_command_paths(command, folders)
                if (folders.supplemental or literal_directory) and name in _FILE_DATA:
                    key = _claude_path_key(name)
                    value = self.raw.get(key)
                    if name in ("Glob", "Grep") and not value:
                        value = cwd
                    if isinstance(value, str):
                        literal = expand_path(path_input(value, "claude"))
                        base = folders.check(literal, cwd)
                        selector = self.raw.get("pattern" if name == "Glob" else "glob")
                        if base and literal_directory:
                            folders.check(expand_path(literal_directory), str(base))
                        elif base and name in ("Glob", "Grep") and isinstance(selector, str):
                            folders.check_selector(selector, base)
            except (_OutsideFolder, UnsafeSearchPattern):
                raise
            except (OSError, RuntimeError, ValueError, OutsideScope):
                # Incomplete supplemental evidence. Continue through every original
                # projection, including listed MCP and protected stream handling.
                pass
            except (KeyError, TypeError, re.error) as exc:
                raise FolderCheckError from exc
        if listed:
            # An exact tool grant does not grant any resource authority.
            if not cwd or not os.path.isabs(cwd):
                raise OutsideScope
            try:
                return _mcp_projection(self.raw, cwd, scope, self.adapter)
            except (OSError, ValueError, RuntimeError) as exc:
                raise OutsideScope from exc
        if self.adapter in ("gemini", "codex"):
            for field in ("path", "file_path"):
                raw = self.raw.get(field)
                if isinstance(raw, str):
                    path_input(raw, self.adapter)
        search = self.adapter == "claude" and name in {"Grep", "Glob"}
        path = self.raw.get("path")
        implicit = search and (
            path is None or isinstance(path, str) and not path_input(path, "claude")
        )
        if implicit:
            try:
                if not cwd or not os.path.isabs(cwd) or not Path(cwd).is_dir():
                    raise OutsideScope
            except (OSError, ValueError) as exc:
                raise OutsideScope from exc

        if (
            not scope
            or os.name != "posix"
            or os.environ.get("VIBAP_SCOPE_PATH_HINTS")
            or not all(
                isinstance(p, str)
                and p.startswith("/")
                and not any(c in p.removesuffix("/*") for c in "*?[")
                and ".." not in Path(p).parts
                for p in scope
            )
        ):
            if implicit:
                if not _check_resource_scope({"path": cwd}, scope)[0]:
                    raise OutsideScope
            return arguments
        # Retain every unknown input, even one shadowed by generated telemetry.
        view = dict(arguments)
        view.pop("target", None)
        view.update(self.raw)
        if self.adapter == "claude":
            data = _FILE_DATA.get(name)
            key = _claude_path_key(name)
            shell = name == "Bash"
        elif self.adapter == "gemini":
            # Only exact, mapped built-ins get a projection. Mapping aliases
            # remain useful for telemetry, never for skipping fields.
            data = (
                _HOST_FILES.get(name) if name in ("read_file", "write_file") else None
            )
            if "path" in self.raw and "file_path" in self.raw:
                return arguments
            key = "file_path" if "file_path" in self.raw else "path"
            shell = name == "run_shell_command"
        elif self.adapter == "codex":
            name = name.lower().replace("-", "_")
            data = _HOST_FILES.get(name)
            if "path" in self.raw and "file_path" in self.raw:
                return arguments
            key = "path" if "path" in self.raw else "file_path"
            shell = name in {"shell", "shell_command", "run_shell_command"}
        else:
            return arguments
        if shell:
            command = self.raw.get("command")
            if not isinstance(command, str):
                return arguments
            if (
                self.host_cwd is None
                or {"cwd", "directory", "workdir"} & self.raw.keys()
            ):
                cwd = None
            paths = _shell(command, cwd, scope)
            if paths is None:
                projected = _stream_command(command, protected)
                if projected != command:
                    view["command"] = projected
                    return view
                return arguments
            view["command"] = [str(path) for path in paths]
            return view
        if data is None:
            return arguments
        if self.adapter == "claude" and key in self.raw and not isinstance(self.raw[key], str):
            raise OutsideScope
        value = cwd if implicit else self.raw.get(key)
        if not isinstance(value, str):
            return arguments
        if implicit:
            base = _search_directory(value, scope)
        else:
            value = path_input(value, self.adapter)
            try:
                expanded = expand_path(value)
            except (OSError, ValueError) as exc:
                raise OutsideScope from exc
            try:
                base = _local(expanded, cwd, scope, claude_file=self.adapter == "claude")
            except (OSError, ValueError, RuntimeError) as exc:
                if self.adapter == "claude" and isinstance(exc, _UnreadablePath):
                    raise _UnreadableFileTarget from exc
                if expanded != value:
                    raise OutsideScope from exc
                raise
        if self.adapter == "claude" and name in {"MultiEdit", "NotebookRead", "LS"}:
            # Add the exact path check without replacing the original scan of
            # the path spelling or nested inputs such as MultiEdit's edits.
            return arguments
        if search and not isinstance(self.raw.get("pattern"), str):
            return arguments
        view[key] = str(base)
        if search and (name == "Glob" or "glob" in self.raw):
            selector = "pattern" if name == "Glob" else "glob"
            pattern = self.raw.get(selector)
            if not isinstance(pattern, str):
                raise ValueError
            _glob(pattern, base, scope)
            del view[selector]
        for field in data:
            if isinstance(view.get(field), str):
                del view[field]
        return view
