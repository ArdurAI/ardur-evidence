"""Keep the public support tables complete without importing the runtime."""

import ast
from collections import Counter
import configparser
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
LEVELS = {"Supported", "Preview", "Lab"}


def _cli_commands(root):
    tree = ast.parse((root / "python/vibap/cli.py").read_text())
    # Follow ArgumentParser -> add_subparsers -> add_parser, so nested
    # subcommands are not mistaken for top-level commands.
    parsers = set()
    groups = set()
    constructors = {"ArgumentParser"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and any(
            (isinstance(base, ast.Attribute) and base.attr in constructors)
            or (isinstance(base, ast.Name) and base.id in constructors)
            for base in node.bases
        ):
            constructors.add(node.name)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        call = node.value
        if (
            isinstance(call.func, ast.Attribute) and call.func.attr in constructors
        ) or (isinstance(call.func, ast.Name) and call.func.id in constructors):
            parsers.update(t.id for t in node.targets if isinstance(t, ast.Name))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        func = node.value.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "add_subparsers"
            and isinstance(func.value, ast.Name)
            and func.value.id in parsers
        ):
            groups.update(t.id for t in node.targets if isinstance(t, ast.Name))
    commands = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "add_parser"
            and isinstance(func.value, ast.Name)
            and func.value.id in groups
        ):
            name = ast.literal_eval(node.args[0])
            assert isinstance(name, str), "CLI command names must be inspectable"
            commands.add(f"ardur {name}")
            for keyword in node.keywords:
                if keyword.arg == "aliases":
                    commands.update(f"ardur {alias}" for alias in ast.literal_eval(keyword.value))
    assert commands, "No top-level commands discovered; update the source reader"
    return commands


def _inventory(root):
    # ConfigParser reads just the scripts table, works on Python 3.10 too,
    # and does not need an optional TOML reader or an installed distribution.
    metadata = (root / "python/pyproject.toml").read_text()
    section = re.search(r"(?ms)^\[project\.scripts\]\n(.*?)(?=^\[|\Z)", metadata)
    assert section, "Missing console-script table"
    scripts = configparser.ConfigParser()
    scripts.optionxform = str
    scripts.read_string("[scripts]\n" + section[1])
    items = _cli_commands(root) | set(scripts["scripts"])
    for parent in ("examples", "plugins", "go/cmd"):
        folders = {
            f"{parent}/{p.name}/"
            for p in (root / parent).iterdir()
            if p.is_dir() and not p.name.startswith(".") and p.name != "__pycache__"
        }
        assert folders, f"No folders discovered under {parent}"
        items.update(folders)
    backends = {
        p.relative_to(root).as_posix()
        for p in (root / "python/vibap/backends").glob("*.py")
        if not p.name.startswith("_")
    }
    assert backends, "No policy backend modules discovered"
    return items | backends


def _labels(text):
    labels = Counter()
    level = None
    seen = set()
    for line in text.splitlines():
        if line.startswith("## "):
            level = line[3:].strip()
            if level in LEVELS:
                assert level not in seen, f"Duplicate section: {level}"
                seen.add(level)
        if level not in LEVELS or not line.startswith("| "):
            continue
        cells = line.split("|")
        assert len(cells) == 6, f"Expected four table columns: {line}"
        # Only the command/path column assigns labels. Mentions in limits,
        # headings and source links cannot accidentally fill an inventory gap.
        for item in re.findall(r"`([^`]+)`", cells[3]):
            labels[item] += 1
    assert seen == LEVELS, f"Missing support sections: {LEVELS - seen}"
    return labels


def test_support_levels_cover_public_inventory_once():
    inventory = _inventory(ROOT)
    labels = _labels((ROOT / "docs/support-levels.md").read_text())
    missing = sorted(inventory - labels.keys())
    duplicates = sorted(item for item, count in labels.items() if count != 1)
    stale = sorted(labels.keys() - inventory)
    assert not (missing or duplicates or stale), (
        f"Support inventory mismatch:\nmissing={missing}\n"
        f"duplicate={duplicates}\nstale={stale}"
    )
