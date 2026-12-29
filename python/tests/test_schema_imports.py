"""Check first-use schema validation without inheriting the test runner's imports."""

from __future__ import annotations

import importlib
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "vibap"
HOOKS = sorted(path.stem for path in PACKAGE.glob("*_hook.py"))


@pytest.mark.parametrize(
    "module",
    ["drp", "mission", "risk_budget", "tool_preflight", "transparency", "cli", *HOOKS],
)
def test_jsonschema_only_loads_at_validation(module: str) -> None:
    subprocess.run([sys.executable, __file__, module], check=True)


def _check_in_fresh_interpreter(module: str) -> None:
    target = importlib.import_module(f"vibap.{module}")
    assert "jsonschema" not in sys.modules, target.__name__
    if module == "cli" or module in HOOKS:
        return

    if module == "drp":
        with pytest.raises(
            target.DRPProfileError, match="DRP profile schema violation"
        ) as error:
            target.validate_drp_receipt({})
    elif module == "mission":
        with pytest.raises(target.MissionBindingError) as error:
            target.validate_v01_md_schema({})
        assert error.value.reason == "schema_invalid"
    elif module == "risk_budget":
        with pytest.raises(
            target.RiskBudgetError, match="not valid JSON Schema"
        ) as error:
            target.ToolRiskContract.from_schema("read", {"type": "invalid"}, {})
    elif module == "tool_preflight":
        fixtures = PACKAGE.parents[1] / "examples" / "tool-server-preflight"
        report = target.scan_tool_server_config(fixtures / "closed-vscode.json")
        assert report["summary"]["verdict"] == "pass"
    elif module == "transparency":
        with pytest.raises(
            target.TransparencyError, match="anchor schema violation"
        ) as error:
            target.validate_anchor_bundle({})
    else:
        raise AssertionError(module)

    assert "jsonschema" in sys.modules
    import jsonschema

    if module == "tool_preflight":
        with pytest.raises(jsonschema.ValidationError):
            target.validate_tool_preflight_report({})
    elif module == "risk_budget":
        assert isinstance(error.value.__cause__, jsonschema.SchemaError)
    else:
        assert isinstance(error.value.__cause__, jsonschema.ValidationError)


@pytest.mark.parametrize("dependency", [None, ModuleType("jsonschema")])
def test_preflight_fails_closed_without_validator(
    monkeypatch: pytest.MonkeyPatch, dependency: ModuleType | None
) -> None:
    from vibap.tool_preflight import validate_tool_preflight_report

    monkeypatch.setitem(sys.modules, "jsonschema", dependency)
    with pytest.raises(ImportError, match="jsonschema"):
        validate_tool_preflight_report({})


if __name__ == "__main__":
    _check_in_fresh_interpreter(sys.argv[1])
