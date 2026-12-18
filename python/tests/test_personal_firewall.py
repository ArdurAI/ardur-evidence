from __future__ import annotations

import json

import pytest

from vibap import personal_firewall

from vibap.personal_firewall import run_personal_firewall_demo


def test_provider_free_personal_firewall_demo_is_verified_and_private(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ARDUR_MISSION_PASSPORT", "poisoned-parent-token")
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "outside-chain"))
    result = run_personal_firewall_demo(temp_parent=tmp_path, emit=False)

    assert result["ok"] is True
    assert [item["result"] for item in result["decisions"]] == [
        "ASK",
        "DENY",
        "DENY",
        "DENY",
    ]
    assert result["receipts"] == {
        "count": 4,
        "chains": 1,
        "verified": True,
        "readable_summaries": True,
    }
    assert result["cost_boundary"]["monetary_cost"] == (
        "unavailable_without_signed_adapter_data"
    )
    assert result["temporary_state_removed"] is True
    assert "canonical path checking" in result["evidence_boundary"]
    assert "hard-link aliases" in result["evidence_boundary"]
    assert "post-check filesystem races" in result["evidence_boundary"]
    assert str(tmp_path) not in json.dumps(result, sort_keys=True)
    assert list(tmp_path.iterdir()) == []


def test_personal_firewall_demo_human_output_uses_safe_fixed_details(tmp_path, capsys):
    run_personal_firewall_demo(temp_parent=tmp_path, emit=True)

    output = capsys.readouterr().out
    assert "verified offline" in output
    assert "--chain-only" in output
    assert "synthetic-demo-value" not in output
    assert (
        "DENY  secret-like argument: matched the personal secret-like argument policy"
        in output
    )
    assert str(tmp_path) not in output


def test_demo_rejects_failed_offline_verification(tmp_path, monkeypatch, capsys):
    run = personal_firewall._run_json

    def failed_verification(command, **kwargs):
        if "verify" in command:
            return {"result": "failed"}
        return run(command, **kwargs)

    monkeypatch.setattr(personal_firewall, "_run_json", failed_verification)
    with pytest.raises(personal_firewall.PersonalFirewallDemoError, match="offline"):
        run_personal_firewall_demo(temp_parent=tmp_path)
    assert "PASS" not in capsys.readouterr().out
    assert not list(tmp_path.iterdir())
