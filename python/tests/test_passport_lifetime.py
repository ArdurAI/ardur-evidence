"""Issuance must respect the verifier's past-issuance window."""

import json
import time

import pytest

from vibap import cli
from vibap.passport import (
    DEFAULT_IAT_PAST_SKEW_S as LIMIT,
    derive_child_passport,
    issue_passport,
    verify_passport,
)


def test_passport_at_limit_verifies_with_full_lifetime(
    example_mission, private_key, public_key
):
    token = issue_passport(example_mission, private_key, ttl_s=LIMIT)
    claims = verify_passport(token, public_key)
    assert claims["exp"] - claims["iat"] == LIMIT


@pytest.mark.parametrize("explicit", [True, False])
def test_passport_one_second_over_limit_names_source(
    example_mission, private_key, explicit
):
    if not explicit:
        example_mission.max_duration_s = LIMIT + 1
    with pytest.raises(ValueError) as exc:
        issue_passport(
            example_mission, private_key, ttl_s=LIMIT + 1 if explicit else None
        )
    source = "ttl_s" if explicit else "mission.max_duration_s"
    assert str(exc.value) == (
        f"Passport lifetime from {source} cannot exceed 30 days ({LIMIT} seconds) "
        "because the verifier rejects older passports."
    )


def test_child_lifetime_checked_after_parent_clamp(
    example_mission, private_key, public_key, monkeypatch
):
    example_mission.delegation_allowed = True
    example_mission.max_delegation_depth = 1
    parent = issue_passport(example_mission, private_key, ttl_s=LIMIT)
    claims = verify_passport(parent, public_key)

    def delegate():
        return derive_child_passport(
            parent,
            public_key,
            private_key,
            "child",
            ["read_file"],
            "read",
            child_ttl_s=LIMIT + 1,
        )

    monkeypatch.setattr(time, "time", lambda: claims["iat"])
    child = verify_passport(delegate(), public_key, parent_token=parent)
    assert child["exp"] == claims["exp"]

    # A one-second clock rollback leaves more than the window on the parent.
    monkeypatch.setattr(time, "time", lambda: claims["iat"] - 1)
    with pytest.raises(ValueError, match="verifier rejects older passports"):
        delegate()


@pytest.mark.parametrize("flag", ["--ttl-s", "--max-duration-s"])
def test_issue_rejects_long_lifetime_before_key_creation(tmp_path, capsys, flag):
    keys = tmp_path / "keys"
    rc = cli.main(
        [
            "issue",
            "--agent-id",
            "agent",
            "--mission",
            "read",
            "--keys-dir",
            str(keys),
            flag,
            str(LIMIT + 1),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["ok"] is False
    assert result["error"] == result["condition"] == "passport_lifetime_exceeded"
    assert flag in result["detail"]
    assert f"30 days ({LIMIT} seconds)" in result["detail"]
    assert "verifier rejects older passports" in result["detail"]
    assert result["message"] and result["next_steps"]
    assert "token" not in result
    assert not keys.exists()


def test_explicit_ttl_overrides_long_mission_duration(tmp_path, capsys):
    rc = cli.main(
        [
            "issue",
            "--agent-id",
            "agent",
            "--mission",
            "read",
            "--keys-dir",
            str(tmp_path / "keys"),
            "--max-duration-s",
            str(LIMIT + 1),
            "--ttl-s",
            "60",
        ]
    )
    assert rc == 0
    claims = json.loads(capsys.readouterr().out)["claims"]
    assert claims["exp"] - claims["iat"] == 60
    assert claims["max_duration_s"] == LIMIT + 1


@pytest.mark.parametrize("source", ["ttl_s", "max_duration_s", "expires_at"])
def test_start_rejects_long_mission_file_lifetime(
    tmp_path, capsys, monkeypatch, source
):
    mission = {"agent_id": "agent", "mission": "read", source: LIMIT + 1}
    if source == "expires_at":
        mission["issued_at"] = int(time.time())
        mission["expires_at"] += mission["issued_at"]
    path = tmp_path / "mission.json"
    path.write_text(json.dumps(mission))
    monkeypatch.setattr(cli, "generate_keypair", lambda **kw: pytest.fail("key setup"))
    assert cli.main(["start", "--mission", str(path)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False
    assert result["error_code"] == result["condition"] == "passport_lifetime_exceeded"
    assert source in result["detail"]
    assert result["next_steps"]


def test_governed_run_rejects_long_duration_before_launch(capsys, monkeypatch):
    monkeypatch.setattr(
        cli, "run_governed_cli", lambda args: pytest.fail("run started")
    )
    rc = cli.main(["run", "--json", "--max-duration-s", str(LIMIT + 1), "--", "echo"])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    result = json.loads(captured.err)
    assert result["ok"] is False
    assert result["error_code"] == result["condition"] == "passport_lifetime_exceeded"
    assert "--max-duration-s" in result["detail"]
    assert result["next_steps"]


@pytest.mark.parametrize("source", ["--ttl-s", "--max-duration-s", "profile"])
def test_protect_rejects_long_lifetime_before_setup(tmp_path, capsys, source):
    home = tmp_path / "home"
    target = cli.claude_code_plugin_dir().name
    args = ["protect", target, "--scope", str(tmp_path), "--home", str(home), "--json"]
    if source == "profile":
        profile = tmp_path / "ARDUR.md"
        profile.write_text(f"Duration: {LIMIT + 1}\n")
        args.extend(["--profile", str(profile), "--max-duration-s", "60"])
    else:
        args.extend([source, str(LIMIT + 1)])
    rc = cli.main(args)
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["ok"] is False
    assert result["agent"] == target
    assert result["error"] == result["condition"] == "passport_lifetime_exceeded"
    assert source in result["detail"]
    assert result["next_steps"]
    assert not home.exists()
