"""Issuance must respect the verifier's past-issuance window."""

import json
import time

import pytest

from vibap import cli, run_bridge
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


def _assert_lifetime_hint(result, command, hint):
    (step,) = result["next_steps"]
    assert step["command"] == command
    assert step["detail"] == hint
    assert "Provide a positive integer" not in json.dumps(result["next_steps"])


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
    _assert_lifetime_hint(
        result,
        f"ardur issue --agent-id <agent-id> --mission <mission> {flag} <seconds> --keys-dir <keys-dir>",
        f"Pass at most {LIMIT} seconds for {flag}.",
    )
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


@pytest.mark.parametrize(
    "source", ["ttl_s", "max_duration_s", "budget.max_duration_s", "expires_at"]
)
def test_start_rejects_long_mission_file_lifetime(
    tmp_path, capsys, monkeypatch, source
):
    mission = {"agent_id": "agent", "mission": "read"}
    hint = f"Lower {source} in the mission file to {LIMIT} seconds or less."
    if source == "expires_at":
        mission["issued_at"] = int(time.time())
        mission["expires_at"] = mission["issued_at"] + LIMIT + 1
        hint = (
            f"Lower expires_at in the mission file to at most {LIMIT} seconds "
            "after issued_at (or the current time if issued_at is absent)."
        )
    elif source == "budget.max_duration_s":
        mission["budget"] = {"max_duration_s": LIMIT + 1}
    else:
        mission[source] = LIMIT + 1
    path = tmp_path / "mission.json"
    path.write_text(json.dumps(mission))
    monkeypatch.setattr(cli, "generate_keypair", lambda **kw: pytest.fail("key setup"))
    assert cli.main(["start", "--mission", str(path)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False
    assert result["error_code"] == result["condition"] == "passport_lifetime_exceeded"
    assert source.removeprefix("budget.") in result["detail"]
    assert result["next_steps"]
    _assert_lifetime_hint(
        result,
        "ardur start --mission <mission.json> --keys-dir <keys-dir> "
        "--state-dir <state-dir> --log-path <audit-log>",
        hint,
    )


def test_run_governed_rejects_long_duration_before_home_creation(tmp_path, monkeypatch):
    monkeypatch.setattr(run_bridge.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(
        run_bridge.subprocess, "Popen", lambda *a, **kw: pytest.fail("run started")
    )
    with pytest.raises(ValueError) as exc:
        run_bridge.run_governed(
            command=["echo"],
            max_duration_s=LIMIT + 1,
            enable_kernel_correlation=False,
        )
    assert list(tmp_path.iterdir()) == []
    assert "Passport lifetime from max_duration_s" in str(exc.value)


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
    assert result["next_steps"][0]["action"] == "provide_valid_max_duration_s"
    _assert_lifetime_hint(
        result,
        "ardur run --mission <mission> --max-duration-s <seconds> -- <command>",
        f"Pass at most {LIMIT} seconds for --max-duration-s.",
    )


@pytest.mark.parametrize("source", ["--ttl-s", "--max-duration-s", "profile"])
def test_protect_rejects_long_lifetime_before_setup(tmp_path, capsys, source):
    home = tmp_path / "home"
    target = cli.claude_code_plugin_dir().name
    args = ["protect", target, "--scope", str(tmp_path), "--home", str(home)]
    if source == "profile":
        profile = tmp_path / "ARDUR.md"
        profile.write_text(f"Duration: {LIMIT + 1}\n")
        args.extend(["--profile", str(profile), "--max-duration-s", "60"])
        command = f"ardur protect {target} --profile <profile-file>"
        hint = "Lower Duration in the profile to 30d or less."
    else:
        args.extend([source, str(LIMIT + 1)])
        command = f"ardur protect {target} --scope <your-project> {source} <seconds>"
        hint = f"Pass at most {LIMIT} seconds for {source}."
    rc = cli.main([*args, "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["ok"] is False
    assert result["agent"] == target
    assert result["error"] == result["condition"] == "passport_lifetime_exceeded"
    assert source in result["detail"]
    assert result["next_steps"]
    _assert_lifetime_hint(result, command, hint)
    assert not home.exists()

    assert cli.main(args) == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.endswith(f"Next steps:\n1. {command}\n   {hint}\n")
    assert "Provide a positive integer" not in captured.out
    assert not home.exists()


def test_protect_nonpositive_ttl_keeps_both_hints(tmp_path, capsys):
    target = cli.claude_code_plugin_dir().name
    args = ["protect", target, "--scope", str(tmp_path), "--ttl-s", "0", "--json"]
    assert cli.main(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["error"] == "protect_budget_ttl_invalid"
    command = f"ardur protect {target} --scope <your-project>"
    assert result["next_steps"] == [
        {
            "action": "pass_valid_ttl",
            "command": f"{command} --ttl-s <positive-integer>",
            "detail": "Provide a positive integer for --ttl-s.",
        },
        {
            "action": "omit_ttl",
            "command": command,
            "detail": "Omit --ttl-s to use the --max-duration-s value as the token TTL.",
        },
    ]
