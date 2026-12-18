"""Public key publication, signing-time repair and read-only consumers."""

import io
import json
import os
import stat
import sys

import pytest

from vibap import cli, passport
from vibap.posture_index import _load_public_key_read_only


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_failed_publication_keeps_old_key(tmp_path, monkeypatch):
    public = tmp_path / "passport_public.pem"
    public.write_bytes(b"original")

    def fail_publish(source, destination):
        assert destination == public
        assert public.read_bytes() == b"original"
        raise OSError("publication failed")

    monkeypatch.setattr(os, "replace", fail_publish)
    with pytest.raises(OSError, match="publication failed"):
        passport._publish_key(public, b"replacement", 0o644, replace=True)
    assert public.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [public]


@pytest.fixture
def secret_volume(tmp_path):
    keys = tmp_path / "secret"
    version = keys / "..timestamp"
    version.mkdir(parents=True)
    private, expected = passport.generate_keypair(keys_dir=tmp_path)
    public = keys / "passport_public.pem"
    target = (tmp_path / public.name).rename(version / public.name)
    target.chmod(0o666)
    (keys / "..data").symlink_to(version.name)
    public.symlink_to("..data/passport_public.pem")
    return keys, target, private, expected


def test_secret_public_key_readers(secret_volume, capsys):
    keys, target, _, expected = secret_volume
    target.parent.chmod(0o770)
    assert passport.load_public_key(keys).public_numbers() == expected.public_numbers()
    assert str(target.parent) in capsys.readouterr().err
    key, warning = _load_public_key_read_only(keys)
    assert warning is None
    assert key.public_numbers() == expected.public_numbers()
    assert mode(target) == 0o666
    assert not (keys / "passport_private.pem").exists()


def test_secret_public_key_verify_and_report(secret_volume, example_mission, capsys):
    keys, target, private, _ = secret_volume
    token = passport.issue_passport(example_mission, private)
    assert cli.main(["verify", "--token", token, "--keys-dir", str(keys)]) == 0
    capsys.readouterr()
    args = [
        "gemini-cli-report",
        "--home",
        str(keys.parent),
        "--chain-dir",
        str(keys.parent / "chains"),
        "--keys-dir",
        str(keys),
        "--json",
    ]
    assert cli.main(args) == 0
    json.loads(capsys.readouterr().out)
    assert (keys / target.name).is_symlink()
    assert mode(target) == 0o666
    assert not (keys / "passport_private.pem").exists()


def test_secret_public_key_must_resolve_to_regular_file(secret_volume):
    keys, target, _, _ = secret_volume
    target.unlink()
    os.mkfifo(target)
    with pytest.raises(ValueError, match="regular file"):
        passport.load_existing_public_key(keys)


def test_signing_never_repairs_link_target(secret_volume):
    keys, target, _, expected = secret_volume
    private = keys / "passport_private.pem"
    (keys.parent / private.name).rename(private)
    passport.load_private_key(keys)
    passport.load_existing_private_key(keys)
    _, public = passport.generate_keypair(keys_dir=keys)
    assert public.public_numbers() == expected.public_numbers()
    assert mode(target) == 0o666
    assert (keys / target.name).is_symlink()


@pytest.mark.parametrize("failure", ["EROFS", "EPERM", "unreadable", "missing"])
def test_optional_public_repair(tmp_path, monkeypatch, capsys, failure):
    import errno

    key, _ = passport.generate_keypair(keys_dir=tmp_path)
    path = tmp_path / "passport_public.pem"
    path.chmod(0o664)
    if failure == "missing":
        path.unlink()
    elif failure == "unreadable":
        path.chmod(0)
    else:

        def refuse(fd, mode):
            raise OSError(getattr(errno, failure), failure)

        monkeypatch.setattr(os, "fchmod", refuse)
    for load in (passport.load_private_key, passport.load_existing_private_key):
        if failure == "unreadable" and os.geteuid() != 0:
            with pytest.raises(passport.PassportKeyError, match="Cannot check"):
                load(tmp_path)
            continue
        loaded = load(tmp_path)
        assert loaded.public_key().public_numbers() == key.public_key().public_numbers()
    if failure in ("EROFS", "EPERM"):
        passport.generate_keypair(keys_dir=tmp_path)
        assert mode(path) == 0o664
        assert capsys.readouterr().err.count("passport_public.pem") == 1


@pytest.mark.parametrize("stderr", ["open", "closed", "broken"])
def test_hook_repair_notice_keeps_stdout_json(tmp_path, monkeypatch, capsys, stderr):
    private, _ = passport.generate_keypair(keys_dir=tmp_path)
    mission = passport.MissionPassport(
        agent_id="test", mission="read", allowed_tools=["Read"], resource_scope=["**"]
    )
    monkeypatch.setenv(
        "ARDUR_MISSION_PASSPORT", passport.issue_passport(mission, private)
    )
    monkeypatch.setenv("ARDUR_CC_HOOK_DIR", str(tmp_path / "chain"))
    event = {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / "one")}}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(event)))
    public = tmp_path / "passport_public.pem"
    public.chmod(0o666)
    if stderr != "open":
        tmp_path.chmod(0o770)
        broken = io.StringIO()
        broken.close()
        monkeypatch.setattr(sys, "stderr", None if stderr == "closed" else broken)
    assert cli.main(["claude-code-hook", "pre", "--keys-dir", str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["continue"] is True
    if stderr == "open":
        assert captured.err.count("passport_public.pem") == 1
    assert mode(public) == 0o644


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077, 0o777])
def test_publish_complete_key_under_umask(tmp_path, mask):
    keys = tmp_path / "nested" / "keys"
    public = keys / "passport_public.pem"
    previous = os.umask(mask)
    try:
        passport.generate_keypair(keys_dir=keys)
        assert mode(keys.parent) == mode(keys) == 0o700
        assert mode(keys / "passport_private.pem") == 0o600
        assert mode(public) == 0o644
        # An already open reader must keep seeing the whole old key.
        with public.open("rb") as reader:
            before = public.read_bytes()
            passport.generate_keypair(force=True, keys_dir=keys)
            assert reader.read() == before
            assert public.read_bytes() != before
            assert mode(public) == 0o644
    finally:
        os.umask(previous)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux chmod fallback")
@pytest.mark.parametrize("mask", [0o277, 0o777])
def test_restore_owner_bits_without_nofollow_chmod(tmp_path, monkeypatch, mask):
    chmod = os.chmod

    def limited_chmod(*args, **kwargs):
        if not kwargs.get("follow_symlinks", True):
            raise NotImplementedError
        return chmod(*args, **kwargs)

    monkeypatch.setattr(os, "chmod", limited_chmod)
    keys = tmp_path / "keys"
    previous = os.umask(mask)
    try:
        passport._mkdir_keys(keys)
    finally:
        os.umask(previous)
    assert mode(keys) == 0o700


@pytest.mark.parametrize("force", [False, True])
def test_public_symlink_rejected_before_private_key_changes(tmp_path, force):
    passport.generate_keypair(keys_dir=tmp_path)
    private = tmp_path / "passport_private.pem"
    public = tmp_path / "passport_public.pem"
    target = tmp_path / "target"
    public.rename(target)
    public.symlink_to(target)
    if not force:
        private.unlink()
    original = private.stat() if force else None
    target_info = target.stat()
    with pytest.raises((ValueError, OSError)):
        passport.generate_keypair(force=force, keys_dir=tmp_path)
    assert public.is_symlink()
    assert target.stat() == target_info
    if force:
        assert private.stat() == original
    else:
        assert not private.exists()
    target.unlink()
    with pytest.raises((ValueError, OSError)):
        passport.generate_keypair(keys_dir=tmp_path)
    assert not target.exists()


@pytest.mark.parametrize(
    "load",
    [
        passport.generate_keypair,
        passport.load_private_key,
        passport.load_existing_private_key,
    ],
)
def test_only_signing_repairs_owned_key_once(tmp_path, capsys, example_mission, load):
    private, _ = passport.generate_keypair(keys_dir=tmp_path)
    public = tmp_path / "passport_public.pem"
    public.chmod(0o762)
    token = passport.issue_passport(example_mission, private)
    assert cli.main(["verify", "--token", token, "--keys-dir", str(tmp_path)]) == 0
    passport.load_report_public_key(tmp_path, evidence_present=True)
    assert mode(public) == 0o762
    capsys.readouterr()
    load(keys_dir=tmp_path)
    load(keys_dir=tmp_path)
    assert mode(public) == 0o740
    captured = capsys.readouterr()
    assert captured.out == ""
    assert len(captured.err.splitlines()) == 1
    assert "passport_public.pem" in captured.err


@pytest.mark.parametrize("command", ["gemini-cli-report", "codex-app-server-report"])
def test_empty_report_does_not_create_keys(tmp_path, command, capsys):
    keys = tmp_path / "keys"
    args = [
        command,
        "--home",
        str(tmp_path),
        "--chain-dir",
        str(tmp_path / "chains"),
        "--keys-dir",
        str(keys),
        "--json",
    ]
    assert cli.main(args) == 0
    json.loads(capsys.readouterr().out)
    assert not keys.exists()


@pytest.mark.parametrize("permissions", [0o770, 0o777, 0o1777])
def test_shared_directory_warning_preserves_mode(tmp_path, permissions, capsys):
    tmp_path.chmod(permissions)
    passport.generate_keypair(keys_dir=tmp_path)
    assert mode(tmp_path) == permissions
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "700" in captured.err
    assert ("sticky" in captured.err) == bool(permissions & stat.S_ISVTX)


@pytest.mark.skipif(os.geteuid() == 0, reason="requires a non-root directory owner")
def test_foreign_directory_owner_warned_and_file_untouched(
    tmp_path, monkeypatch, capsys
):
    passport.generate_keypair(keys_dir=tmp_path)
    public = tmp_path / "passport_public.pem"
    public.chmod(0o666)
    # Simulate a different effective user without changing process privileges.
    monkeypatch.setattr(os, "geteuid", lambda: tmp_path.stat().st_uid + 1)
    passport.generate_keypair(keys_dir=tmp_path)
    assert mode(public) == 0o666
    assert "owner" in capsys.readouterr().err
