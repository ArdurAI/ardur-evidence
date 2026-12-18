"""Regression tests for local signing identity and public-only verification."""

import errno
import json
import multiprocessing
import os
import stat
from concurrent.futures import ProcessPoolExecutor

import pytest

from vibap import cli, passport, personal_hub, proxy as proxy_module
from vibap.proxy import GovernanceProxy
from vibap.receipt import receipt_key_id

PRIVATE = "passport_private.pem"
PUBLIC = "passport_public.pem"


def _snapshot(keys):
    return {
        p.name: (p.stat().st_ino, p.stat().st_mode, p.read_bytes())
        for p in keys.iterdir()
    }


def _mismatch(keys):
    other = keys.parent / "other"
    passport.generate_keypair(keys_dir=other)
    (other / PUBLIC).replace(keys / PUBLIC)


def test_missing_public_restores_identity(tmp_path, example_mission):
    private, public = passport.generate_keypair(keys_dir=tmp_path)
    token = passport.issue_passport(example_mission, private)
    before = _snapshot(tmp_path)
    (tmp_path / PUBLIC).unlink()
    passport.load_existing_private_key(tmp_path)
    assert not (tmp_path / PUBLIC).exists()
    restored = passport.load_public_key(tmp_path)
    after = _snapshot(tmp_path)
    assert after[PRIVATE] == before[PRIVATE]
    assert after[PUBLIC][2] == before[PUBLIC][2]
    assert stat.S_IMODE(after[PUBLIC][1]) == 0o644
    assert receipt_key_id(restored) == receipt_key_id(public)
    assert passport.verify_passport(token, restored)


def test_fresh_then_reuse(tmp_path):
    keys = tmp_path / "keys"
    private = passport.load_private_key(keys)
    before = _snapshot(keys)
    assert set(before) == {PRIVATE, PUBLIC}
    _, public = passport.generate_keypair(keys_dir=keys)
    assert receipt_key_id(private.public_key()) == receipt_key_id(public)
    passport.load_private_key(keys)
    passport.load_existing_private_key(keys)
    assert _snapshot(keys) == before


def test_truthy_argument_cannot_rotate_keys(tmp_path):
    passport.generate_keypair(keys_dir=tmp_path)
    before = _snapshot(tmp_path)
    with pytest.raises(TypeError, match="force"):
        passport.generate_keypair(force="false", keys_dir=tmp_path)
    assert _snapshot(tmp_path) == before


def test_public_only_is_for_verification(tmp_path, example_mission, capsys):
    private, public = passport.generate_keypair(keys_dir=tmp_path)
    token = passport.issue_passport(example_mission, private)
    (tmp_path / PRIVATE).unlink()
    before = _snapshot(tmp_path)
    assert receipt_key_id(passport.load_public_key(tmp_path)) == receipt_key_id(public)
    for load in (passport.generate_keypair, passport.load_private_key):
        with pytest.raises(passport.PassportKeyError, match="missing"):
            load(keys_dir=tmp_path)
    args = ["--token", token, "--keys-dir", str(tmp_path)]
    assert cli.main(["verify", *args]) == cli.verify_main(args) == 0
    capsys.readouterr()
    assert _snapshot(tmp_path) == before


def test_mismatch_blocks_signing_and_preserves_both_files(tmp_path):
    keys = tmp_path / "keys"
    passport.generate_keypair(keys_dir=keys)
    _mismatch(keys)
    (keys / PUBLIC).chmod(0o664)
    before = _snapshot(keys)
    for load in (
        passport.generate_keypair,
        passport.load_private_key,
        passport.load_existing_private_key,
    ):
        with pytest.raises(passport.PassportKeyError) as error:
            load(keys_dir=keys)
        assert str(error.value) == (
            "passport_private.pem and passport_public.pem do not match. "
            "Restore the trusted pair or see ardur recover-public-key --help."
        )
    assert _snapshot(keys) == before


def test_publication_race_checks_winner(tmp_path, monkeypatch):
    keys = tmp_path / "keys"
    passport.generate_keypair(keys_dir=keys)
    (keys / PUBLIC).unlink()
    before = (keys / PRIVATE).read_bytes()
    publish = passport._publish_public
    other = tmp_path / "other"
    passport.generate_keypair(keys_dir=other)
    unexpected = (other / PUBLIC).read_bytes()

    def concurrent_publish(path, key, *, replace):
        (other / PUBLIC).rename(path)
        publish(path, key, replace=replace)

    monkeypatch.setattr(passport, "_publish_public", concurrent_publish)
    with pytest.raises(passport.PassportKeyError, match="do not match"):
        passport.generate_keypair(keys_dir=keys)
    assert (keys / PRIVATE).read_bytes() == before
    assert (keys / PUBLIC).read_bytes() == unexpected


def test_recovery_requires_private_and_absent_public(tmp_path, capsys):
    keys = tmp_path / "keys"
    args = ["recover-public-key", "--keys-dir", str(keys)]
    assert cli.main(args) == 1
    assert not keys.exists()
    _, public = passport.generate_keypair(keys_dir=keys)
    _mismatch(keys)
    before = _snapshot(keys)
    assert cli.main(args) == 1
    assert _snapshot(keys) == before
    (keys / PUBLIC).rename(tmp_path / "backup")
    capsys.readouterr()
    assert cli.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"]
    assert result["spki_fingerprint"] == receipt_key_id(public)
    assert _snapshot(keys)[PRIVATE] == before[PRIVATE]
    restored = passport.load_existing_public_key(keys)
    assert receipt_key_id(restored) == receipt_key_id(public)
    assert cli.main(args) == 1


@pytest.mark.parametrize("force", [False, True])
def test_private_link_is_never_written(tmp_path, force):
    target = tmp_path / "target"
    (tmp_path / PRIVATE).symlink_to(target)
    with pytest.raises(passport.PassportKeyError):
        passport.generate_keypair(keys_dir=tmp_path, force=force)
    assert not target.exists()
    assert not (tmp_path / PUBLIC).exists()


@pytest.mark.parametrize("mounted", [False, True])
def test_setup_and_hub_identity(tmp_path, monkeypatch, capsys, mounted):
    keys = tmp_path / "keys"
    keys.mkdir()
    if mounted:
        version = keys / "..version"
        _, expected = passport.generate_keypair(keys_dir=version)
        (version / PRIVATE).chmod(0o400)
        (keys / "..data").symlink_to(version.name)
        (keys / PRIVATE).symlink_to(f"..data/{PRIVATE}")
        before = _snapshot(version)
    monkeypatch.setattr(personal_hub, "_write_launch_agent", lambda *_: tmp_path)
    assert cli.main(["setup", "--home", str(tmp_path)]) == 0
    capsys.readouterr()
    assert not (keys / PUBLIC).exists()
    hub = personal_hub.PersonalHub(tmp_path)
    original = receipt_key_id(hub.public_key)
    assert (
        receipt_key_id(passport.load_existing_private_key(keys).public_key())
        == original
    )
    passport.check_existing_keypair(keys)
    args = ["--keys-dir", str(keys)]
    assert cli.main(["issue", "--agent-id", "test", "--mission", "read", *args]) == 0
    token = json.loads(capsys.readouterr().out)["token"]
    assert cli.main(["verify", "--token", token, *args]) == 0
    if mounted:
        assert original == receipt_key_id(expected)
        with pytest.raises(passport.PassportKeyError):
            passport.generate_keypair(force=True, keys_dir=keys)
        assert (keys / PRIVATE).is_symlink()
        assert _snapshot(version) == before
    else:
        passport.generate_keypair(force=True, keys_dir=keys)
        assert receipt_key_id(hub.private_key.public_key()) == original
        assert receipt_key_id(personal_hub.PersonalHub(tmp_path).public_key) != original


@pytest.mark.parametrize("kind", ["dangling", "directory", "loop", "loose", "fifo"])
def test_invalid_private_link_fails_closed(tmp_path, kind):
    target = tmp_path / "target"
    if kind == "directory":
        target.mkdir()
    elif kind == "loop":
        target.symlink_to(PRIVATE)
    elif kind == "fifo":
        os.mkfifo(target)
    elif kind == "loose":
        passport.generate_keypair(keys_dir=tmp_path)
        (tmp_path / PRIVATE).rename(target)
        target.chmod(0o640)
    private = tmp_path / PRIVATE
    private.symlink_to(target.name)
    for load in (
        passport.generate_keypair,
        passport.load_existing_private_key,
        passport.check_existing_keypair,
    ):
        with pytest.raises(passport.PassportKeyError):
            load(keys_dir=tmp_path)
    assert private.is_symlink()
    if kind == "loose":
        assert stat.S_IMODE(target.stat().st_mode) == 0o640
    else:
        assert not (tmp_path / PUBLIC).exists()


@pytest.mark.parametrize(
    "failure", [None, "EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "ENOSYS"]
)
def test_publication_sync_order_and_exclusive_create(tmp_path, monkeypatch, failure):
    events = []
    link, fsync = os.link, os.fsync

    def publish(source, destination):
        events.append("link")
        if failure:
            raise OSError(getattr(errno, failure), failure)
        link(source, destination)

    def sync(fd):
        events.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        fsync(fd)

    monkeypatch.setattr(os, "link", publish)
    monkeypatch.setattr(os, "fsync", sync)
    passport.generate_keypair(keys_dir=tmp_path)
    per_key = ["file", "link"] + (["file"] if failure else []) + ["directory"]
    assert events == per_key * 2
    before = _snapshot(tmp_path)
    assert set(before) == {PRIVATE, PUBLIC}
    assert stat.S_IMODE(before[PRIVATE][1]) == 0o600
    assert stat.S_IMODE(before[PUBLIC][1]) == 0o644
    passport.load_existing_private_key(tmp_path)
    with pytest.raises(FileExistsError):
        passport._publish_key(tmp_path / PRIVATE, b"replacement", 0o600)
    assert _snapshot(tmp_path) == before


def test_directory_sync_failure_warns_once_and_keeps_pair(
    tmp_path, monkeypatch, capsys
):
    fsync = os.fsync

    def sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "directory sync unsupported")
        fsync(fd)

    monkeypatch.setattr(os, "fsync", sync)
    _, public = passport.generate_keypair(keys_dir=tmp_path)
    assert capsys.readouterr().err.count("could not sync the key directory") == 1
    assert set(tmp_path.iterdir()) == {tmp_path / PRIVATE, tmp_path / PUBLIC}
    private = passport.load_existing_private_key(tmp_path)
    assert receipt_key_id(private.public_key()) == receipt_key_id(public)


def test_directory_open_failure_warns_once_and_keeps_pair(
    tmp_path, monkeypatch, capsys
):
    real_open = os.open

    def opener(path, flags, *args, **kwargs):
        if flags & getattr(os, "O_DIRECTORY", 0) and str(path) == str(tmp_path):
            raise PermissionError(errno.EACCES, "directory not readable")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", opener)
    _, public = passport.generate_keypair(keys_dir=tmp_path)
    assert capsys.readouterr().err.count("could not sync the key directory") == 1
    assert set(tmp_path.iterdir()) == {tmp_path / PRIVATE, tmp_path / PUBLIC}
    monkeypatch.setattr(os, "open", real_open)
    private = passport.load_existing_private_key(tmp_path)
    assert receipt_key_id(private.public_key()) == receipt_key_id(public)


@pytest.mark.parametrize("failure", ["temp", "link", "fallback"])
def test_failed_publication_cleanup(tmp_path, monkeypatch, failure):
    def publish(*args):
        raise OSError(errno.EIO if failure == "link" else errno.EXDEV, "link")

    def sync(fd):
        nonlocal calls
        calls += 1
        if calls == {"temp": 1, "link": 0, "fallback": 2}[failure]:
            raise OSError(errno.EIO, failure)

    calls = 0
    monkeypatch.setattr(os, "link", publish)
    monkeypatch.setattr(os, "fsync", sync)
    with pytest.raises(OSError, match=failure):
        passport._publish_key(tmp_path / PRIVATE, b"complete", 0o600)
    assert not list(tmp_path.iterdir())


def test_stale_cleanup_only_removes_owned_abandoned_key_temps(tmp_path, monkeypatch):
    def temp(digit):
        return tmp_path / f".ardur-passport-123-{digit * 32}.tmp"

    def gone(pid, signal):
        assert (pid, signal) == (123, 0)
        raise ProcessLookupError

    passport.generate_keypair(keys_dir=tmp_path)
    temp("a").touch()
    temp("b").symlink_to(PRIVATE)
    temp("c").mkdir()
    (tmp_path / ".ardur-passport-123-other.tmp").touch()
    (tmp_path / "tmpother").touch()
    before = set(tmp_path.iterdir())
    with monkeypatch.context() as patch:
        patch.setattr(os, "kill", lambda *_: None)
        passport.generate_keypair(keys_dir=tmp_path)
        assert set(tmp_path.iterdir()) == before
        patch.setattr(os, "kill", gone)
        patch.setattr(os, "geteuid", lambda: tmp_path.stat().st_uid + 1)
        passport.generate_keypair(keys_dir=tmp_path)
        assert set(tmp_path.iterdir()) == before
    monkeypatch.setattr(os, "kill", gone)
    passport.generate_keypair(keys_dir=tmp_path)
    assert set(tmp_path.iterdir()) == before - {temp("a")}


def _start(keys, barrier):
    barrier.wait(timeout=20)
    return receipt_key_id(passport.load_public_key(keys))


@pytest.mark.parametrize("existing_private", [False, True])
def test_concurrent_start(tmp_path, existing_private):
    if existing_private:
        _, public = passport.generate_keypair(keys_dir=tmp_path)
        (tmp_path / PUBLIC).unlink()
        before = (tmp_path / PRIVATE).read_bytes()
    ctx = multiprocessing.get_context("spawn")
    with ctx.Manager() as manager, ProcessPoolExecutor(2, mp_context=ctx) as pool:
        barrier = manager.Barrier(2)
        results = [pool.submit(_start, tmp_path, barrier) for _ in range(2)]
        ids = {result.result(timeout=30) for result in results}
    assert ids == {receipt_key_id(passport.load_existing_public_key(tmp_path))}
    passport.load_existing_private_key(tmp_path)
    assert set(_snapshot(tmp_path)) == {PRIVATE, PUBLIC}
    if existing_private:
        assert ids == {receipt_key_id(public)}
        assert (tmp_path / PRIVATE).read_bytes() == before


def test_cli_refuses_mismatch_before_signing(tmp_path, example_mission, capsys):
    keys = tmp_path / "keys"
    state = tmp_path / "state"
    log = tmp_path / "receipts.jsonl"
    log.touch()
    private, _ = passport.generate_keypair(keys_dir=keys)
    proxy = GovernanceProxy(keys_dir=keys, state_dir=state, log_path=tmp_path / "log")
    session = proxy.start_session(passport.issue_passport(example_mission, private))
    _mismatch(keys)
    before = _snapshot(keys)
    key_args = ["--keys-dir", str(keys)]
    home = ["--home", str(tmp_path)]
    commands = [
        ["issue", "--agent-id", "test", "--mission", "read", *key_args],
        ["start", "--no-tls", "--no-require-auth", *key_args],
        ["attest", "--session", session.jti, "--state-dir", str(state), *key_args],
        ["anchor", "--backend", "rekor-v1", "--receipt-log", str(log), *key_args],
        ["setup", *home],
        ["doctor", *home],
        ["hub", "--no-tls", *home],
        ["run", *home, "--mission", "read", "--json", "--", "unused"],
    ]
    capsys.readouterr()
    assert proxy_module.main(key_args) == 1
    assert "do not match" in json.loads(capsys.readouterr().out)["message"]
    for argv in commands:
        assert cli.main(argv) != 0, argv[0]
        captured = capsys.readouterr()
        out = captured.err if argv[0] == "run" else captured.out
        assert PRIVATE in out and PUBLIC in out, argv[0]
        assert "do not match" in out and "BEGIN" not in out
        assert _snapshot(keys) == before
