"""Journal operations for hook producers. Callers hold the trace lock."""

from __future__ import annotations

import fcntl
import hashlib
import os
import secrets
import stat
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterator, Mapping, Pattern

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from . import receipt
from ._diagnostics import warn
from .receipt import (
    MAX_INPUT_BYTES,
    MAX_JOURNAL_ENTRIES,
    MAX_JWS_BYTES as MAX_TOKEN_BYTES,
    check_receipt_size,
    verify_receipt,
)

if TYPE_CHECKING:
    from .proxy import PolicyEvent


class JournalFullError(ValueError):
    """No room for this phase. Never include the journal path or token."""

    def __init__(self) -> None:
        super().__init__(
            "receipt journal full for this call. Start a new passport or trace."
        )


# Leave space for concurrent completions and lifecycle events, including
# at least one maximum-size token and its newline on a byte-heavy trace.
RESERVED_ENTRIES = 32


def check_pre_capacity(entries: int, size: int) -> None:
    if (
        entries > MAX_JOURNAL_ENTRIES - RESERVED_ENTRIES
        or size > MAX_INPUT_BYTES - MAX_TOKEN_BYTES - 1
    ):
        raise JournalFullError()


def journal_opener(path: str, flags: int) -> int:
    """Refuse symlinks and non-regular files, including on append."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("receipt journal is not a regular file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _charges_call(verdict: str, outcomes: list[dict[str, Any]]) -> bool:
    # A user can approve a prompt. Reserve its budget even if no post event arrives.
    return verdict == "compliant" or (
        verdict == "insufficient_evidence"
        and any(item.get("backend") == "protect_ask" for item in outcomes)
    )


def _hook_session_state(
    *,
    passport_claims: Mapping[str, Any],
    tool_call_count: int,
    by_class: Mapping[str, int],
    delegated_budget_reserved: int = 0,
) -> dict[str, Any]:
    try:
        issued_at = float(passport_claims.get("iat", time.time()))
    except (TypeError, ValueError):
        issued_at = time.time()
    return {
        "tool_call_count": tool_call_count,
        "tool_call_count_by_class": dict(by_class),
        "side_effect_counts": dict(by_class),
        "delegated_budget_reserved": max(0, int(delegated_budget_reserved)),
        "elapsed_s": max(0.0, time.time() - issued_at),
    }


def read_journal_unlocked(
    journal: Path, *, max_bytes: int, max_receipts: int
) -> tuple[bytes, list[str]]:
    try:
        stream = open(journal, "rb", opener=journal_opener)
    except FileNotFoundError:
        return b"", []
    with stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("receipt chain exceeds the verification limit")
    tokens = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
    if len(tokens) > max_receipts:
        raise ValueError("receipt chain has too many receipts")
    if not tokens:
        raise ValueError("existing receipt chain is empty")
    return raw, tokens


def verified_usage_by_class(
    tokens: list[str],
    public_key: ec.EllipticCurvePublicKey,
    grant_id: str,
) -> dict[str, int]:
    """Mixed journals charge pre-call decisions only."""
    return _usage_by_class(receipt.verify_chain(tokens, public_key, verify_expiry=False), grant_id)


def _usage_by_class(
    receipts: list[dict[str, Any]], grant_id: str, *, decision_trace: str | None = None
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for claim in receipts:
        if decision_trace is not None:
            if claim["trace_id"] != decision_trace:
                raise ValueError("receipt trace mismatch")
            if claim["grant_id"] != grant_id:
                raise ValueError("receipt grant mismatch")
        elif not claim["step_id"].endswith(":pre"):
            continue
        if claim["grant_id"] != grant_id or not _charges_call(
            claim["verdict"], claim.get("policy_decisions", [])
        ):
            continue
        side_effect = claim.get("side_effect_class", "none")
        counts[side_effect] = counts.get(side_effect, 0) + 1
    return counts


def host_grant_dir(root: Path, grant_id: str) -> Path:
    """Keep the signed traces themselves as the grant's sole usage ledger."""
    directory = root / hashlib.sha256(grant_id.encode("utf-8")).hexdigest()
    if directory.is_symlink():
        raise ValueError("invalid grant directory")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


@contextmanager
def locked_host_journals(trace_lock_path: Path) -> Iterator[None]:
    """Always acquire grant before trace, through the decision and append."""
    root = trace_lock_path.parent.parent
    with (
        open(root / ".usage.lock", "a+b", opener=journal_opener) as usage_lock,
        open(trace_lock_path, "a+b", opener=journal_opener) as trace_lock,
    ):
        fcntl.flock(usage_lock, fcntl.LOCK_EX)
        fcntl.flock(trace_lock, fcntl.LOCK_EX)
        yield


def verified_host_session(
    journal: Path,
    trace_id: str,
    public_key: ec.EllipticCurvePublicKey,
    claims: Mapping[str, Any],
    *,
    trace_pattern: Pattern[str],
    trace_dir_id: Callable[[str], str],
) -> dict[str, Any]:
    """Read only sibling traces under this verified passport's directory."""
    # A caller may have waited for another process past passport expiry.
    if time.time() >= int(claims["exp"]):
        raise ValueError("passport expired while waiting for grant lock")
    root = journal.parent.parent
    counts: Counter[str] = Counter()
    for directory in root.iterdir():
        if not trace_pattern.fullmatch(directory.name):
            continue
        if directory.is_symlink():
            raise ValueError("invalid trace directory")
        _, tokens = read_journal_unlocked(
            directory / journal.name,
            max_bytes=MAX_INPUT_BYTES,
            max_receipts=MAX_JOURNAL_ENTRIES,
        )
        if not tokens:
            continue
        receipts = receipt.verify_chain(tokens, public_key, verify_expiry=False)
        expected = trace_id if directory == journal.parent else receipts[0]["trace_id"]
        if trace_dir_id(expected) != directory.name:
            raise ValueError("receipt directory mismatch")
        counts.update(_usage_by_class(receipts, claims["jti"], decision_trace=expected))
    return _hook_session_state(
        passport_claims=claims, tool_call_count=sum(counts.values()), by_class=counts
    )


def append_receipt_unlocked(journal: Path, token: str, *, pre: bool = False) -> str:
    """Check before opening the file or creating a pending anchor."""
    check_receipt_size(token)
    line = token.strip().encode("ascii") + b"\n"
    with open(journal, "a+b", opener=journal_opener) as stream:
        size = stream.tell()
        if size:
            stream.seek(-1, os.SEEK_END)
            if stream.read(1) != b"\n":
                line = b"\n" + line
        size += len(line)
        if size > MAX_INPUT_BYTES:
            raise JournalFullError()
        # Count delimiters in bounded chunks, including a missing final LF.
        count = line.count(b"\n")
        stream.seek(0)
        for chunk in iter(lambda: stream.read(128 * 1024), b""):
            count += chunk.count(b"\n")
            if count > MAX_JOURNAL_ENTRIES:
                raise JournalFullError()
        if pre:
            check_pre_capacity(count, size)
        stream.write(line)
    from .transparency import queue_receipt_anchor_best_effort

    queue_receipt_anchor_best_effort(token, journal)
    if count * 10 < MAX_JOURNAL_ENTRIES * 9 and size * 10 < MAX_INPUT_BYTES * 9:
        return ""
    message = (
        f"ardur: receipt journal nearly full ({count}/{MAX_JOURNAL_ENTRIES} "
        f"entries, {size}/{MAX_INPUT_BYTES} bytes). Start a new passport or trace."
    )
    warn(message)
    return message if pre else ""


def last_token_unlocked(journal: Path) -> bytes:
    """Read one complete compact JWS, never a suffix of a long line."""
    try:
        stream = open(journal, "rb", opener=journal_opener)
    except FileNotFoundError:
        return b""
    with stream:
        size = stream.seek(0, os.SEEK_END)
        window = 4096
        while True:
            start = max(0, size - window)
            stream.seek(start)
            tail = stream.read(size - start).rstrip()
            boundary = tail.rfind(b"\n")
            if boundary >= 0 or start == 0:
                token = tail[boundary + 1 :].strip()
                if len(token) <= MAX_TOKEN_BYTES:
                    return token
                break
            if window >= MAX_TOKEN_BYTES + 2:
                break
            window = min(2 * window, MAX_TOKEN_BYTES + 2)
    raise ValueError("receipt journal tail exceeds the verification limit")


def chain_parent_unlocked(
    journal: Path, private_key: ec.EllipticCurvePrivateKey, trace_id: str
) -> tuple[str | None, str]:
    """Bind the parent hash and nonce to the same bytes.

    One trace journal is one run, including sessions sharing a passport.
    A new independent execution needs a new trace. An invalid token stays
    in the journal and in the hash chain but cannot dictate the next nonce.
    I/O errors propagate: an inaccessible journal is not a new run.
    """
    token = last_token_unlocked(journal)
    if not token:
        return None, secrets.token_urlsafe(24)
    parent = hashlib.sha256(token).hexdigest()
    try:
        claims = verify_receipt(
            token.decode("ascii"),
            private_key.public_key(),
            expected_trace_id=trace_id,
            verify_expiry=False,
            iat_past_skew_s=None,
            iat_future_skew_s=None,
        )
    except (UnicodeDecodeError, jwt.InvalidTokenError):
        return parent, secrets.token_urlsafe(24)
    return parent, claims["run_nonce"]


def stamp_observation(event: PolicyEvent, timestamp: str, *, phase: str) -> None:
    """Rebind a pre-lock policy evaluation to its serialized observation time."""
    from .proxy import _receipt_step_id

    event.timestamp = timestamp
    step = _receipt_step_id(
        event.passport_jti, timestamp, event.tool_name, event.arguments
    )
    event.step_id = f"{step}:{phase}"
