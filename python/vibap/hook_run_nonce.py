"""Journal operations for hook producers. Callers hold the trace lock."""

from __future__ import annotations

import hashlib
import os
import secrets
import stat
from pathlib import Path
from typing import TYPE_CHECKING

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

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
