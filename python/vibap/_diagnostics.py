"""Best-effort diagnostics for commands with a structured stdout protocol."""

import sys


def warn(message: str) -> None:
    try:
        stream = sys.stderr
        if stream is not None:
            stream.write(message.rstrip("\n") + "\n")
    except Exception:
        # Hosts may close or replace stderr. Never fall back to stdout.
        pass
