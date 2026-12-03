"""One-line JSON audit logging.

Never pass tokens, passwords, community strings, hashes, or raw credential
material to this module.  Callers pass the already-redacted argv.
"""

from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_lock = threading.Lock()
REQUEST_LOG_DAYS = 30


def _ts(now: datetime) -> str:
    return now.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def audit(level: str, **fields: Any) -> None:
    event = {
        "ts": _ts(datetime.now(timezone.utc)),
        "level": level,
    }
    event.update(fields)
    line = json.dumps(event, ensure_ascii=False, separators=(",", ":"), default=str)
    with _lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def request(directory: Path, **fields: Any) -> None:
    """Append one outgoing request to ``<directory>/<UTC date>.jsonl``.

    The web runner logs every request it sends so a complaint about traffic can
    be answered; files older than 30 days are deleted when a new day starts.
    """

    now = datetime.now(timezone.utc)
    line = json.dumps(
        {"ts": _ts(now), **fields}, ensure_ascii=False, separators=(",", ":"), default=str
    )
    with _lock:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{now:%Y-%m-%d}.jsonl"
        new_day = not path.exists()
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        if new_day:
            oldest = (now - timedelta(days=REQUEST_LOG_DAYS)).strftime("%Y-%m-%d")
            for old in directory.glob("????-??-??.jsonl"):
                if old.stem < oldest:
                    old.unlink(missing_ok=True)
