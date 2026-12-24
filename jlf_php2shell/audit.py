from __future__ import annotations

import datetime as _dt
import json
import os
import threading
from pathlib import Path
from typing import Any

_SENSITIVE_KEYS = {"cookie", "set-cookie", "proxy-authorization", "password", "passwd"}


def _redact(obj: Any, key: str = "") -> Any:
    lk = key.lower()
    if lk in _SENSITIVE_KEYS:
        return "<redacted>"
    if isinstance(obj, dict):
        return {k: _redact(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_redact(v) for v in obj]
    return obj


class AuditLogger:
    """Append-only JSONL audit trail with 0600 permissions and secret redaction."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._created = False

    def log(self, event: str, **fields: Any) -> None:
        rec = {
            "ts": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "event": event,
            **_redact(fields),
        }
        line = json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            if not self._created:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                finally:
                    os.close(fd)
                self._created = True
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
