"""Write complete batches of recent records beside the running application."""

from collections import deque
from datetime import datetime
from itertools import islice
import json
import os
from pathlib import Path
import re
import sys
from uuid import uuid4


class AutoExport:
    """Queue JSON Lines records and keep failed batches available for retry."""

    def __init__(self, category: str, limit: int, directory=None):
        if not re.fullmatch(r"[\w-]+", category):
            raise ValueError("自动导出类别名称无效。")
        if type(limit) is not int or limit < 1:
            raise ValueError("自动导出批次大小必须是正整数。")
        if directory is None:
            program = sys.executable if getattr(sys, "frozen", False) else __file__
            directory = Path(program).absolute().parent / "data"
        self.category = category
        self.limit = limit
        self.directory = Path(directory).absolute()
        self.max_pending = 4 * limit
        self.dropped_count = 0
        self.retry_after = 0.0
        self._pending: deque[str] = deque()
        self.redact = False

    @staticmethod
    def _minimize(record):
        safe = dict(record)
        if "window_title" in safe:
            safe["window_title"] = ""
        if "executable" in safe:
            safe["executable"] = os.path.basename(safe["executable"] or "")
        if "remote_ip" in safe:
            safe["remote_ip"] = ""
            safe["remote_port"] = 0
        safe["redacted"] = True
        return safe

    def set_redaction(self, enabled):
        self.redact = bool(enabled)
        if enabled:
            self._pending = deque(json.dumps(self._minimize(json.loads(line)),ensure_ascii=False)+"\n"
                                  for line in self._pending)

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def add(self, record: dict) -> bool:
        """Return false when a persistent write error has filled the queue."""
        if self.pending_count >= self.max_pending:
            self.dropped_count += 1
            return False
        if self.redact:
            record = self._minimize(record)
        line = json.dumps({"schema_version": 1, **record}, ensure_ascii=False,
                          allow_nan=False, separators=(",", ":"))
        self._pending.append(line + "\n")
        return True

    def flush_ready(self) -> list[Path]:
        """Save complete batches and leave the next incomplete batch in memory."""
        written = []
        if self.pending_count < self.limit:
            return written
        self.directory.mkdir(parents=True, exist_ok=True)
        while self.pending_count >= self.limit:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            destination = self.directory / f"{self.category}-{stamp}-{uuid4().hex}.jsonl"
            temporary = destination.with_suffix(".tmp")
            created = False
            try:
                with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                    created = True
                    stream.writelines(islice(self._pending, self.limit))
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, destination)
            except OSError:
                if created:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise
            for _ in range(self.limit):
                self._pending.popleft()
            written.append(destination)
        return written
