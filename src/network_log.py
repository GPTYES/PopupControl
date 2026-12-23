"""Append scoped, metadata-only network observations to a local JSON Lines file."""

from datetime import datetime
import json
from pathlib import Path
import time
from uuid import uuid4


class NetworkLog:
    SCHEMA_VERSION = 1
    HEARTBEAT_SECONDS = 30

    def __init__(self, path, pid, started, executable):
        destination = Path(path)
        if destination.suffix.casefold() != ".jsonl" or destination.drive.startswith("\\\\"):
            raise ValueError("请选择本地的 .jsonl 日志文件。")
        self.session = str(uuid4())
        self.previous = None
        self.last_error = None
        self.last_written = time.monotonic()
        self.stream = destination.open("a+b", buffering=0)
        try:
            if self.stream.seek(0, 2):
                self.stream.seek(-1, 2)
                if self.stream.read(1) != b"\n":
                    self.stream.write(b"\n")
            self._write("session_start", pid=pid, process_creation_filetime=started, executable=executable)
        except (OSError, ValueError):
            self.stream.close()
            raise

    def _write(self, event, **fields):
        record = {
            "schema_version": self.SCHEMA_VERSION,
            "session_id": self.session,
            "time": datetime.now().astimezone().isoformat(timespec="milliseconds"),
            "event": event,
            **fields,
        }
        encoded = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        if self.stream.write(encoded) != len(encoded):
            raise OSError("网络日志未完整写入。")
        self.last_written = time.monotonic()

    def _heartbeat_due(self):
        return time.monotonic() - self.last_written >= self.HEARTBEAT_SECONDS

    def sample(self, observations):
        """Write changed TCP observations and periodic snapshots."""
        if self.stream.closed:
            return
        current = tuple(sorted(observations, key=lambda row: row[:3]))
        if current == self.previous and self.last_error is None and not self._heartbeat_due():
            return

        entries = []
        for address, port, state, sent, received in current:
            entries.append({
                "remote_ip": address,
                "remote_port": port,
                "state": state,
                "sent_total_bytes": sent,
                "received_total_bytes": received,
            })

        self._write("tcp_sample", connections=entries)
        self.previous = current
        self.last_error = None

    def sample_error(self, message):
        """Record a sampling failure and exclude it from comparisons."""
        if self.stream.closed:
            return
        self.previous = None
        if message != self.last_error or self._heartbeat_due():
            self._write("sample_error", message=message)
            self.last_error = message

    def finish(self, reason):
        if self.stream.closed:
            return
        try:
            self._write("session_stop", reason=reason)
        finally:
            self.stream.close()
