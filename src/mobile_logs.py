"""Serve bounded, filtered summaries of PopupControl's own JSONL logs."""

from datetime import datetime
from heapq import nlargest
from ipaddress import ip_address
import json
import ntpath
import os
from pathlib import Path
import re
import stat


_MOBILE_LOG_NAME = re.compile(
    r"(?:(?P<category>popups|audio|connections-pid(?P<auto_pid>[0-9]{1,10}))-"
    r"[0-9]{8}-[0-9]{6}-[a-f0-9]{32}|"
    r"popupcontrol-network-[0-9]{8}-[0-9]{6}-pid(?P<manual_pid>[0-9]{1,10}))\.jsonl"
)
_MOBILE_NETWORK_EVENTS = {"session_start", "tcp_sample", "sample_error", "session_stop"}
_MOBILE_TCP_STATES = {
    "CLOSED", "LISTEN", "SYN-SENT", "SYN-RECEIVED", "ESTABLISHED", "FIN-WAIT-1",
    "FIN-WAIT-2", "CLOSE-WAIT", "CLOSING", "LAST-ACK", "TIME-WAIT", "DELETE-TCB", "多条连接",
}
_MOBILE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_MOBILE_LOG_BYTE_LIMIT = 128 * 1024


def _mobile_is_reparse(file_info):
    return bool(getattr(file_info, "st_file_attributes", 0) & _MOBILE_REPARSE_POINT)


def _mobile_is_log_file(file_info):
    return stat.S_ISREG(file_info.st_mode) and file_info.st_nlink == 1 and not _mobile_is_reparse(file_info)


def _mobile_small_int(value, minimum, maximum):
    if type(value) is int and minimum <= value <= maximum:
        return value
    return None


def _mobile_program_name(value):
    if not isinstance(value, str):
        return None
    name = ntpath.basename(value)
    if len(name) <= 120 and name.lower().endswith(".exe") and not any(
        ord(char) < 32 or char in '\x7f:"<>|/?*\\' for char in name
    ):
        return name
    return None


def _mobile_endpoint(record):
    remote = record.get("remote_ip")
    port = _mobile_small_int(record.get("remote_port"), 1, 65535)
    if not isinstance(remote, str) or len(remote) > 64 or port is None:
        return {}
    try:
        address = str(ip_address(remote.partition("%")[0]))
    except ValueError:
        return {}
    metadata = {"remote_ip": address, "remote_port": port}
    state = record.get("state")
    if isinstance(state, str) and state in _MOBILE_TCP_STATES:
        metadata["state"] = state
    for field in ("sent_total_bytes", "received_total_bytes"):
        number = _mobile_small_int(record.get(field), 0, (1 << 64) - 1)
        if number is not None:
            metadata[field] = number
    return metadata


def _mobile_log_entry(raw, allowed_events, filename_pid):
    try:
        record = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict) or _mobile_small_int(record.get("schema_version"), 1, 1) != 1:
        return None
    event, timestamp = record.get("event"), record.get("time")
    if not isinstance(event, str) or event not in allowed_events or not isinstance(timestamp, str) or len(timestamp) > 40:
        return None
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    entry = {"event": event, "time": moment.isoformat(timespec="milliseconds")}
    pid = _mobile_small_int(record.get("pid"), 1, 0xFFFFFFFF) or filename_pid
    if pid is not None:
        entry["pid"] = pid
    program = _mobile_program_name(record.get("executable"))
    if program:
        entry["program"] = program
    if event == "tcp_peer":
        entry.update(_mobile_endpoint(record))
    if event == "tcp_sample" and isinstance(record.get("connections"), list):
        connections = record["connections"]
        entry["connection_count"] = len(connections)
        entry["connections"] = [endpoint for item in connections[:10] if isinstance(item, dict)
                                and (endpoint := _mobile_endpoint(item))]
    return entry


class MobileLogs:
    """List trusted-name files in data, or return the sanitized tail of one file."""

    def __init__(self, data_directory):
        self.directory = Path(data_directory).absolute()

    def __call__(self, name=None):
        if name is None:
            try:
                self._check_directory()
            except FileNotFoundError:
                return {"files": []}
            return {"files": self._index()}
        match = _MOBILE_LOG_NAME.fullmatch(name) if isinstance(name, str) and len(name) <= 100 else None
        if not match:
            raise FileNotFoundError("日志不存在。")
        self._check_directory()
        path = self.directory / name
        before = path.lstat()
        if not _mobile_is_log_file(before):
            raise FileNotFoundError("日志不存在。")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not _mobile_is_log_file(opened) or not os.path.samestat(before, opened):
                raise FileNotFoundError("日志不存在。")
            size = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, size - _MOBILE_LOG_BYTE_LIMIT))
            data = stream.read(_MOBILE_LOG_BYTE_LIMIT)
        if size > _MOBILE_LOG_BYTE_LIMIT:
            data = data.partition(b"\n")[2]
        category = match.group("category")
        if category is None:
            events = _MOBILE_NETWORK_EVENTS
        else:
            events = {{"popups": "popup", "audio": "audio"}.get(category, "tcp_peer")}
        pid_text = match.group("auto_pid") or match.group("manual_pid")
        filename_pid = _mobile_small_int(int(pid_text), 1, 0xFFFFFFFF) if pid_text else None
        entries = [entry for line in data.splitlines()[-100:]
                   if (entry := _mobile_log_entry(line, events, filename_pid)) is not None]
        return {"name": name, "entries": entries}

    def _check_directory(self):
        file_info = self.directory.lstat()
        if not stat.S_ISDIR(file_info.st_mode) or _mobile_is_reparse(file_info):
            raise OSError("无法打开日志目录。")

    def _index(self):
        with os.scandir(self.directory) as children:
            latest = nlargest(60, self._summaries(children), key=lambda item: (item[0], item[1]["name"]))
        return [item[1] for item in latest]

    @staticmethod
    def _summaries(children):
        for child in children:
            if not _MOBILE_LOG_NAME.fullmatch(child.name):
                continue
            try:
                info = os.lstat(child.path)
                if not _mobile_is_log_file(info):
                    continue
                updated = datetime.fromtimestamp(info.st_mtime).astimezone().isoformat(timespec="seconds")
            except (OSError, OverflowError, ValueError):
                continue
            yield info.st_mtime_ns, {"name": child.name, "size": info.st_size, "modified_at": updated}
