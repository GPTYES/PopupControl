"""Read Windows TCP remote endpoints for a selected PID."""

import ctypes
from ctypes import wintypes
import socket


class _TcpV4Row(ctypes.Structure):
    _fields_ = [
        ("state", wintypes.DWORD),
        ("local_address", ctypes.c_ubyte * 4),
        ("local_port", wintypes.DWORD),
        ("remote_address", ctypes.c_ubyte * 4),
        ("remote_port", wintypes.DWORD),
        ("pid", wintypes.DWORD),
    ]


class _TcpV6Row(ctypes.Structure):
    _fields_ = [
        ("local_address", ctypes.c_ubyte * 16),
        ("local_scope", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("remote_address", ctypes.c_ubyte * 16),
        ("remote_scope", wintypes.DWORD),
        ("remote_port", wintypes.DWORD),
        ("state", wintypes.DWORD),
        ("pid", wintypes.DWORD),
    ]


class _TcpV4EStatsRow(ctypes.Structure):
    _fields_ = _TcpV4Row._fields_[:-1]  # MIB_TCPROW has no owner PID.


class _TcpV6EStatsRow(ctypes.Structure):
    _fields_ = [
        _TcpV6Row._fields_[-2],  # MIB_TCP6ROW puts State first.
        *_TcpV6Row._fields_[:-2],
    ]


class _TcpEStatsData(ctypes.Structure):
    # TCP_ESTATS_DATA_ROD_v0. The native call expects the complete structure size.
    _fields_ = [
        ("data_bytes_out", ctypes.c_uint64),
        ("data_segments_out", ctypes.c_uint64),
        ("data_bytes_in", ctypes.c_uint64),
        ("data_segments_in", ctypes.c_uint64),
        ("segments_out", ctypes.c_uint64),
        ("segments_in", ctypes.c_uint64),
        ("soft_errors", wintypes.ULONG),
        ("soft_error_reason", wintypes.ULONG),
        ("send_unacknowledged", wintypes.ULONG),
        ("send_next", wintypes.ULONG),
        ("send_max", wintypes.ULONG),
        ("through_bytes_acked", ctypes.c_uint64),
        ("receive_next", wintypes.ULONG),
        ("through_bytes_received", ctypes.c_uint64),
    ]


_TCP_CONNECTION_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN-SENT",
    4: "SYN-RECEIVED",
    5: "ESTABLISHED",
    6: "FIN-WAIT-1",
    7: "FIN-WAIT-2",
    8: "CLOSE-WAIT",
    9: "CLOSING",
    10: "LAST-ACK",
    11: "TIME-WAIT",
    12: "DELETE-TCB",
}


def _tcp_table_rows(read_table, family, row_type):
    connections_by_pid = 4  # TCP_TABLE_OWNER_PID_CONNECTIONS
    insufficient_buffer = 122
    size = wintypes.DWORD()
    result = read_table(None, ctypes.byref(size), False, family, connections_by_pid, 0)
    for _ in range(5):
        if result == 50 and family == socket.AF_INET6:  # ERROR_NOT_SUPPORTED
            return ()
        if result not in (0, insufficient_buffer):
            raise ctypes.WinError(result)
        if not ctypes.sizeof(wintypes.DWORD) <= size.value <= 64 * 1024 * 1024:
            raise OSError("Windows TCP 连接表大小异常。")
        buffer = ctypes.create_string_buffer(size.value)
        result = read_table(buffer, ctypes.byref(size), False, family, connections_by_pid, 0)
        if result == insufficient_buffer:
            continue
        if result:
            raise ctypes.WinError(result)

        offset = ctypes.sizeof(wintypes.DWORD)
        count = wintypes.DWORD.from_buffer(buffer).value
        if count > (len(buffer) - offset) // ctypes.sizeof(row_type):
            raise OSError("Windows TCP 连接表格式异常。")
        return (row_type * count).from_buffer(buffer, offset)
    raise OSError("Windows TCP 连接表正在快速变化，请重试。")


def _validate_tcp_pid(pid):
    if type(pid) is not int or not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("请输入有效的 Windows 进程 ID。")


def _tcp_endpoint_rows(ip_helper, pid):
    read_table = ip_helper.GetExtendedTcpTable
    read_table.argtypes = (
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
        wintypes.ULONG, ctypes.c_int, wintypes.ULONG,
    )
    read_table.restype = wintypes.DWORD

    for family, row_type in ((socket.AF_INET, _TcpV4Row), (socket.AF_INET6, _TcpV6Row)):
        for row in _tcp_table_rows(read_table, family, row_type):
            port = socket.ntohs(row.remote_port & 0xFFFF)
            if row.pid != pid or row.state == 2 or not port or not any(row.remote_address):
                continue
            address = socket.inet_ntop(family, bytes(row.remote_address))
            if family == socket.AF_INET6 and row.remote_scope:
                address = f"{address}%{socket.ntohl(row.remote_scope)}"
            state = _TCP_CONNECTION_STATES.get(row.state, str(row.state))
            yield (address, port, state), family, row


def tcp_connections(pid: int) -> list[tuple[str, int, str]]:
    """Return (remote address, port, TCP state) tuples seen for a Windows PID."""
    _validate_tcp_pid(pid)
    ip_helper = ctypes.WinDLL("iphlpapi")
    return sorted({endpoint for endpoint, _, _ in _tcp_endpoint_rows(ip_helper, pid)})


def _tcp_estats_reader(ip_helper, function_name, row_type):
    read = getattr(ip_helper, function_name, None)
    if read is not None:
        read.argtypes = (
            ctypes.POINTER(row_type), ctypes.c_int,
            ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
            ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
            ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
        )
        read.restype = wintypes.ULONG
    return read


def _tcp_data_counters(read, row_type, table_row):
    if read is None:
        return None, None
    row = row_type(**{name: getattr(table_row, name) for name, _ in row_type._fields_})
    row.local_port &= 0xFFFF
    row.remote_port &= 0xFFFF
    enabled = ctypes.c_ubyte()  # TCP_ESTATS_DATA_RW_v0.EnableCollection
    data = _TcpEStatsData()
    result = read(
        ctypes.byref(row), 1,  # TcpConnectionEstatsData
        ctypes.byref(enabled), 0, ctypes.sizeof(enabled),
        None, 0, 0,
        ctypes.byref(data), 0, ctypes.sizeof(data),
    )
    if result or enabled.value != 1:
        return None, None
    return data.data_bytes_out, data.data_bytes_in


def tcp_observations(pid: int) -> list[tuple[str, int, str, int | None, int | None]]:
    """Return endpoint tuples plus available cumulative TCP data bytes out/in.

    Counters are summed for the visible connections sharing an endpoint and state.
    A group with any unavailable counter reports both byte fields as None.
    """
    _validate_tcp_pid(pid)
    ip_helper = ctypes.WinDLL("iphlpapi")
    readers = {
        socket.AF_INET: (_tcp_estats_reader(ip_helper, "GetPerTcpConnectionEStats", _TcpV4EStatsRow), _TcpV4EStatsRow),
        socket.AF_INET6: (_tcp_estats_reader(ip_helper, "GetPerTcp6ConnectionEStats", _TcpV6EStatsRow), _TcpV6EStatsRow),
    }
    totals = {}
    for endpoint, family, row in _tcp_endpoint_rows(ip_helper, pid):
        reader, row_type = readers[family]
        sent, received = _tcp_data_counters(reader, row_type, row)
        previous_sent, previous_received = totals.get(endpoint, (0, 0))
        if sent is None or previous_sent is None:
            totals[endpoint] = None, None
        else:
            totals[endpoint] = previous_sent + sent, previous_received + received
    return [(*endpoint, *counts) for endpoint, counts in sorted(totals.items())]
