"""Stop opted-in Windows programs by their complete executable image path."""

import ctypes
from ctypes import wintypes
import ntpath
import os


def enumerate_process_ids():
    """Return a bounded snapshot of Windows process IDs."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    enum_processes = kernel.K32EnumProcesses
    enum_processes.argtypes = (ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD))
    enum_processes.restype = wintypes.BOOL

    capacity = 1024
    while capacity <= 65536:
        pids = (wintypes.DWORD * capacity)()
        buffer_size = ctypes.sizeof(pids)
        used_bytes = wintypes.DWORD()
        if not enum_processes(pids, buffer_size, ctypes.byref(used_bytes)):
            raise ctypes.WinError(ctypes.get_last_error())
        if used_bytes.value < buffer_size:
            count = used_bytes.value // ctypes.sizeof(wintypes.DWORD)
            return tuple(pids[index] for index in range(count) if pids[index])
        capacity *= 2
    raise RuntimeError("进程数量超出可用的监控范围。")


def stop_matching_images(api, target: str, window_type, *, stop_event=None) -> tuple[int, int]:
    """Return counts of termination requests and failures for an exact local image path."""
    drive, tail = ntpath.splitdrive(target)
    if len(drive) != 2 or drive[1] != ":" or not tail.startswith(("\\", "/")):
        raise ValueError("请输入本地 EXE 的完整路径。")
    if ntpath.splitext(target)[1].lower() != ".exe":
        raise ValueError("重新运行拦截需要独立的 EXE 文件。")

    expected = ntpath.normcase(target)
    own_pid = os.getpid()
    stopped = failed = 0
    for pid in enumerate_process_ids():
        if stop_event and stop_event.is_set():
            break
        if pid == own_pid:
            continue
        path, started = api.process(pid)
        if not started or ntpath.normcase(path) != expected:
            continue
        if stop_event and stop_event.is_set():
            break
        image = window_type(hwnd=0, pid=pid, thread=0, title="", path=path, started=started)
        try:
            # The app's existing API checks creation time again with its termination handle.
            api.end(image)
        except (OSError, RuntimeError):
            failed += 1
        else:
            stopped += 1
    return stopped, failed
