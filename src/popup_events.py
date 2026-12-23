"""Receive newly shown top-level windows on the current Windows desktop."""

from collections import deque
import ctypes
from ctypes import wintypes


class PopupEvents:
    """Register and close on the same thread as the Windows message loop."""

    def __init__(self):
        self._events = deque(maxlen=512)
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        self._root = user32.GetAncestor
        self._root.argtypes = [wintypes.HWND, wintypes.UINT]
        self._root.restype = wintypes.HWND
        self._owner = user32.GetWindowThreadProcessId
        self._owner.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        self._owner.restype = wintypes.DWORD

        callback_type = ctypes.WINFUNCTYPE(
            None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND,
            wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
        )
        self._callback = callback_type(self._on_show)
        self._unhook = user32.UnhookWinEvent
        self._unhook.argtypes = [wintypes.HANDLE]
        self._unhook.restype = wintypes.BOOL
        hook = user32.SetWinEventHook
        hook.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE, callback_type,
            wintypes.DWORD, wintypes.DWORD, wintypes.UINT,
        ]
        hook.restype = wintypes.HANDLE
        event_object_show = 0x8002
        out_of_context_skip_own_process = 0x0002
        self._handle = hook(
            event_object_show, event_object_show, None, self._callback,
            0, 0, out_of_context_skip_own_process,
        )
        if not self._handle:
            raise OSError('无法订阅 Windows 窗口显示事件。')

    def _on_show(self, _hook, _event, hwnd, object_id, child_id, _thread, _timestamp):
        if not hwnd or object_id != 0 or child_id != 0:  # OBJID_WINDOW, CHILDID_SELF
            return
        if self._root(hwnd, 2) != hwnd:  # GA_ROOT excludes child controls and retains owned dialogs.
            return
        pid = wintypes.DWORD()
        if self._owner(hwnd, ctypes.byref(pid)) and pid.value:
            self._events.append((hwnd, pid.value))

    def drain(self):
        """Return pending (window handle, process ID) pairs in first-seen order."""
        events = list(dict.fromkeys(self._events))
        self._events.clear()
        return events

    def close(self):
        if self._handle and self._unhook(self._handle):
            self._handle = None
            self._events.clear()
