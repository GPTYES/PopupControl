"""Scoped, out-of-process window notifications and an optional Windows hotkey."""
import ctypes
from ctypes import wintypes
import threading


WATCH_SCOPES = {
    "所选窗口及同标题弹窗": "同时匹配本次运行的同名窗口。无标题时仅处理所选窗口。",
    "所选窗口及同线程遮罩": "一并处理同一界面线程的全屏或置顶窗口。可能包含其他置顶工具栏。",
    "仅所选窗口": "只处理这个窗口。关闭后新建的窗口不受影响。",
    "仅全屏或置顶窗口": "同一进程内，普通窗口进入全屏或置顶后才会处理。",
    "该进程全部窗口": "本次运行的所有窗口都将受到影响，包括主窗口。",
}


def watch_matches(api, target, scope, candidate):
    if not target.started or candidate.key != target.key or not candidate.hwnd:
        return False
    same = (target.hwnd, target.thread) == (candidate.hwnd, candidate.thread)
    if scope == "仅所选窗口":
        return same
    if scope == "所选窗口及同标题弹窗":
        return same or (target.title not in ("", "（无标题窗口）", "（窗口已关闭）")
                        and target.title == candidate.title and len(target.title) < 2047)
    if scope == "所选窗口及同线程遮罩":
        if not target.thread or candidate.thread != target.thread:
            return False
        return same or (not api.is_minimized(candidate.hwnd)
                        and (api.is_topmost(candidate) or api.covers_screen(candidate)))
    if scope == "仅全屏或置顶窗口":
        return not api.is_minimized(candidate.hwnd) and (api.covers_screen(candidate) or api.is_topmost(candidate))
    return scope == "该进程全部窗口"


def apply_window_request(api, window, mode):
    """True on an accepted request, False on rejection, None if no action was needed."""
    if not api.is_visible(window.hwnd):
        return None
    if mode == "取消置顶" and api.is_topmost(window):
        return bool(api.unpin(window))
    if mode == "隐藏窗口":
        return bool(api.hide(window))
    if mode == "最小化窗口" and not api.is_minimized(window.hwnd):
        return bool(api.show(window, api.MINIMIZE))
    return None


class PopupResponder:
    """The worker owns its message queue and hooks. It never calls Tk."""

    RECONFIGURE = 0x8021
    HOTKEY_ID = 0x4731
    KEY_LABEL = "Ctrl + Alt + F10"

    def __init__(self, api):
        self.api = api
        self.lock = threading.RLock()
        self._rule = None
        self._actions = {}
        self._summon = None
        self._ready = threading.Event()
        self._closed = threading.Event()
        self._thread_id = 0
        self.hotkey = self.listening = False
        self._worker = threading.Thread(target=self._run, name="Window notifications", daemon=True)
        self._worker.start()
        self._ready.wait(1)

    def _send(self, message):
        if self._thread_id and self._worker.is_alive():
            return self._post(self._thread_id, message, 0, 0)
        return False

    def arm(self, target, scope, mode):
        with self.lock:
            self._rule = (target, scope, mode) if target and mode != "保持窗口原样" else None
            self.listening = False
        self._send(self.RECONFIGURE)

    def drain(self):
        with self.lock:
            pending, self._actions = self._actions, {}
            summon, self._summon = self._summon, None
        return list(pending.values()), summon

    def close(self):
        if self._closed.is_set():
            return
        with self.lock:
            self._rule = None
            self._closed.set()
        self._send(0x0012)  # WM_QUIT
        self._worker.join(1.0)

    def _on_event(self, _handle, _event, hwnd, obj, child, _thread, _when):
        if not hwnd or obj or child or self._in_callback:
            return
        self._in_callback = True
        try:
            rule = self._rule
            if not rule:
                return
            target, scope, mode = rule
            candidate = self.api.live_window(hwnd, target.pid)
            if not candidate or not watch_matches(self.api, target, scope, candidate):
                return
            # Do not issue or lose an in-flight change after the UI has disarmed the rule.
            with self.lock:
                if self._rule is not rule or not self.api.same_window(candidate):
                    return
                ok = apply_window_request(self.api, candidate, mode)
                if ok is not None:
                    prior = self._actions.get(hwnd)
                    count = (prior[3] if prior else 0) + int(ok)
                    self._actions[hwnd] = candidate, mode, ok, count
        except OSError:
            # The independent periodic check still runs if the process vanishes mid-event.
            pass
        finally:
            self._in_callback = False

    def _run(self):
        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        uint, dword, hwnd, handle = wintypes.UINT, wintypes.DWORD, wintypes.HWND, wintypes.HANDLE
        def function(dll, name, restype, *args):
            fn = getattr(dll, name)
            fn.restype, fn.argtypes = restype, args
            return fn

        callback_type = ctypes.WINFUNCTYPE(None, handle, dword, hwnd, wintypes.LONG, wintypes.LONG, dword, dword)
        callback = callback_type(self._on_event)
        self._in_callback = False
        hook = function(user, "SetWinEventHook", handle, dword, dword, handle, callback_type, dword, dword, uint)
        unhook = function(user, "UnhookWinEvent", wintypes.BOOL, handle)
        register = function(user, "RegisterHotKey", wintypes.BOOL, hwnd, ctypes.c_int, uint, uint)
        unregister = function(user, "UnregisterHotKey", wintypes.BOOL, hwnd, ctypes.c_int)
        foreground = function(user, "GetForegroundWindow", hwnd)
        get_message = function(user, "GetMessageW", ctypes.c_int, ctypes.POINTER(wintypes.MSG), hwnd, uint, uint)
        peek = function(user, "PeekMessageW", wintypes.BOOL, ctypes.POINTER(wintypes.MSG), hwnd, uint, uint, uint)
        self._post = function(user, "PostThreadMessageW", wintypes.BOOL, dword, uint, wintypes.WPARAM, wintypes.LPARAM)
        msg = wintypes.MSG()
        peek(ctypes.byref(msg), None, 0, 0, 0)
        self._thread_id = function(kernel, "GetCurrentThreadId", dword)()
        subscriptions = []
        try:
            self.hotkey = bool(register(None, self.HOTKEY_ID, 0x4003, 0x79))  # Ctrl+Alt+F10, no repeat
            self._ready.set()
            while not self._closed.is_set() and get_message(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == self.RECONFIGURE:
                    while subscriptions:
                        unhook(subscriptions.pop())
                    rule = self._rule
                    if rule:
                        pid = rule[0].pid
                        # Show, foreground, restore, resize/reposition, title change.
                        for event in (0x8002, 0x0003, 0x0017, 0x800B, 0x800C):
                            subscription = hook(event, event, None, callback, pid, 0, 0x0002)
                            if subscription:
                                subscriptions.append(subscription)
                            if event == 0x8002:
                                self.listening = bool(subscription)
                elif msg.message == 0x0312 and msg.wParam == self.HOTKEY_ID:  # WM_HOTKEY
                    top = foreground()
                    try:
                        chosen = self.api.live_window(top) if top else None
                    except OSError:
                        chosen = None
                    with self.lock:
                        self._summon = (chosen,)
        finally:
            self._ready.set()
            while subscriptions:
                unhook(subscriptions.pop())
            if self.hotkey:
                unregister(None, self.HOTKEY_ID)
            self.hotkey = self.listening = False
            self._thread_id = 0
