"""Windows notification icon on the Tk application's main thread."""

import ctypes
from ctypes import wintypes
from uuid import uuid4


_HWND = wintypes.HWND
_HANDLE = wintypes.HANDLE
_UINT = wintypes.UINT
_BOOL = wintypes.BOOL
_DWORD = wintypes.DWORD
_WPARAM = wintypes.WPARAM
_LPARAM = wintypes.LPARAM
_LRESULT = ctypes.c_ssize_t
_LPCWSTR = wintypes.LPCWSTR
_WNDPROC = ctypes.WINFUNCTYPE(_LRESULT, _HWND, _UINT, _WPARAM, _LPARAM)


class _WindowClass(ctypes.Structure):
    _fields_ = [
        ("style", _UINT), ("wndproc", _WNDPROC),
        ("class_extra", ctypes.c_int), ("window_extra", ctypes.c_int),
        ("instance", _HANDLE), ("icon", _HANDLE), ("cursor", _HANDLE),
        ("background", _HANDLE), ("menu_name", _LPCWSTR), ("class_name", _LPCWSTR),
    ]


class _NotifyIconData(ctypes.Structure):
    _fields_ = [
        ("size", _DWORD), ("window", _HWND), ("identifier", _UINT), ("flags", _UINT),
        ("callback", _UINT), ("icon", _HANDLE), ("tip", ctypes.c_wchar * 128),
        ("state", _DWORD), ("state_mask", _DWORD), ("info", ctypes.c_wchar * 256),
        ("version", _UINT), ("info_title", ctypes.c_wchar * 64), ("info_flags", _DWORD),
        ("guid", ctypes.c_ubyte * 16), ("balloon_icon", _HANDLE),
    ]


def _tray_bind(dll, name, response, *arguments):
    function = getattr(dll, name)
    function.restype = response
    function.argtypes = arguments
    return function


class TrayIcon:
    _MESSAGE = 0x8001  # WM_APP + 1
    _ADD = 0  # NIM_ADD
    _DELETE = 2  # NIM_DELETE
    _SET_VERSION = 4  # NIM_SETVERSION
    _SHOW = 1
    _EXIT = 2

    def __init__(self, root, show_callback, exit_callback):
        self.root = root
        self.show_callback = show_callback
        self.exit_callback = exit_callback
        self.hwnd = None
        self.atom = None
        self.registered = False
        self.versioned = False
        self.pending = []
        self.poll_id = None
        self.name = f"PopupControlTray_{uuid4().hex}"

        user = ctypes.WinDLL("user32", use_last_error=True)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.notify = _tray_bind(shell, "Shell_NotifyIconW", _BOOL, _DWORD, ctypes.POINTER(_NotifyIconData))
        get_module = _tray_bind(kernel, "GetModuleHandleW", _HANDLE, _LPCWSTR)
        register_class = _tray_bind(user, "RegisterClassW", wintypes.ATOM, ctypes.POINTER(_WindowClass))
        self.unregister_class = _tray_bind(user, "UnregisterClassW", _BOOL, _LPCWSTR, _HANDLE)
        create_window = _tray_bind(
            user, "CreateWindowExW", _HWND, _DWORD, _LPCWSTR, _LPCWSTR, _DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, _HWND, _HANDLE, _HANDLE, ctypes.c_void_p,
        )
        self.destroy_window = _tray_bind(user, "DestroyWindow", _BOOL, _HWND)
        self.default_proc = _tray_bind(user, "DefWindowProcW", _LRESULT, _HWND, _UINT, _WPARAM, _LPARAM)
        register_message = _tray_bind(user, "RegisterWindowMessageW", _UINT, _LPCWSTR)
        load_icon = _tray_bind(user, "LoadIconW", _HANDLE, _HANDLE, ctypes.c_void_p)
        self.create_menu = _tray_bind(user, "CreatePopupMenu", _HANDLE)
        self.append_menu = _tray_bind(user, "AppendMenuW", _BOOL, _HANDLE, _UINT, ctypes.c_size_t, _LPCWSTR)
        self.destroy_menu = _tray_bind(user, "DestroyMenu", _BOOL, _HANDLE)
        self.foreground = _tray_bind(user, "SetForegroundWindow", _BOOL, _HWND)
        self.cursor = _tray_bind(user, "GetCursorPos", _BOOL, ctypes.POINTER(wintypes.POINT))
        self.track_menu = _tray_bind(
            user, "TrackPopupMenu", _BOOL, _HANDLE, _UINT, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, _HWND, ctypes.c_void_p,
        )
        self.post = _tray_bind(user, "PostMessageW", _BOOL, _HWND, _UINT, _WPARAM, _LPARAM)

        self.taskbar_created = register_message("TaskbarCreated")
        self.instance = get_module(None)
        self.proc = _WNDPROC(self._process_message)
        window_class = _WindowClass(wndproc=self.proc, instance=self.instance, class_name=self.name)
        self.atom = register_class(ctypes.byref(window_class))
        if not self.atom:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            self.hwnd = create_window(0, self.name, "", 0, 0, 0, 0, 0, None, None, self.instance, None)
            if not self.hwnd:
                raise ctypes.WinError(ctypes.get_last_error())
            self.data = _NotifyIconData(
                size=ctypes.sizeof(_NotifyIconData), window=self.hwnd, identifier=1,
                flags=0x87, callback=self._MESSAGE, icon=load_icon(None, 32512),
                tip="弹窗控制工具", version=4,
            )
            if not self.data.icon or not self._register():
                raise OSError("Windows 通知区域不可用。")
        except OSError:
            self.close()
            raise
        self.poll_id = self.root.after(80, self._dispatch)

    def _register(self):
        self.registered = bool(self.notify(self._ADD, ctypes.byref(self.data)))
        self.versioned = self.registered and bool(self.notify(self._SET_VERSION, ctypes.byref(self.data)))
        return self.registered

    def _process_message(self, hwnd, message, wparam, lparam):
        if self.hwnd and message == self._MESSAGE:
            event = lparam & 0xFFFF
            if event in (0x0203, 0x0401):  # WM_LBUTTONDBLCLK, NIN_KEYSELECT
                self.pending.append(self.show_callback)
            elif event == 0x007B or (not self.versioned and event == 0x0205):  # WM_CONTEXTMENU, WM_RBUTTONUP
                self.pending.append(self._menu)
            return 0
        if self.hwnd and self.taskbar_created and message == self.taskbar_created:
            self.pending.append(self._restore_icon)
            return 0
        return self.default_proc(hwnd, message, wparam, lparam)

    def _dispatch(self):
        # Native messages can enter Python while Tcl is dispatching. Run Tk actions here.
        self.poll_id = None
        pending, self.pending = self.pending, []
        try:
            for action in pending:
                if self.hwnd:
                    action()
        finally:
            if self.hwnd:
                self.poll_id = self.root.after(80, self._dispatch)

    def _restore_icon(self):
        if not self._register():
            self.show_callback()

    def _menu(self):
        point = wintypes.POINT()
        if not self.cursor(ctypes.byref(point)):
            return
        menu = self.create_menu()
        if not menu:
            return
        try:
            if not self.append_menu(menu, 0, self._SHOW, "显示工具"):
                return
            if not self.append_menu(menu, 0, self._EXIT, "退出工具"):
                return
            self.foreground(self.hwnd)
            choice = self.track_menu(menu, 0x102, point.x, point.y, 0, self.hwnd, None)
            self.post(self.hwnd, 0, 0, 0)  # Let the owner yield the foreground after tracking.
        finally:
            self.destroy_menu(menu)
        if choice == self._SHOW:
            self.show_callback()
        elif choice == self._EXIT:
            self.exit_callback()

    def close(self):
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
            self.poll_id = None
        self.pending.clear()
        if self.registered:
            self.notify(self._DELETE, ctypes.byref(self.data))
            self.registered = False
        if self.hwnd:
            hwnd = self.hwnd
            self.hwnd = None
            self.destroy_window(hwnd)
        if self.atom:
            self.unregister_class(self.name, self.instance)
            self.atom = None
