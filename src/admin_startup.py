"""Ask Windows for consent before the desktop, hooks or any services start."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys


_POPUP_ADMIN_REENTRY = "--popup-admin-requested"


def popup_is_admin():
    """Test effective membership in Administrators, including UAC filtering."""
    check = ctypes.WinDLL("shell32", use_last_error=True).IsUserAnAdmin
    check.argtypes = ()
    check.restype = wintypes.BOOL
    return bool(check())


def require_popup_admin(source_file):
    """Only a verified administrator may create the UI. Never relay caller arguments."""
    if popup_is_admin():
        return True
    if _POPUP_ADMIN_REENTRY in sys.argv[1:]:
        raise PermissionError("Windows 未授予管理员权限。工具已停止启动。")
    program = Path(sys.executable).resolve(strict=True)
    parameters = [_POPUP_ADMIN_REENTRY]
    if not getattr(sys, "frozen", False):
        # Run only our assembled script, ignoring PYTHONPATH and user site packages.
        parameters[:0] = ["-I", str(Path(source_file).resolve(strict=True))]
    try:
        os.startfile(str(program), "runas", arguments=subprocess.list2cmdline(parameters),
                     cwd=str(program.parent), show_cmd=1)
    except OSError as error:
        if getattr(error, "winerror", None) != 1223:  # ERROR_CANCELLED
            raise
    # Both approval and cancellation end the original process, without any GUI.
    return False


def popup_admin_error(error):
    alert = ctypes.WinDLL("user32").MessageBoxW
    alert.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT)
    alert.restype = ctypes.c_int
    alert(None, f"无法以管理员身份启动弹窗控制工具。\n\n{error}\n\n请联系设备管理员。",
          "弹窗控制工具 · 未启动", 0x30)
