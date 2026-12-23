"""Current-account Windows sign-in entry for the PopupControl executable."""

import sys
import winreg
from pathlib import Path


_POPUP_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_POPUP_RUN_VALUE = "PopupControl 6AF81679"


def _popup_startup_command():
    if not getattr(sys, "frozen", False):
        raise OSError("请用打包后的 PopupControl.exe 设置登录自启。")
    try:
        executable = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise OSError("无法读取当前 EXE 的位置。请先解压到固定文件夹，再启动工具。") from error
    if not executable.is_file():
        raise OSError("当前 EXE 不在可用位置。请先解压到固定文件夹，再启动工具。")
    command = f'"{executable}"'
    if len(command.encode("utf-16-le")) // 2 > 260:
        raise OSError("EXE 路径过长。请将工具移到路径较短的文件夹，再设置登录自启。")
    return command


def _popup_registered_command():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _POPUP_RUN_KEY) as key:
            command, kind = winreg.QueryValueEx(key, _POPUP_RUN_VALUE)
    except FileNotFoundError:
        return None
    if kind != winreg.REG_SZ or not isinstance(command, str):
        raise OSError("本工具的登录自启项格式异常。请在 Windows 启动应用中核对。")
    return command


def popup_startup_enabled() -> bool:
    """Return whether this tool's current-account Run entry is registered."""
    return _popup_registered_command() is not None


def popup_startup_points_here() -> bool:
    """Report whether the registered command points to the running build."""
    command = _popup_registered_command()
    if command is None:
        return False
    try:
        expected = _popup_startup_command()
    except OSError:
        return False
    return command.casefold() == expected.casefold()


def set_popup_startup(enabled: bool) -> None:
    """Create, update or remove this tool's Run entry for the current account."""
    if enabled:
        command = _popup_startup_command()
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _POPUP_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, _POPUP_RUN_VALUE, 0, winreg.REG_SZ, command)
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _POPUP_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, _POPUP_RUN_VALUE)
        except FileNotFoundError:
            pass
