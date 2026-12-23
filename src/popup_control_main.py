"""Control windows and audio for a selected app on the current Windows desktop."""

import ctypes
from ctypes import wintypes
from contextlib import contextmanager
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime
import base64
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk
from urllib.parse import urlsplit
from admin_startup import popup_is_admin, require_popup_admin, popup_admin_error
from auto_exports import AutoExport
from daily_logs import DailyJournal, DAILY_KINDS, daily_now, daily_directory
from daily_monitor import DailySampler, daily_read_page
from privacy_review import ReviewError, review_receiver, privacy_text
from receiver_maintenance import (RELEASE_NAMES, checked_release, change_release, current_session,
                                  exclusive_review_write)
from cloudflare_access import CloudflareAccess
from mobile_logs import MobileLogs
from mobile_server import MobileShare
from network_log import NetworkLog
from own_startup import popup_startup_enabled, popup_startup_points_here, set_popup_startup
from popup_events import PopupEvents
from popup_fast import PopupResponder, WATCH_SCOPES, apply_window_request, watch_matches
from popup_ui import build_desktop, messagebox, popup_button
from python_network import python_program, python_instances, python_share_problem, block_python_application, _script_path
from firewall_control import request_firewall_change, query_firewall_status, validate_firewall_path
from tcp_connections import tcp_observations


_PHONE_LAN_NETWORKS = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_PHONE_TAILNET = ipaddress.IPv4Network("100.64.0.0/10")
_PHONE_PUBLIC_PORT = 8765


class LocalIPv4Row(ctypes.Structure):
    _fields_ = [("address", wintypes.DWORD), ("index", wintypes.DWORD), ("mask", wintypes.DWORD),
                ("broadcast", wintypes.DWORD), ("size", wintypes.DWORD),
                ("unused", wintypes.USHORT), ("flags", wintypes.USHORT)]


def local_share_interfaces():
    library = ctypes.WinDLL("iphlpapi", use_last_error=True)
    table = library.GetIpAddrTable
    table.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL)
    table.restype = wintypes.DWORD
    size = wintypes.DWORD()
    if table(None, ctypes.byref(size), False) != 122 or not size.value:
        return []
    buffer = ctypes.create_string_buffer(size.value)
    if table(buffer, ctypes.byref(size), False):
        return []
    count = wintypes.DWORD.from_buffer(buffer).value
    width = ctypes.sizeof(LocalIPv4Row)
    offset = ctypes.sizeof(wintypes.DWORD)
    interfaces = []
    for index in range(min(count, (len(buffer) - offset) // width)):
        row = LocalIPv4Row.from_buffer(buffer, offset + index * width)
        address = ipaddress.IPv4Address(row.address.to_bytes(4, "little"))
        mask = ipaddress.IPv4Address(row.mask.to_bytes(4, "little"))
        if any(address in private for private in _PHONE_LAN_NETWORKS):
            try:
                interfaces.append(str(ipaddress.IPv4Interface(f"{address}/{mask}")))
            except ValueError:
                continue
    return list(dict.fromkeys(interfaces))


def tailscale_view_address():
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    client = program_files / "Tailscale" / "tailscale.exe"
    if not client.is_file():
        raise OSError("请在这台电脑安装并登录 Tailscale，再刷新地址。")
    try:
        result = subprocess.run([str(client), "ip", "--4"], stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=4,
                                creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired as error:
        raise OSError("Tailscale 未及时返回地址，请检查其连接状态。") from error
    if result.returncode == 0:
        for value in result.stdout.splitlines():
            try:
                assigned = ipaddress.IPv4Address(value.strip())
            except ValueError:
                continue
            if assigned in _PHONE_TAILNET:
                return str(assigned)
    raise OSError("Tailscale 未返回可用 IPv4。请确认这台电脑已登录并连接到私有网络。")


RECENT_RECORD_LIMIT = 300
AUTO_EXPORT_HINT = f"每积满 {RECENT_RECORD_LIMIT} 条新记录会自动保存到 data 文件夹。"


def export_ready_records(exporter, status):
    if exporter.pending_count < exporter.limit or time.monotonic() < exporter.retry_after:
        return
    drop_notice = f" 写入积压期间有 {exporter.dropped_count} 条新记录未能排队。" if exporter.dropped_count else ""
    try:
        saved = exporter.flush_ready()
    except OSError as error:
        exporter.retry_after = time.monotonic() + 5
        status.set(f"自动导出失败。后续会重试写入 data。{error}{drop_notice}")
        return
    if saved:
        status.set(f"已自动导出到 {saved[-1]}{drop_notice}")


def record_for_auto_export(exporter, status, record):
    exporter.add(record)
    if exporter.pending_count == exporter.limit:
        export_ready_records(exporter, status)


class MonitorInfo(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("monitor", wintypes.RECT),
                ("work", wintypes.RECT), ("flags", wintypes.DWORD)]


@dataclass(frozen=True)
class Window:
    hwnd: int
    pid: int
    thread: int
    title: str
    path: str = ""
    started: int = 0

    @property
    def process_name(self):
        return os.path.basename(self.path) or "路径不可用"

    @property
    def key(self):
        return self.pid, self.started


def bind(dll, name, restype, *argtypes):
    function = getattr(dll, name)
    function.restype = restype
    function.argtypes = argtypes
    return function


class Windows:
    QUERY = 0x1000
    SYNCHRONIZE = 0x00100000
    WAIT_TIMEOUT = 0x102
    HIDE = 0
    MINIMIZE = 6
    SHOW_NO_ACTIVATE = 8
    RESTORE = 9

    def __init__(self):
        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        hwnd, dword, handle, boolean = (
            wintypes.HWND, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL
        )
        self.callback = ctypes.WINFUNCTYPE(boolean, hwnd, wintypes.LPARAM)
        self.enum_windows = bind(user, "EnumWindows", boolean, self.callback, wintypes.LPARAM)
        self.is_visible = bind(user, "IsWindowVisible", boolean, hwnd)
        self.is_minimized = bind(user, "IsIconic", boolean, hwnd)
        self.ancestor = bind(user, "GetAncestor", hwnd, hwnd, wintypes.UINT)
        self.window_rect = bind(user, "GetWindowRect", boolean, hwnd, ctypes.POINTER(wintypes.RECT))
        self.window_monitor = bind(user, "MonitorFromWindow", handle, hwnd, dword)
        self.monitor_info = bind(user, "GetMonitorInfoW", boolean, handle, ctypes.POINTER(MonitorInfo))
        self.window_text = bind(user, "GetWindowTextW", ctypes.c_int, hwnd, wintypes.LPWSTR, ctypes.c_int)
        self.owner = bind(user, "GetWindowThreadProcessId", dword, hwnd, ctypes.POINTER(dword))
        self.show_async = bind(user, "ShowWindowAsync", boolean, hwnd, ctypes.c_int)
        self.window_style = bind(user, "GetWindowLongW", wintypes.LONG, hwnd, ctypes.c_int)
        self.set_position = bind(
            user, "SetWindowPos", boolean, hwnd, hwnd, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, wintypes.UINT,
        )
        self.post_message = bind(
            user, "PostMessageW", boolean, hwnd, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
        )
        self.open_process = bind(kernel, "OpenProcess", handle, dword, boolean, dword)
        self.close_handle = bind(kernel, "CloseHandle", boolean, handle)
        self.wait = bind(kernel, "WaitForSingleObject", dword, handle, dword)
        self.terminate_process = bind(kernel, "TerminateProcess", boolean, handle, wintypes.UINT)
        self.path = bind(
            kernel, "QueryFullProcessImageNameW", boolean, handle, dword,
            wintypes.LPWSTR, ctypes.POINTER(dword),
        )
        filetime_ptr = ctypes.POINTER(wintypes.FILETIME)
        self.times = bind(
            kernel, "GetProcessTimes", boolean, handle,
            filetime_ptr, filetime_ptr, filetime_ptr, filetime_ptr,
        )

    def started(self, handle):
        creation, exit_time, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not self.times(handle, *map(ctypes.byref, (creation, exit_time, kernel, user))):
            raise ctypes.WinError(ctypes.get_last_error())
        return (creation.dwHighDateTime << 32) | creation.dwLowDateTime

    def process(self, pid):
        handle = self.open_process(self.QUERY | self.SYNCHRONIZE, False, pid)
        if not handle:
            return "", 0
        try:
            if self.wait(handle, 0) != self.WAIT_TIMEOUT:
                return "", 0
            buffer = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(buffer))
            path = buffer.value if self.path(handle, 0, buffer, ctypes.byref(size)) else ""
            return path, self.started(handle)
        except OSError:
            return "", 0
        finally:
            self.close_handle(handle)

    def same_process(self, window):
        return window.started != 0 and self.process(window.pid)[1] == window.started

    def window_owner(self, hwnd):
        pid = wintypes.DWORD()
        thread = self.owner(hwnd, ctypes.byref(pid))
        return pid.value, thread

    def same_window(self, window):
        return self.window_owner(window.hwnd) == (window.pid, window.thread)

    def live_window(self, hwnd, expected_pid=None):
        if not hwnd or not self.is_visible(hwnd) or self.ancestor(hwnd, 2) != hwnd:
            return None
        pid, thread = self.window_owner(hwnd)
        if not pid or pid == os.getpid() or (expected_pid is not None and pid != expected_pid):
            return None
        path, started = self.process(pid)
        if not started or not path:
            return None
        title = ctypes.create_unicode_buffer(2048)
        self.window_text(hwnd, title, len(title))
        current = Window(hwnd, pid, thread, title.value.strip() or "（无标题窗口）", path, started)
        return current if self.same_window(current) else None

    def windows(self, target=None, include_untitled=False, resolve_paths=True):
        """List visible windows on the current desktop."""
        found = []

        @self.callback
        def collect(hwnd, _):
            if not self.is_visible(hwnd):
                return True
            pid, thread = self.window_owner(hwnd)
            if not pid or pid == os.getpid() or (target and pid != target.pid):
                return True
            buffer = ctypes.create_unicode_buffer(2048)
            self.window_text(hwnd, buffer, len(buffer))
            title = buffer.value.strip()
            if title or target or include_untitled:
                found.append(Window(hwnd, pid, thread, title or "（无标题窗口）"))
            return True

        if not self.enum_windows(collect, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if not resolve_paths:
            return found
        processes = {target.pid: (target.path, target.started)} if target else {}
        windows = []
        for window in found:
            if window.pid not in processes:
                processes[window.pid] = self.process(window.pid)
            if self.same_window(window):
                path, started = processes[window.pid]
                windows.append(replace(window, path=path, started=started))
        return windows

    def covers_screen(self, window):
        if self.is_minimized(window.hwnd):
            return False
        rectangle = wintypes.RECT()
        if not self.window_rect(window.hwnd, ctypes.byref(rectangle)):
            return False
        monitor = self.window_monitor(window.hwnd, 0)
        information = MonitorInfo(size=ctypes.sizeof(MonitorInfo))
        if not monitor or not self.monitor_info(monitor, ctypes.byref(information)):
            return False
        screen = information.monitor
        return (rectangle.left <= screen.left + 2 and rectangle.right >= screen.right - 2
                and rectangle.top <= screen.top + 2 and rectangle.bottom >= screen.bottom - 2)

    def hide(self, window):
        return self.same_window(window) and self.show_async(window.hwnd, self.HIDE)

    def show(self, window, mode=SHOW_NO_ACTIVATE):
        return self.same_window(window) and self.show_async(window.hwnd, mode)

    def is_topmost(self, window):
        return bool(self.window_style(window.hwnd, -20) & 0x8)  # GWL_EXSTYLE, WS_EX_TOPMOST

    def unpin(self, window):
        # Keep position, size and focus; make the z-order change asynchronously.
        flags = 0x0001 | 0x0002 | 0x0010 | 0x4000
        return self.same_window(window) and self.set_position(window.hwnd, -2, 0, 0, 0, 0, flags)

    def request_close(self, window):
        return self.same_window(window) and self.post_message(window.hwnd, 0x0010, 0, 0)

    @contextmanager
    def verified_process(self, window, extra_access=0):
        access = self.QUERY | self.SYNCHRONIZE | extra_access
        handle = self.open_process(access, False, window.pid)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if self.wait(handle, 0) != self.WAIT_TIMEOUT or self.started(handle) != window.started:
                raise RuntimeError("这个进程已退出，请刷新列表。")
            yield handle
        finally:
            self.close_handle(handle)

    def end(self, window):
        with self.verified_process(window, 0x0001) as handle:  # PROCESS_TERMINATE
            if not self.terminate_process(handle, 1):
                raise ctypes.WinError(ctypes.get_last_error())
            return self.wait(handle, 750) == 0


def panel_window(parent):
    """Ordinary panels stay modeless, including when the main window is pinned."""
    panel = tk.Toplevel(parent)
    if parent.winfo_viewable():
        panel.transient(parent)
    def escape(_):
        if panel.grab_current() is None:
            command = panel.protocol("WM_DELETE_WINDOW")
            if command:
                panel.tk.call(command)
            else:
                panel.destroy()
        return "break"
    panel.bind("<Escape>",escape)
    return panel


def present_panel(panel):
    panel.deiconify()
    panel.lift()
    panel.focus_set()


class PendingRead:
    """One outstanding read per view. A slow source cannot accumulate worker threads."""
    def __init__(self, owner):
        self.owner = owner
        self.timer = None
        self.busy = False

    def start(self, fetch, deliver):
        if self.busy:
            return False
        self.busy = True
        result = []

        def read():
            try:
                result.append((fetch(), None))
            except Exception as exc:
                result.append((None, exc.with_traceback(None)))

        threading.Thread(target=read,daemon=True,name="PopupControl read").start()
        self.timer = self.owner.after(25, self._poll, result, deliver)
        return True

    def _poll(self, result, deliver):
        # Do not capture the panel inside a self-referencing callback. Releasing the
        # last reference on a worker thread makes Tk variables destruct off-thread.
        if not result:
            self.timer = self.owner.after(40, self._poll, result, deliver)
            return
        self.timer = None
        self.busy = False
        deliver(*result[0])

    def cancel(self):
        if self.timer is not None:
            self.owner.after_cancel(self.timer)
            self.timer = None
        self.busy = False


def desktop_snapshot(api, previous, queued, changed, force):
    """Collect window properties once per pass. No Tk calls or process changes here."""
    current = api.windows(include_untitled=True, resolve_paths=False)
    by_handle = {(w.hwnd,w.pid): w for w in current}
    visibility, states, noticed = {}, {}, {}
    for hwnd,pid in queued:
        held = changed.get(hwnd)
        known = held[0] if held and held[0].pid == pid else None
        noticed[hwnd,pid] = by_handle.get((hwnd,pid)) or known or Window(hwnd,pid,0,"（窗口已关闭）")
    for w in current:
        key = (w.hwnd,w.pid,w.thread)
        minimized = bool(api.is_minimized(w.hwnd))
        full = not minimized and bool(api.covers_screen(w))
        pinned = not minimized and bool(api.is_topmost(w))
        visibility[key] = (full,minimized,pinned,w.title)
        if previous is not None and (key not in previous or (full and not previous[key][0])):
            noticed[w.hwnd,w.pid] = w
        states[w.hwnd] = ("已最小化" if minimized else "全屏 · 置顶" if full and pinned else
                          "全屏" if full else "已置顶" if pinned else "正常显示")
    if not force and not noticed and visibility == previous and not changed:
        return visibility,None,None,(),()

    processes = {}
    def resolve(w):
        if w.pid not in processes:
            processes[w.pid] = api.process(w.pid)
        path,started = processes[w.pid]
        return replace(w,title=w.title or "（无标题窗口）",path=path,started=started)

    # A single application can have hundreds of windows. Resolve the PID only once.
    rows = [resolve(w) for w in current if api.same_window(w)]
    events = [resolve(w) for w in noticed.values()]
    stale = []
    for hwnd, pair in changed.items():
        window = pair[0]
        if not api.same_window(window) or not api.same_process(window):
            stale.append((hwnd,pair))
        elif hwnd not in states:
            states[hwnd] = "已隐藏"
    return visibility,rows,states,events,stale


class PopupControl:
    def __init__(self, root, api):
        self.root = root
        self.api = api
        self.is_admin = popup_is_admin()
        self.changed = {}
        self.watched = None
        self.active_policy = ("", False)
        self.next_audio_check = 0
        self.rows = {}
        self.audio_job = None
        self.audit_job = None
        self.tray = None
        self.safety_panel = None
        self.python_panel = None
        self.popup_events = None
        self.previous_windows = None
        self.window_states = {}
        self.desktop_read = PendingRead(root)
        self.watch_read = PendingRead(root)
        self.scan_timer = None
        self.scan_needed = False
        self.scan_notify = False
        self.row_cache = {}
        self.popup_records = deque(maxlen=RECENT_RECORD_LIMIT)
        self.popup_export = AutoExport("popups", RECENT_RECORD_LIMIT)
        self.popup_export_status = tk.StringVar(value=AUTO_EXPORT_HINT)
        self.popup_serial = 0
        self.popup_dialog = None
        self.help_dialog = None
        self.audio_trace = None
        self.connection_panels = {}
        self.mobile_panel = None
        self.privacy_panel = None
        self.daily=None
        self.sampler=None
        self.sharing_locked = tk.BooleanVar(root, True)
        self.redact = root.private_logs = tk.BooleanVar(root, True)
        self.popup_export.set_redaction(True)
        self.display_protect = tk.BooleanVar(root, False)
        self.protection_status = tk.StringVar(root, "未启用窗口保护。")
        self.protection_results = {}
        root.bind_all("<Map>", self.check_mapped, add="+")

        self.guard_target = self.guard_stop = self.guard_job = self.guard_result = None
        self.responder = None
        self.active_scope = next(iter(WATCH_SCOPES))
        self.watch_requests = 0
        self.watch_update = 0
        self.watch_refresh = None
        self.summon_timer = None
        self.closed = False
        build_desktop(self)
        root.bind("<F5>", lambda _: self.refresh())
        root.protocol("WM_DELETE_WINDOW", self.on_main_close)
        self.report("正在读取桌面窗口…")
        try:
            self.startup_enabled.set(popup_startup_enabled())
            if self.startup_enabled.get() and not popup_startup_points_here():
                self.report("登录自启登记指向其他位置。取消勾选后重新勾选，可改用当前 EXE。")
        except OSError as error:
            self.report(f"无法读取登录自启设置。{error}")
        try:
            self.popup_events = PopupEvents()
        except OSError:
            self.report("Windows 窗口通知不可用，已启用定期检查。")
        self.refresh(notify=False)
        self.responder = PopupResponder(self.api)
        if not self.responder.hotkey:
            self.shortcut_title.set("  快捷键不可用")
            self.shortcut_label.set("快捷键已被占用或不可用。可勾选右下方的「工具置顶」或从托盘打开。")
        root.bind("<Destroy>", self.cleanup_responder, add="+")
        root.after(45, self.watch_tick)
        root.after(1400, self.guard_tick)

    def start_daily(self,home=None):
        if self.daily or self.closed:
            return
        self.daily=DailyJournal("弹窗控制",home)
        self.sampler=DailySampler(self.daily,self.api)
        self.root.daily_sampler=self.sampler
        self.run_event("工具启动",pid=os.getpid())
        self.sampler.start()
        self.update_daily_status()

    def update_daily_status(self):
        if self.closed or not self.daily:
            return
        title="每日日志 · 记录中"
        if self.daily.failed:
            title=f"日志 · {self.daily.failed} 条未保存"
        elif self.sampler.failed:
            title="日志 · 采样异常"
        elif not all(self.sampler.modes.values()):
            title="日志 · 部分暂停"
        self.daily_label.set(title)
        self.root.after(2000,self.update_daily_status)

    def run_event(self,event,**fields):
        if self.daily:
            self.daily.write("运行日志",event,**fields)

    def open_daily(self):
        self.open_privacy()
        self.privacy_panel.tab("日志")

    def cleanup_responder(self, event):
        if event.widget != self.root:
            return
        self.closed = True
        if self.daily:
            self.sampler.close()
            self.run_event("工具退出")
            self.daily.close()
        self.desktop_read.cancel()
        self.watch_read.cancel()
        if self.responder:
            self.responder.close()
        if self.popup_events:
            self.popup_events.close()
        for timer in self.root.tk.splitlist(self.root.tk.call("after", "info")):
            try:
                self.root.after_cancel(timer)
            except tk.TclError:
                pass

    def summon(self, window):
        active = getattr(self.root,"_popup_prompt",None)
        if active and active.winfo_exists():
            present_panel(active)
            return
        self.root.deiconify()
        self.root.attributes("-topmost", True)
        self.root.lift()
        self.root.focus_force()
        if self.summon_timer:
            self.root.after_cancel(self.summon_timer)
        def release_pin():
            self.summon_timer = None
            self.toggle_topmost()
        self.summon_timer = self.root.after(10000, release_pin)
        if not self.topmost.get():
            self.report("工具临时置顶 10 秒。可勾选「工具置顶」保持在前方。")
        if not window or not self.api.same_window(window) or not self.api.same_process(window):
            return
        self.search.set("")
        self.only_popups.set(False)
        if window.title == "（无标题窗口）":
            self.untitled.set(True)
        row = str(window.hwnd)
        self.rows[window.hwnd] = window
        self.render_rows()
        self.refresh(notify=False)
        candidate = self.rows.get(window.hwnd)
        if (candidate and candidate.key == window.key and candidate.thread == window.thread
                and self.tree.exists(row)):
            self.tree.selection_set(row)
            self.tree.see(row)
            self.tree.focus(row)
            self.update_details()
            self.report(f"已选中原前台窗口  ·  {window.process_name}  ·  PID {window.pid}。请核对后操作。")

    def copy_selected_path(self):
        window = self.selected()
        if window and window.path:
            self.root.clipboard_clear()
            self.root.clipboard_append(window.path)
            self.report("已复制所选程序路径。")

    def toggle_topmost(self):
        self.root.attributes("-topmost", self.topmost.get())

    def toggle_startup(self):
        enabled = self.startup_enabled.get()
        try:
            set_popup_startup(enabled)
        except (OSError, ValueError, RuntimeError) as error:
            self.startup_enabled.set(not enabled)
            self.report(f"无法修改登录自启。{error}")
        else:
            self.run_event("更新工具登录自启",启用=enabled)
            self.report("已登记登录自启。登录时仍需按 Windows 提示授权。" if enabled else "已移除 PopupControl 的登录自启登记。")

    def report(self, message):
        self.status.set(message)

    def refresh(self, notify=True):
        if self.closed:
            return
        self.scan_needed = True
        self.scan_notify |= notify
        self.track_popups()

    def accept_scan(self, result, error, notify):
        if self.closed:
            return
        try:
            if error:
                self.report(f"无法刷新窗口。{error}")
                return
            initial = self.previous_windows is None
            self.previous_windows, visible, states, noticed, stale = result
            if visible is None:
                return
            updated = False
            for window in noticed:
                updated = self.capture_popup(window) or updated
            if updated and self.popup_dialog and self.popup_dialog.winfo_exists():
                self.render_popup_log()
            for hwnd,pair in stale:
                if self.changed.get(hwnd) == pair:
                    self.changed.pop(hwnd,None)
            selection = self.tree.selection()
            selected = self.rows.get(int(selection[0])) if selection else None
            rows = {window.hwnd:window for window in visible}
            for hwnd, (window, _) in self.changed.items():
                rows.setdefault(hwnd,window)
            if selected:
                current = rows.get(selected.hwnd)
                # A hotkey can select a newly restored window after this read started.
                # Keep it until the queued refresh only if its live identity still matches.
                if (not current and self.scan_needed and self.api.same_window(selected)
                        and self.api.same_process(selected) and self.api.is_visible(selected.hwnd)):
                    current = rows[selected.hwnd] = selected
                if not current or (current.key,current.thread) != (selected.key,selected.thread):
                    self.tree.selection_remove(selection[0])
            if initial or updated or notify or self.rows != rows or self.window_states != states or self.changed:
                self.rows, self.window_states = rows, states
                self.render_rows()
            if notify or (initial and self.status.get()=="正在读取桌面窗口…"):
                self.report("请选择要处理的窗口。")
        finally:
            export_ready_records(self.popup_export,self.popup_export_status)
            self.scan_timer = self.root.after(35 if self.scan_needed else 700,self.track_popups)

    def render_rows(self, *_):
        query = self.search.get().strip().casefold()
        show_untitled, only = self.untitled.get(), self.only_popups.get()
        flagged = {(window.key,window.hwnd) for _, _, window in self.popup_records}
        rendered = {}
        for window in self.rows.values():
            searchable = f"{window.title} {window.path} {window.pid}".casefold()
            marked = (window.key,window.hwnd) in flagged
            if query not in searchable or (only and not marked):
                continue
            if not show_untitled and window.title=="（无标题窗口）" and not marked and window.hwnd not in self.changed:
                continue
            state = self.window_states.get(window.hwnd, "正常显示")
            if marked:
                state = {"正常显示":"检测到弹窗","已置顶":"置顶弹窗"}.get(state,state)
            held = window.hwnd in self.changed and state in {"已隐藏","已最小化"}
            tags = ("held",) if held else ("popup",) if marked else ("even",) if len(rendered) % 2 else ()
            rendered[str(window.hwnd)] = ((window.title,window.process_name,window.pid,state),
                                          "held" if held else "new" if marked else "normal",tags)
        removed = self.row_cache.keys() - rendered.keys()
        if removed:
            self.tree.delete(*removed)
        for iid,record in rendered.items():
            if self.row_cache.get(iid) == record:
                continue
            values,icon,tags = record
            if iid in self.row_cache:
                self.tree.item(iid,values=values,image=self.art[icon],tags=tags)
            else:
                self.tree.insert("","end",iid=iid,values=values,image=self.art[icon],tags=tags)
        if list(rendered) != list(self.row_cache):
            self.tree.set_children("",*rendered)
        label = "  弹窗记录" + (f"  {len(self.popup_records)}" if self.popup_records else "")
        if label != self.record_label.get():
            self.record_label.set(label)
        if rendered == self.row_cache and self.count_label.get():
            return
        self.row_cache = rendered
        count = len(rendered)
        self.count_label.set(f"{count} 个")
        if count:
            self.empty.place_forget()
        else:
            self.empty.place(relx=0.5,rely=0.6,anchor="center")
        self.update_details()

    def update_details(self, _=None):
        selection = self.tree.selection()
        window = self.rows.get(int(selection[0])) if selection else None
        self.path_text.set((window.path or "无法读取这个进程的程序路径") if window else "选择一行可查看程序路径。")
        if not self.watched:
            self.watching_text.set(f"{window.process_name}  ·  PID {window.pid}" if window else "在左侧选择一个窗口")

    def capture_popup(self, window, *, intercepted=False):
        now = time.time()
        if any((entry.hwnd,entry.key) == (window.hwnd,window.key) and now - recorded < 1.5
               for _, recorded, entry in reversed(self.popup_records)):
            return False
        self.popup_serial += 1
        self.popup_records.append((self.popup_serial, now, window))
        self.run_event("请求拦截" if intercepted else "发现弹窗",pid=window.pid,程序=window.process_name)
        record_for_auto_export(self.popup_export, self.popup_export_status, {
            "event":"popup","time":datetime.fromtimestamp(now).astimezone().isoformat(timespec="milliseconds"),
            "pid":window.pid,"process_creation_filetime":window.started,
            "window_title":window.title,"executable":window.path,"intercept_requested":intercepted,
        })
        return True

    def track_popups(self):
        if self.closed:
            return
        if self.scan_timer is not None:
            self.root.after_cancel(self.scan_timer)
            self.scan_timer = None
        if self.desktop_read.busy:
            self.scan_needed = True
            return
        queued = self.popup_events.drain() if self.popup_events else []
        api, previous, held = self.api, self.previous_windows, self.changed.copy()
        force, notify = self.scan_needed, self.scan_notify
        self.scan_needed = self.scan_notify = False
        self.desktop_read.start(
            lambda: desktop_snapshot(api,previous,queued,held,force),
            lambda result,error: self.accept_scan(result,error,notify),
        )

    def open_popup_log(self):
        if self.popup_dialog and self.popup_dialog.winfo_exists():
            present_panel(self.popup_dialog)
            return
        self.popup_dialog = panel_window(self.root)
        self.popup_dialog.title("弹窗记录")
        self.popup_dialog.geometry("935x395")
        body = ttk.Frame(self.popup_dialog, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="双击一条记录可在主界面定位仍存在的窗口。红色标记仅表示检测到了弹窗。",
                  wraplength=850).pack(anchor="w", pady=(0, 7))
        self.popup_table = results_table(body, (("time", "时间", 85), ("title", "窗口标题", 245),
                                               ("pid", "PID", 65), ("path", "程序位置", 520)))
        actions = ttk.Frame(body)
        actions.pack(fill="x",pady=(10,0))
        self.popup_table.bind("<Double-1>",lambda _: self.locate_popup())
        popup_button(actions,"定位所选窗口",self.locate_popup,"search").pack(side="left",padx=(0,8))
        popup_button(actions,"复制所选程序路径",self.copy_popup_path,"copy").pack(side="left")
        ttk.Label(body, textvariable=self.popup_export_status, wraplength=850).pack(anchor="w", pady=(5, 0))
        self.render_popup_log()

    def render_popup_log(self):
        selected = self.popup_table.selection()
        self.popup_table.delete(*self.popup_table.get_children())
        for serial, recorded, window in reversed(self.popup_records):
            stamp = time.strftime("%H:%M:%S", time.localtime(recorded))
            self.popup_table.insert("", "end", iid=str(serial),
                                    values=(stamp, window.title, window.pid, window.path or "未能读取"))
        if selected and self.popup_table.exists(selected[0]):
            self.popup_table.selection_set(selected[0])

    def copy_popup_path(self):
        selection = self.popup_table.selection()
        for serial, _, window in self.popup_records:
            if selection and str(serial) == selection[0] and window.path:
                self.root.clipboard_clear()
                self.root.clipboard_append(window.path)
                return

    def locate_popup(self):
        selection = self.popup_table.selection()
        for serial, _, window in self.popup_records:
            if selection and str(serial) == selection[0]:
                if (window.thread and self.api.same_window(window) and self.api.same_process(window)
                        and (self.api.is_visible(window.hwnd) or window.hwnd in self.changed)):
                    self.popup_dialog.destroy()
                    self.summon(window)
                else:
                    self.popup_export_status.set("该窗口已关闭、已变化或无权读取。请等待下一次出现。")
                return
        self.popup_export_status.set("请先选择一条记录。")

    def open_audio_trace(self):
        if self.audio_trace and self.audio_trace.dialog.winfo_exists():
            present_panel(self.audio_trace.dialog)
            return
        self.audio_trace = AudioTrace(self.root, self.api, self.open_connections, self.audit, self.python_network)

    def open_connections(self, target=None):
        window = target if target is not None else self.selected()
        if not window:
            return
        self.connection_panels = {key: panel for key, panel in self.connection_panels.items()
                                  if panel.dialog.winfo_exists()}
        panel = self.connection_panels.get(window.key)
        if panel:
            present_panel(panel.dialog)
        else:
            self.connection_panels[window.key] = ConnectionsPanel(self.root, self.api, window, self.audit)

    def open_privacy(self):
        if not self.privacy_panel or not self.privacy_panel.dialog.winfo_exists():
            self.privacy_panel = PrivacyPanel(self)
        present_panel(self.privacy_panel.dialog)

    def check_mapped(self, event):
        if self.display_protect.get() and isinstance(event.widget, (tk.Tk,tk.Toplevel)):
            self.set_window_protection(event.widget, True)

    def set_window_protection(self, widget, on):
        try:
            user = ctypes.WinDLL("user32",use_last_error=True)
            ancestor = bind(user, "GetAncestor", wintypes.HWND, wintypes.HWND, wintypes.UINT)
            change = bind(user,"SetWindowDisplayAffinity",wintypes.BOOL,wintypes.HWND,wintypes.DWORD)
            handle = ancestor(widget.winfo_id(),2)
            # WDA_MONITOR blanks this app's window content on supported capture paths.
            success = bool(handle and change(handle,1 if on else 0))
        except (tk.TclError,OSError,AttributeError):
            success = False
        self.protection_results[widget] = success
        self.protection_results = {w:v for w,v in self.protection_results.items() if w.winfo_exists()}
        if not all(self.protection_results.values()):
            self.protection_status.set("部分窗口未能应用设置，请避免展示敏感内容。")
        else:
            self.protection_status.set("Windows 已接受本工具的窗口保护请求。" if on else "未启用窗口保护。")

    def change_protection(self):
        self.protection_results.clear()
        pending = [self.root]
        while pending:
            obj = pending.pop()
            pending.extend(obj.winfo_children())
            if isinstance(obj,(tk.Tk,tk.Toplevel)) and (obj.winfo_ismapped() or not self.display_protect.get()):
                self.set_window_protection(obj,self.display_protect.get())

    def privacy_changed(self):
        if self.sharing_locked.get() and self.mobile_panel:
            self.mobile_panel.stop()
            self.mobile_panel.status.set("已锁定手机共享。可在「隐私与限制」中查看设置。")
        enabled = self.redact.get()
        self.popup_export.set_redaction(enabled)
        if self.audio_trace:
            self.audio_trace.auto_export.set_redaction(enabled)
        for panel in self.connection_panels.values():
            if not panel.closed:
                panel.auto_export.set_redaction(enabled)
                if enabled and panel.log:
                    panel.stop_log()

    def open_mobile(self):
        if not self.mobile_panel:
            self.mobile_panel = MobilePanel(self)
        if self.sharing_locked.get():
            self.mobile_panel.status.set("已锁定手机共享。可在「隐私与限制」中查看设置。")
        present_panel(self.mobile_panel.dialog)

    def mobile_snapshot(self):
        if self.sharing_locked.get():
            return {}
        popups = [
            {"time": time.strftime("%H:%M:%S", time.localtime(recorded)), "pid": window.pid,
             "program": os.path.basename(window.path) or "未识别程序"}
            for _, recorded, window in reversed(list(self.popup_records)[-30:])
        ]
        audio = []
        if self.audio_trace:
            audio = [{"time": seen, "pid": pid, "program": os.path.basename(path), "state": state}
                     for seen, pid, state, path in reversed(list(self.audio_trace.records.values())[-30:])]
        panels = [panel for panel in self.connection_panels.values() if panel.dialog.winfo_exists()]
        connections = []
        for panel in panels:
            for (address, port), (seen, state, sent, received) in reversed(list(panel.records.items())[-30:]):
                connections.append({
                    "time": seen, "pid": panel.window.pid, "program": panel.window.process_name,
                    "remote_ip": address, "remote_port": port, "state": state,
                    "sent_total_bytes": sent, "received_total_bytes": received,
                })
        connections.sort(key=lambda record: record["time"], reverse=True)
        return {
            "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "popup_count": len(self.popup_records),
            "audio_count": len(self.audio_trace.records) if self.audio_trace else 0,
            "connection_count": sum(len(panel.records) for panel in panels),
            "watch_active": self.watched is not None,
            "guard_active": self.guard_target is not None,
            "audio_active": bool(self.audio_trace and self.audio_trace.active.get()),
            "popups": popups, "audio": audio, "connections": connections[:30],
        }

    def show_help(self):
        if self.help_dialog and self.help_dialog.winfo_exists():
            present_panel(self.help_dialog)
            return
        dialog = self.help_dialog = panel_window(self.root)
        dialog.title("各功能的作用")
        dialog.geometry("735x565")
        text = tk.Text(dialog, padx=15, pady=12, wrap="word")
        scrollbar = ttk.Scrollbar(dialog, command=text.yview)
        text.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        text.insert("1.0", FEATURE_HELP)
        text.configure(state="disabled")

    def selected(self):
        selection = self.tree.selection()
        if not selection:
            self.report("请先在列表中选择一个窗口。")
            return None
        window = self.rows.get(int(selection[0]))
        if not window or not self.api.same_window(window) or not self.api.same_process(window):
            self.refresh(notify=False)
            self.report("窗口已退出、已更换，或当前账户无权读取此进程。")
            return None
        return window

    def control_window(self, mode):
        window = self.selected()
        if window:
            if self.apply_mode(window, mode):
                self.run_event("已发送窗口请求",pid=window.pid,程序=window.process_name,操作=mode)
                self.report(f"已发送「{mode}」请求。")
                self.root.after(250, lambda: self.refresh(notify=False))
            else:
                self.report("窗口已经是相应状态，或请求无法发出。")

    def apply_mode(self, window, mode):
        ok = apply_window_request(self.api, window, mode)
        if ok:
            self.remember_change(window, mode)
        return ok

    def remember_change(self, window, mode):
        if mode not in ("隐藏窗口", "最小化窗口"):
            return
        previous = self.changed.get(window.hwnd)
        if not previous or previous[0].key != window.key or previous[0].thread != window.thread:
            restore = self.api.SHOW_NO_ACTIVATE if mode == "隐藏窗口" else self.api.RESTORE
            self.changed[window.hwnd] = window, restore

    def request_close(self):
        window = self.selected()
        if window:
            if self.api.request_close(window):
                self.run_event("已发送关闭请求",pid=window.pid,程序=window.process_name)
                self.report("已发送关闭请求。稍后按 F5 检查窗口是否退出。")
                self.root.after(500, lambda: self.refresh(notify=False))
            else:
                self.report("无法向此窗口发送关闭请求。")

    def show(self):
        window = self.selected()
        if not window:
            return
        if self.watched and window.key == self.watched.key:
            self.report("请先点击「停止并恢复窗口」。")
        elif window.hwnd not in self.changed:
            self.report("请选择由本工具隐藏或最小化的窗口。")
        elif self.api.show(window, self.changed[window.hwnd][1]):
            self.changed.pop(window.hwnd, None)
            self.run_event("已发送恢复窗口请求",pid=window.pid,程序=window.process_name)
            self.report("已发送恢复窗口请求。")
            self.root.after(250, lambda: self.refresh(notify=False))
        else:
            self.report("无法发送恢复请求，请刷新列表后重试。")

    def watch(self):
        window = self.selected()
        if not window:
            return
        if self.watched:
            self.report("请先停止当前的监控。")
            return
        mode, mute = self.watch_mode.get(), self.watch_mute.get()
        scope = self.watch_scope.get()
        if mode == "保持窗口原样" and not mute:
            self.report("请选择窗口操作，或勾选「持续静音」。")
            return
        actions = " + ".join((mode, "持续静音")) if mute else mode
        if messagebox.askokcancel(
            "开始拦截", f"{window.process_name}   ·   PID {window.pid}\n{window.title}\n\n"
            f"范围    {scope}\n操作    {actions}\n\n只对本次运行有效。请确认所选程序及范围。", parent=self.root,
        ):
            if not self.api.same_process(window) or not self.api.same_window(window):
                self.refresh(notify=False)
                self.report("目标已经变化，请重新选择窗口。")
                return
            self.watched = window
            self.run_event("启动持续拦截",pid=window.pid,程序=window.process_name,处理方式=actions)
            self.active_scope = scope
            self.active_policy = (mode, mute)
            self.next_audio_check = 0
            self.watch_update = 0
            self.watch_requests = 0
            self.watch_rejected = False
            self.start_button.pack_forget()
            self.stop_button.configure(state="normal")
            self.stop_button.pack(fill="x")
            self.scope_box.configure(state="disabled")
            self.mode_box.configure(state="disabled")
            self.mute_check.configure(state="disabled")
            self.rule_badge.configure(text="已开启",style="Online.TLabel")
            self.watching_text.set(f"{window.process_name}  ·  PID {window.pid}")
            self.responder.arm(window, scope, mode)
            self.report(f"已开启  ·  {scope}  ·  {actions}")
            self.suppress([window])
            if (scope == "所选窗口及同线程遮罩" and self.watched is window
                    and mode != "保持窗口原样" and not self.watch_read.busy):
                self.check_visible_group()

    def accepted(self, window, mode, count):
        self.remember_change(window, mode)
        self.watch_requests += count
        self.capture_popup(window, intercepted=True)
        if self.watch_refresh is None:
            def refresh_after_request():
                self.watch_refresh = None
                self.refresh(notify=False)
                if self.popup_dialog and self.popup_dialog.winfo_exists():
                    self.render_popup_log()
            self.watch_refresh = self.root.after(125,refresh_after_request)

    def drain_responder(self):
        requests, summon = self.responder.drain()
        for window, mode, ok, count in requests:
            if not self.watched or self.watched.key != window.key:
                continue
            if count:
                self.accepted(window,mode,count)
            if not ok:
                self.watch_rejected = True
        if summon and not self.closed:
            self.summon(summon[0])

    def suppress(self, windows):
        target = self.watched
        if not self.api.same_process(target):
            self.stop_watch(restore=False)
            self.report("目标进程已退出，监控已停止。")
            return
        if self.active_scope == "仅所选窗口" and not self.api.same_window(target):
            self.stop_watch()
            self.report("所选窗口已关闭。本次拦截已停止。")
            return
        mode, mute = self.active_policy
        try:
            if mode != "保持窗口原样":
                for window in windows:
                    if (not watch_matches(self.api,target,self.active_scope,window)
                            or not self.api.same_process(target)):
                        continue
                    ok = self.apply_mode(window, mode)
                    if ok:
                        self.accepted(window,mode,1)
                    elif ok is False:
                        self.watch_rejected = True
                channel = "事件响应" if self.responder.listening else "定时检查"
                hint = "有请求未成功，请核对窗口权限。" if self.watch_rejected else "仅对当前进程实例生效。"
                status = f"{channel}  ·  已发出 {self.watch_requests} 次请求\n{hint}"
                if self.rule_hint.get() != status:
                    self.rule_hint.set(status)
        except OSError as error:
            self.report(f"无法检查目标窗口：{error}")
        if mute and time.monotonic() >= self.next_audio_check:
            self.audio(True, target)
            self.next_audio_check = time.monotonic() + 2

    def check_visible_group(self):
        api, target = self.api, self.watched
        def complete(windows,error):
            if self.watched is target:
                if error:
                    self.report(f"窗口复查未完成。{error}")
                else:
                    self.suppress(windows)
        self.watch_read.start(lambda:api.windows(target),complete)

    def watch_tick(self):
        try:
            self.drain_responder()
            if self.watched and not self.watch_read.busy and time.monotonic() >= self.watch_update:
                self.watch_update = time.monotonic() + (0.45 if self.responder.listening else 0.15)
                if self.active_policy[0] == "保持窗口原样":
                    self.watch_update = time.monotonic() + 1
                    self.suppress([])
                else:
                    self.check_visible_group()
        finally:
            if not self.closed:
                self.root.after(45 if self.watched else 80, self.watch_tick)

    def restore(self, key=None):
        for hwnd, (window, mode) in tuple(self.changed.items()):
            if key is None or key == window.key:
                if not self.api.same_process(window) or not self.api.same_window(window):
                    self.changed.pop(hwnd, None)
                elif self.api.show(window, mode):
                    self.changed.pop(hwnd, None)

    def stop_watch(self, restore=True):
        target = self.watched
        if target:
            self.run_event("停止持续拦截",pid=target.pid,程序=target.process_name)
        self.watch_read.cancel()
        self.responder.arm(None,None,None)
        self.drain_responder()
        self.watched = None
        self.stop_button.pack_forget()
        self.start_button.pack(fill="x")
        self.stop_button.configure(state="disabled")
        self.scope_box.configure(state="readonly")
        self.mode_box.configure(state="readonly")
        self.mute_check.configure(state="normal")
        self.rule_badge.configure(text="未开启",style="Badge.TLabel")
        self.rule_hint.set(WATCH_SCOPES[self.watch_scope.get()])
        self.update_details()
        if target and restore:
            self.restore(target.key)
            if any(window.key == target.key for window, _ in self.changed.values()):
                self.report("已停止监控。部分窗口恢复请求未能发出，可以选中后重试。")
            else:
                self.report("已停止拦截。可选择「解除静音」来恢复声音。" if self.active_policy[1]
                            else "已停止拦截，并已请求恢复隐藏或最小化的窗口。")
        self.root.after(250, lambda: self.refresh(notify=False))

    def end(self):
        window = self.selected()
        if not window:
            return
        if not messagebox.askyesno(
            "结束进程",
            f"结束 {window.process_name}（PID {window.pid}）？\n\n"
            f"{window.title}\n{window.path}\n\n"
            "这个进程的所有窗口和工作都会结束，未保存的数据可能丢失。",
            parent=self.root, default="no",
        ):
            return
        try:
            if self.api.end(window):
                self.run_event("已结束所选进程",pid=window.pid,程序=window.process_name)
                self.report(f"进程 {window.pid} 已结束。")
            else:
                self.run_event("已发送结束进程请求",pid=window.pid,程序=window.process_name)
                self.report(f"已向进程 {window.pid} 发出结束请求。")
        except (OSError, RuntimeError) as error:
            self.run_event("结束所选进程失败",pid=window.pid,程序=window.process_name)
            self.report(f"无法结束进程：{error}")
        self.refresh(notify=False)

    def audio(self, mute, target=None):
        if self.audio_job:
            return
        window = target if target else self.selected()
        if not window:
            return
        result = []
        action = "静音" if mute else "解除静音"
        if not target:
            self.run_event("请求"+action,pid=window.pid,程序=window.process_name)

        def run():
            try:
                with self.api.verified_process(window):
                    count = set_process_mute(window.pid, mute)
                if count:
                    result.append(f"已为 PID {window.pid} 的 {count} 个音频会话{action}。")
                else:
                    result.append("没有找到可调整的音频会话。请在播报时重试，或查看系统音量混合器。")
            except Exception as error:
                result.append(f"无法{action}：{error}")

        def poll():
            if self.audio_job.is_alive():
                self.root.after(100, poll)
                return
            self.audio_job = None
            self.mute_button.configure(state="normal")
            self.unmute_button.configure(state="normal")
            if not target:
                self.report(result[0])

        self.mute_button.configure(state="disabled")
        self.unmute_button.configure(state="disabled")
        if not target:
            self.report(f"正在对 PID {window.pid} 执行{action}。")
        self.audio_job = threading.Thread(target=run, daemon=True)
        self.audio_job.start()
        self.root.after(100, poll)

    def audit(self, target=None):
        if self.audit_job:
            return
        window = target if target is not None else self.selected()
        if not window:
            return
        if not window.path:
            self.report("无法读取程序路径，因此无法检查来源。")
            return
        result = []

        def run():
            try:
                with self.api.verified_process(window):
                    result.append(source_report(window))
            except (OSError, subprocess.SubprocessError, RuntimeError) as error:
                result.append(f"来源检查失败：{error}")

        def poll():
            if self.audit_job.is_alive():
                self.root.after(150, poll)
                return
            self.audit_job = None
            self.audit_button.configure(state="normal")
            self.report("来源检查结束。")
            self.show_audit(window, result[0])

        self.audit_button.configure(state="disabled")
        self.report(f"正在检查 {window.process_name} 的来源。")
        self.audit_job = threading.Thread(target=run, daemon=True)
        self.audit_job.start()
        self.root.after(150, poll)

    def show_audit(self, window, report):
        dialog = panel_window(self.root)
        dialog.title(f"程序来源 · {window.process_name}（PID {window.pid}）")
        dialog.geometry("760x510")
        dialog.minsize(540, 340)
        if self.topmost.get():
            dialog.attributes("-topmost", True)
        body = ttk.Frame(dialog, padding=12)
        body.pack(fill="both", expand=True)
        content = ttk.Frame(body)
        content.pack(fill="both", expand=True, pady=(0, 8))
        report_box = tk.Text(content, wrap="word", padx=8, pady=8)
        scrollbar = ttk.Scrollbar(content, command=report_box.yview)
        report_box.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        report_box.pack(side="left", fill="both", expand=True)
        report_box.insert("1.0", report)
        report_box.configure(state="disabled")
        ttk.Button(body, text="保存报告…", command=lambda: self.save_audit(dialog, report)).pack(side="left")
        ttk.Button(body, text="关闭", command=dialog.destroy).pack(side="right")

    def save_audit(self, dialog, report):
        destination = filedialog.asksaveasfilename(
            parent=dialog, title="保存程序来源报告", initialfile="程序来源报告.txt",
            defaultextension=".txt", filetypes=[("文本文件", "*.txt")],
        )
        if destination:
            try:
                with open(destination, "w", encoding="utf-8-sig") as file:
                    file.write(report + "\n")
            except OSError as error:
                messagebox.showerror("无法保存报告", str(error), parent=dialog)

    def safety(self):
        selected = self.selected() if self.tree.selection() else None
        if self.safety_panel and self.safety_panel.dialog.winfo_exists():
            present_panel(self.safety_panel.dialog)
            return
        self.safety_panel = SafetyPanel(self.root, selected.path if selected else "", self)

    def python_network(self, value=""):
        if isinstance(value,Window):
            value = value.path
        if self.python_panel and self.python_panel.dialog.winfo_exists():
            present_panel(self.python_panel.dialog)
            if value and not self.python_panel.job:
                self.python_panel.prefill(value)
            return
        self.python_panel = PythonNetworkPanel(self,value)

    def start_guard(self, path):
        if self.guard_target or self.guard_job:
            self.guard_status.set("请先停止现有的运行拦截。")
            return
        self.guard_target = path
        self.guard_stop = threading.Event()
        self.guard_status.set(f"运行拦截中  {path}")

    def stop_guard(self):
        if self.guard_stop:
            self.guard_stop.set()
        self.guard_target = None
        self.guard_status.set("运行拦截已停止。")

    def guard_tick(self):
        if self.guard_job and not self.guard_job.is_alive():
            self.guard_job = None
            if self.guard_target and self.guard_result:
                self.guard_status.set(self.guard_result)
        if self.guard_target and not self.guard_job:
            path, stop = self.guard_target, self.guard_stop
            self.guard_result = None

            def run():
                try:
                    sent, failed = stop_matching_images(self.api, path, Window, stop_event=stop)
                    if sent or failed:
                        self.guard_result = f"运行拦截中  {path}。本轮结束请求 {sent} 个，失败 {failed} 个。"
                except (OSError, RuntimeError, ValueError) as error:
                    self.guard_result = f"运行拦截检查失败：{error}"

            self.guard_job = threading.Thread(target=run, daemon=True)
            self.guard_job.start()
        self.root.after(1400, self.guard_tick)

    def on_main_close(self):
        if self.closed:
            return
        if not self.root.winfo_viewable():
            self.foreground()
        messagebox.choose_close(self.root, self.background, self.close)

    def close(self):
        if self.closed:
            return
        if self.privacy_panel and self.privacy_panel.writing:
            self.foreground()
            present_panel(self.privacy_panel.dialog)
            self.privacy_panel.status.set("正在完成操作，请稍后退出。")
            return
        if self.python_panel and self.python_panel.job:
            self.foreground()
            self.python_panel.dialog.lift()
            self.python_panel.status.set("请等待 Python 联网检查或防火墙操作结束。")
            return
        if self.safety_panel and self.safety_panel.job:
            self.foreground()
            self.safety_panel.dialog.lift()
            self.safety_panel.status.set("请先完成或取消当前的防火墙操作，再退出工具。")
            return
        if self.watched:
            self.stop_watch(restore=False)
        self.restore()
        if self.changed:
            self.foreground()
            if not messagebox.askyesno(
                "退出工具", "有窗口未能恢复。仍然关闭工具？", parent=self.root, default="no",
            ):
                return
        if self.tray:
            self.tray.close()
        self.closed = True
        self.responder.close()
        if self.mobile_panel:
            self.mobile_panel.stop()
        self.stop_guard()
        if self.popup_events:
            self.popup_events.close()
        for panel in self.connection_panels.values():
            if panel.dialog.winfo_exists():
                panel.close("app_exit")
        self.root.destroy()

    def foreground(self):
        if not self.root.winfo_viewable():
            self.run_event("返回主窗口")
        self.root.deiconify()
        self.root.lift()
        active = getattr(self.root, "_popup_prompt", None)
        if active and active.winfo_exists():
            present_panel(active)
            return
        self.root.focus_force()

    def background(self):
        try:
            if self.tray is None:
                self.tray = TrayIcon(self.root, self.foreground, self.close)
            if not self.tray.registered:
                raise OSError("无法访问系统托盘。")
        except OSError:
            self.report("系统托盘不可用。工具已最小化到任务栏，并继续运行。")
            self.root.iconify()
        else:
            self.run_event("收进托盘")
            self.root.withdraw()


class MobilePanel:
    def __init__(self, controller):
        self.controller = controller
        self.share = None
        self.timer = None
        self.dialog = panel_window(controller.root)
        self.dialog.title("手机查看")
        self.dialog.minsize(580, 325)
        self.address_read = PendingRead(self.dialog)
        self.pending_refresh = False
        self.starting = False
        self.dialog.protocol("WM_DELETE_WINDOW", self.hide)
        self.address = tk.StringVar()
        self.url = tk.StringVar()
        self.code = tk.StringVar()
        self.status = tk.StringVar(value="共享未开启。")
        self.mode = tk.StringVar(value="同一局域网")
        self.public_hostname = tk.StringVar()
        self.cloudflare_team = tk.StringVar()
        self.cloudflare_audience = tk.StringVar()
        self.cloudflare_email = tk.StringVar()
        body = ttk.Frame(self.dialog, padding=14)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="用手机查看记录与监控。公网 HTTPS 模式可在任意能联网的手机浏览器访问。",
                  wraplength=540).pack(anchor="w", pady=(0, 6))
        ttk.Label(body, text="请在获授权的设备上开启共享。局域网模式用于可信网络。",
                  wraplength=540).pack(anchor="w", pady=(0, 10))
        mode_row = ttk.Frame(body)
        mode_row.pack(fill="x", pady=(0, 8))
        ttk.Label(mode_row, text="查看方式").pack(side="left")
        self.mode_box = ttk.Combobox(mode_row, textvariable=self.mode, width=22, state="readonly",
                                      values=("同一局域网", "异地 Tailscale", "公网 HTTPS · Cloudflare"))
        self.mode_box.pack(side="left", padx=8)
        self.mode_box.bind("<<ComboboxSelected>>", lambda _: self.refresh_addresses())
        self.choose = ttk.Frame(body)
        self.choose.pack(fill="x", pady=(0, 10))
        self.address_label = tk.StringVar(value="本机局域网 IPv4 / 前缀")
        ttk.Label(self.choose, textvariable=self.address_label).pack(side="left")
        self.address_box = ttk.Combobox(self.choose, textvariable=self.address, width=24)
        self.address_box.pack(side="left", padx=7)
        self.refresh_button = ttk.Button(self.choose, text="刷新地址", command=self.refresh_addresses)
        self.refresh_button.pack(side="left")
        self.public_options = ttk.LabelFrame(body, text="Cloudflare Access 设置", padding=8)
        self.public_inputs = []
        for row, (label, value) in enumerate((
            ("公网域名", self.public_hostname), ("Access 团队域名", self.cloudflare_team),
            ("应用 AUD", self.cloudflare_audience), ("允许登录的邮箱", self.cloudflare_email),
        )):
            ttk.Label(self.public_options, text=label).grid(row=row, column=0, sticky="w", pady=3)
            field = ttk.Entry(self.public_options, textvariable=value)
            field.grid(row=row, column=1, sticky="ew", padx=(8, 0), pady=3)
            self.public_inputs.append(field)
        self.public_options.columnconfigure(1, weight=1)
        ttk.Label(
            self.public_options, text=f"Tunnel 回源填写 http://127.0.0.1:{_PHONE_PUBLIC_PORT}。请先为公网域名设置 Access。",
            wraplength=515,
        ).grid(row=4, column=0, columnspan=2, sticky="w", pady=(5, 0))
        self.access = ttk.Frame(body)
        self.access.pack(fill="x")
        for row, (label, value) in enumerate((("手机访问地址", self.url), ("8 位配对码", self.code))):
            ttk.Label(self.access, text=label).grid(row=row, column=0, sticky="w", pady=4)
            ttk.Entry(self.access, textvariable=value, state="readonly").grid(
                row=row, column=1, sticky="ew", padx=8, pady=4,
            )
            ttk.Button(self.access, text="复制", command=lambda item=value: self.copy(item.get())).grid(row=row, column=2)
        self.access.columnconfigure(1, weight=1)
        actions = ttk.Frame(body)
        actions.pack(fill="x", pady=(12, 0))
        self.start_button = ttk.Button(actions, text="开启手机查看", command=self.start)
        self.start_button.pack(side="left", padx=(0, 6))
        self.stop_button = ttk.Button(actions, text="停止共享", command=self.stop, state="disabled")
        self.stop_button.pack(side="left")
        ttk.Button(actions, text="收起本窗口", command=self.hide).pack(side="right")
        ttk.Label(body, textvariable=self.status, wraplength=540).pack(anchor="w", pady=(8, 0))
        self.refresh_addresses()

    def copy(self, value):
        if value:
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(value)

    def hide(self):
        if self.starting:
            self.stop()
        self.dialog.withdraw()

    def refresh_addresses(self):
        if self.share or self.starting:
            return
        mode = self.mode.get()
        if self.mode.get() == "公网 HTTPS · Cloudflare":
            self.choose.pack_forget()
            self.public_options.pack(fill="x", pady=(0, 10), before=self.access)
            self.pending_refresh = False
            self.start_button.configure(state="normal")
            self.status.set("请使用由设备所有者或管理员配置的 Cloudflare Tunnel 和 Access 应用。")
            return
        self.public_options.pack_forget()
        self.choose.pack(fill="x", pady=(0, 10), before=self.access)
        tailscale = mode == "异地 Tailscale"
        self.address_label.set("本机 Tailscale IPv4" if tailscale else "本机局域网 IPv4 / 前缀")
        self.start_button.configure(state="disabled")
        self.refresh_button.configure(state="disabled")
        self.address_box.configure(state="disabled",values=())
        self.status.set("正在读取可用地址…")
        if self.address_read.busy:
            self.pending_refresh = True
            return
        self.pending_refresh = False
        def complete(interfaces,error):
            if self.share:
                return
            if self.pending_refresh or self.mode.get() != mode:
                self.refresh_addresses()
                return
            self.refresh_button.configure(state="normal")
            self.start_button.configure(state="normal")
            self.address_box.configure(state="readonly" if tailscale else "normal")
            if error:
                self.address.set("")
                self.status.set(str(error))
                return
            if tailscale:
                self.address_box.configure(values=(interfaces,))
                self.address.set(interfaces)
                self.status.set("电脑和手机需要登录能互访的同一 Tailscale 私有网络。")
                return
            self.address_box.configure(values=interfaces)
            if interfaces:
                if self.address.get() not in interfaces:
                    self.address.set(interfaces[0])
                self.status.set("共享未开启。")
            else:
                self.address.set("")
                self.status.set("未自动读到局域网地址。可在 Windows 网络设置核对 IPv4 与前缀后手动填写。")
        self.address_read.start(tailscale_view_address if tailscale else local_share_interfaces,complete)

    def start(self):
        if self.controller.sharing_locked.get():
            self.status.set("已锁定手机共享。可在「隐私与限制」中查看设置。")
            return
        if self.share or self.starting:
            return
        value = self.address.get().strip()
        tailscale = self.mode.get() == "异地 Tailscale"
        public = self.mode.get() == "公网 HTTPS · Cloudflare"
        if not tailscale and not public and "/" not in value:
            self.status.set("请选择局域网地址，或填写 IPv4 和前缀，例如 192.168.1.20/24。")
            return
        if public:
            self.begin_share(value,False,True,None)
            return
        if self.address_read.busy:
            return
        self.starting = True
        self.mode_box.configure(state="disabled")
        self.address_box.configure(state="disabled")
        self.refresh_button.configure(state="disabled")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.status.set("正在核对本机地址…")
        def checked(addresses,error):
            self.starting = False
            self.stop()
            if error:
                self.status.set(f"无法开启手机查看。{error}")
            elif tailscale and addresses != value:
                self.status.set("本机地址已变化，请刷新地址后重试。")
            else:
                self.begin_share(value,tailscale,False,addresses)
        self.address_read.start(tailscale_view_address if tailscale else local_share_interfaces,checked)

    def begin_share(self,value,tailscale,public,addresses):
        if self.controller.sharing_locked.get():
            self.stop()
            self.status.set("手机共享已锁定。")
            return
        try:
            options = {}
            if public:
                configured = self.public_hostname.get().strip().lower()
                parsed = urlsplit(configured if "://" in configured else "https://" + configured)
                if (parsed.scheme != "https" or not parsed.hostname or parsed.netloc != parsed.hostname
                        or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
                    raise ValueError("请填写公开域名，例如 monitor.example.com。")
                access_verify = CloudflareAccess(self.cloudflare_team.get(), self.cloudflare_audience.get(),
                                                self.cloudflare_email.get())
                bind_ip = "127.0.0.1"
                options = {"public_hostname": parsed.hostname, "access_verify": access_verify, "port": _PHONE_PUBLIC_PORT}
            elif tailscale:
                bind_ip, network = addresses, str(_PHONE_TAILNET)
                options = {"peer_network": network, "tailscale": True}
            else:
                interface = ipaddress.IPv4Interface(value)
                if not any(interface.ip in private and interface.network.subnet_of(private)
                           for private in _PHONE_LAN_NETWORKS):
                    raise ValueError("请选择当前电脑的私有局域网 IPv4 和真实前缀。")
                known = [ipaddress.IPv4Interface(item) for item in addresses]
                if any(item.ip == interface.ip and item.network != interface.network for item in known):
                    raise ValueError("前缀与 Windows 读取到的网络设置不一致。请刷新后选择地址。")
                bind_ip = str(interface.ip)
                options = {"peer_network": str(interface.network), "tailscale": False}
            html = MOBILE_HTML if "MOBILE_HTML" in globals() else Path(__file__).with_name(
                "mobile_dashboard.html",
            ).read_text(encoding="utf-8")
            share = MobileShare(bind_ip, html, MobileLogs(self.controller.popup_export.directory), **options)
            share.publish(self.controller.mobile_snapshot())
            share.start()
        except (OSError, ValueError, RuntimeError) as error:
            self.status.set(f"无法开启手机查看。{error}")
            return
        self.share = share
        self.mode_box.configure(state="disabled")
        self.address_box.configure(state="disabled")
        self.refresh_button.configure(state="disabled")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        for field in self.public_inputs:
            field.configure(state="disabled")
        self.url.set(share.url)
        self.code.set(share.pair_code)
        if public:
            self.status.set("回源已在本机启动。Tunnel 配置完成后，用手机打开地址，通过 Access 登录并输入配对码。")
        else:
            self.status.set("共享运行中。手机打开地址后输入配对码。收起本窗口后共享继续。")
        self.controller.mobile_status.set(f"手机查看已开启  {share.url}")
        self.update_snapshot()

    def update_snapshot(self):
        self.timer = None
        if self.share:
            self.share.publish(self.controller.mobile_snapshot())
            self.timer = self.dialog.after(1500, self.update_snapshot)

    def stop(self):
        self.starting = False
        self.pending_refresh = False
        self.address_read.cancel()
        if self.timer is not None:
            self.dialog.after_cancel(self.timer)
            self.timer = None
        if self.share:
            self.share.stop()
            self.share = None
        self.url.set("")
        self.code.set("")
        self.status.set("共享未开启。")
        self.controller.mobile_status.set("")
        self.mode_box.configure(state="readonly")
        self.address_box.configure(state="readonly" if self.mode.get() == "异地 Tailscale" else "normal")
        self.refresh_button.configure(state="normal")
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        for field in self.public_inputs:
            field.configure(state="normal")


class PythonNetworkPanel:
    def __init__(self, controller, value):
        self.controller = controller
        self.api = controller.api
        self.dialog = panel_window(controller.root)
        self.dialog.title("Python 脚本联网")
        self.dialog.geometry("815x604")
        self.dialog.minsize(775,585)
        self.dialog.protocol("WM_DELETE_WINDOW",self.close)
        self.job = None
        self.selected = None
        self.allowed = False
        self.candidates = {}
        self.rows = []
        self.script = tk.StringVar()
        self.image = tk.StringVar()
        self.dedicated = tk.BooleanVar()
        self.info = tk.StringVar()
        self.status = tk.StringVar()
        body = ttk.Frame(self.dialog,padding=(20,16))
        body.pack(fill="both",expand=True)
        ttk.Label(body,text="Python 脚本联网",style="Title.TLabel").pack(anchor="w")
        ttk.Label(body,text="匹配已运行的脚本。工具不会运行、修改或关闭脚本。",style="Quiet.TLabel").pack(
            anchor="w",pady=(4,12))
        row = ttk.Frame(body)
        row.pack(fill="x")
        ttk.Label(row,text="脚本路径",style="Head.TLabel").pack(side="left",padx=(0,10))
        self.input = ttk.Entry(row,textvariable=self.script)
        self.input.pack(side="left",expand=True,fill="x")
        self.browse = popup_button(row,"选择 .py",self.choose)
        self.browse.pack(side="left",padx=(8,6))
        self.scan_button = popup_button(row,"匹配运行实例",self.scan,style="Quiet.TButton")
        self.scan_button.pack(side="left")
        ttk.Label(body,textvariable=self.info,style="Faint.TLabel",wraplength=717).pack(anchor="w",pady=(9,6))
        controls = ttk.Frame(body)
        controls.pack(side="bottom",fill="x")
        exe = ttk.Frame(controls)
        exe.pack(fill="x",pady=(12,8))
        ttk.Label(exe,text="规则路径",style="Head.TLabel").pack(side="left",padx=(0,10))
        ttk.Entry(exe,textvariable=self.image,state="readonly").pack(side="left",fill="x",expand=True)
        self.pick_image = popup_button(exe,"选择 EXE 查规则",self.choose_image)
        self.pick_image.pack(side="left",padx=(8,0))
        warning = ttk.Frame(controls,style="Shortcut.TFrame",padding=(13,10))
        warning.pack(fill="x")
        ttk.Label(warning,style="Tip.TLabel",wraplength=689,justify="left",
                  text="防火墙按解释器的完整路径生效。之后用同一 EXE 启动的所有脚本也会受影响，规则在退出工具后保留。只在确认该解释器专供此脚本时添加。").pack(anchor="w")
        self.affirm = ttk.Checkbutton(controls,variable=self.dedicated,command=self.sync_buttons,
                                    text="我确认这个路径下的 Python 只用于所选脚本",cursor="hand2")
        self.affirm.pack(anchor="w",pady=(10,10))
        actions = ttk.Frame(controls)
        actions.pack(fill="x")
        self.out = popup_button(actions,"仅阻断出站",lambda: self.change(True),padding=(12,8))
        self.both = popup_button(actions,"阻止上传和下载",lambda: self.change(False),
                                 style="Primary.TButton",padding=(12,8))
        self.query = popup_button(actions,"检查规则",lambda: self.inspect_rule(False))
        self.undo = popup_button(actions,"解除限制",lambda: self.inspect_rule(True))
        self.tcp = popup_button(actions,"查看此 PID 联网",self.view_tcp,"globe")
        for button in (self.both,self.out,self.query,self.undo):
            button.pack(side="left",padx=(0,6))
        self.tcp.pack(side="right")
        ttk.Label(controls,textvariable=self.status,wraplength=723,justify="left",style="Quiet.TLabel").pack(
            anchor="w",pady=(12,0))
        self.table = results_table(body,(("pid","PID",81),("state","匹配结果",153),
                                          ("entry","入口文件",172),("path","解释器位置",348)))
        self.table.tag_configure("target",foreground="#087F72",background="#E7F8F3")
        self.table.tag_configure("risk",foreground="#B3394C",background="#FFF0F2")
        self.table.bind("<<TreeviewSelect>>",self.select)
        self.input.bind("<Return>",lambda _:self.scan())
        self.script_trace=self.script.trace_add("write",self.clear)
        self.prefill(value)

    def clear(self,*_):
        self.rows = []
        self.allowed = False
        self.selected = None
        self.candidates.clear()
        self.dedicated.set(False)
        self.table.delete(*self.table.get_children())
        self.image.set("")
        self.info.set("选择或粘贴脚本的完整路径，再点「匹配运行实例」。")
        self.status.set("匹配前不会添加任何规则。检查或解除已有规则可直接选择原解释器 EXE。")
        self.sync_buttons()

    def prefill(self,value):
        value = str(value).strip().strip('"')
        self.script.set(value if value.lower().endswith((".py",".pyw")) else "")
        if python_program(value):
            self.image.set(value)
            self.status.set("已带入解释器路径，可检查或解除规则。新增限制前，请先匹配 .py 文件。")
        self.sync_buttons()

    def choose(self):
        path = filedialog.askopenfilename(parent=self.dialog,title="选择正在运行的 Python 入口文件",
                                          filetypes=[("Python 脚本","*.py *.pyw")])
        if path:
            self.script.set(path)
            self.scan()

    def choose_image(self):
        path = filedialog.askopenfilename(parent=self.dialog,title="选择用于查询或解除规则的 Python EXE",
                                          filetypes=[("Python","python*.exe pypy*.exe")])
        if path and python_program(path):
            self.prefill(path)
        elif path:
            self.status.set("请选择原来的 Python 解释器。")

    def sync_buttons(self):
        def enable(widget, condition=True):
            widget.configure(state="normal" if condition and not self.job else "disabled")
        for widget in (self.input,self.browse,self.pick_image):
            enable(widget)
        enable(self.scan_button,bool(self.script.get().strip()))
        for widget in (self.query,self.undo):
            enable(widget,bool(self.image.get()))
        enable(self.tcp,bool(self.selected))
        enable(self.affirm,bool(self.selected and self.allowed))
        for button in (self.out,self.both):
            enable(button,bool(self.selected and self.allowed and self.dedicated.get()))

    def run(self, text, operation, done=None):
        if self.job:
            return
        result = []
        def execute():
            try:
                result.append((True,operation()))
            except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as error:
                result.append((False,str(error)))
            except Exception:
                result.append((False,"检查未完成。请重新核对脚本与进程。"))
        self.status.set(text)
        self.job = threading.Thread(target=execute,daemon=True)
        self.table.state(["disabled"])
        self.sync_buttons()
        self.job.start()
        self.dialog.after(100,self._poll_job,result,done)

    def _poll_job(self,result,done):
        if self.job.is_alive():
            self.dialog.after(100,self._poll_job,result,done)
            return
        self.job = None
        self.table.state(["!disabled"])
        success, value = result[0]
        if success and done:
            done(value)
        else:
            self.status.set(value)
        self.sync_buttons()

    def scan(self):
        if self.job:
            return
        try:
            path = _script_path(self.script.get())
        except (OSError,ValueError,RuntimeError) as error:
            self.status.set(str(error))
            return
        self.script.set(path)
        self.run("正在读取运行实例及解释器路径…",lambda:python_instances(self.api,path),self.render)

    def render(self,rows):
        self.rows = rows
        found = [row for row in rows if row.match]
        images = {Path(row.image) for row in found}
        matches = {row.name for row in found}
        first = None
        for row in sorted(rows,key=lambda r:not r.match):
            if row.match:
                state = "入口完整匹配"
                self.candidates[str(row.pid)] = row
                first = first or str(row.pid)
            elif row.image and Path(row.image) in images:
                state = "共用或入口未知"
            elif not row.image and row.name in matches:
                state = "同名路径不可读"
            elif (not found and row.entry and not os.path.isabs(row.entry)
                    and Path(row.entry).name.casefold() == Path(self.script.get()).name.casefold()):
                state = "仅相对路径"
            else:
                continue
            self.table.insert("","end",iid=str(row.pid),
                              values=(row.pid,state,Path(row.entry).name or "未能核对",row.image or "未能读取"),
                              tags=("target" if row.match else "risk",))
        self.info.set(f"找到 {len(found)} 个匹配实例，涉及 {len(images)} 个解释器路径。选中绿色记录查看范围。")
        if first:
            self.table.selection_set(first)
            self.select()
        else:
            self.status.set("未找到可核对的绝对入口路径。相对路径、导入模块、-m、-c 或读取受限时无法单独确认。没有添加规则。")

    def select(self,_=None):
        if self.job:
            return
        choice = self.table.selection()
        if not choice:
            return
        self.dedicated.set(False)
        self.selected = row = self.candidates.get(choice[0])
        self.image.set(row.image if row else "")
        self.allowed = False
        if row:
            try:
                reason = python_share_problem(row,self.rows)
            except (ValueError,OSError,RuntimeError) as error:
                reason = str(error)
            self.allowed = not reason
            self.status.set(reason or "当前没有发现其他脚本共用此路径。这不能证明解释器专用，请先确认用途。")
        else:
            self.status.set("这条记录仅用于说明共用风险。请选中绿色记录。")
        self.sync_buttons()

    def change(self,outbound):
        if self.job or not self.selected or not self.allowed or not self.dedicated.get():
            return
        row,script = self.selected,self.script.get()
        verb = "仅阻断出站" if outbound else "同时阻止入站与出站连接。静默收件也会受限。"
        if not messagebox.askyesno("确认解释器路径",
            f"{verb}\n\n脚本    {script}\nPID    {row.pid}\n规则路径    {row.image}\n\n"
            "此路径现在和以后运行的所有脚本都会受影响，既有连接可能仍在传输。规则会保留到手动解除。确认继续？",
            parent=self.dialog,default="no"):
            return
        hwnd = self.dialog.winfo_id()
        self.dedicated.set(False)
        self.run("正在复核运行实例并检查防火墙规则。",lambda:
                 block_python_application(self.api,script,row,outbound=outbound,hwnd=hwnd))

    def inspect_rule(self,remove):
        if self.job or not self.image.get():
            return
        image = self.image.get()
        hwnd = self.dialog.winfo_id()
        if remove:
            if not messagebox.askyesno("解除 Python 规则",f"移除本工具为此解释器添加的规则？\n\n{image}",
                                       parent=self.dialog,default="no"):
                return
            self.run("正在解除规则…",lambda:request_firewall_change(image,False,hwnd=hwnd,python_mode=True))
        else:
            self.run("正在读取防火墙策略…",lambda:query_firewall_status(image,hwnd=hwnd,python_mode=True))

    def view_tcp(self):
        row = self.selected
        if row:
            self.controller.open_connections(Window(0,row.pid,0,"Python 脚本",row.image,row.started))

    def close(self):
        if self.job:
            self.status.set("请等待当前检查或防火墙操作结束。")
        else:
            if self.script_trace:
                self.script.trace_remove("write",self.script_trace)
                self.script_trace=None
            self.dialog.destroy()


class SafetyPanel:
    def __init__(self, root, executable, controller=None):
        self.dialog = panel_window(root)
        self.dialog.title("单程序断网与安全应急")
        self.dialog.minsize(660, 380)
        self.dialog.protocol("WM_DELETE_WINDOW", self.close)
        self.path = tk.StringVar(value=executable)
        self.status = tk.StringVar()
        self.job = None
        self.controller = controller

        body = ttk.Frame(self.dialog, padding=14)
        body.pack(fill="both", expand=True)
        network = ttk.LabelFrame(body, text="单程序断网", padding=10)
        network.pack(fill="x")
        ttk.Label(network, text="目标 EXE 的完整路径").pack(anchor="w")
        path_row = ttk.Frame(network)
        path_row.pack(fill="x", pady=(4, 8))
        ttk.Entry(path_row, textvariable=self.path).pack(side="left", fill="x", expand=True)
        ttk.Button(path_row, text="选择 EXE…", command=self.choose).pack(side="right", padx=(6, 0))
        if controller:
            popup_button(path_row,"Python 脚本联网…",lambda: controller.python_network(self.path.get()),
                         style="Quiet.TButton").pack(side="right",padx=(6,0))
        ttk.Label(
            network, wraplength=605, justify="left",
            text="选择阻断全部联网，或只添加出站阻止规则以限制该 EXE 发起的上传等连接。"
                 "规则会在退出工具后保留。"
                 "需要管理员确认。Python 请选「Python 脚本联网」匹配正在运行的 .py 文件。",
        ).pack(anchor="w", pady=(0, 8))
        actions = ttk.Frame(network)
        actions.pack(fill="x")
        self.block_button = ttk.Button(actions, text="阻断该程序联网…", command=lambda: self.change(True))
        self.block_button.pack(side="left", padx=(0, 6))
        self.outbound_button = ttk.Button(actions, text="仅阻断出站…", command=lambda: self.change(True, True))
        self.outbound_button.pack(side="left", padx=(0, 6))
        self.unblock_button = ttk.Button(actions, text="解除联网阻断…", command=lambda: self.change(False))
        self.unblock_button.pack(side="left", padx=(0, 6))
        self.query_button = ttk.Button(actions, text="检查规则状态", command=self.query)
        self.query_button.pack(side="left")

        if controller:
            guard = ttk.LabelFrame(body, text="强制拦截运行", padding=10)
            guard.pack(fill="x", pady=(10, 0))
            ttk.Label(guard, wraplength=605, justify="left",
                      text="在工具运行期间，尝试结束同一 EXE 完整路径的进程，包括重新启动的实例。"
                           "可能丢失未保存的数据。仅对已核实的目标使用。",
                      ).pack(anchor="w", pady=(0, 6))
            buttons = ttk.Frame(guard)
            buttons.pack(fill="x")
            ttk.Button(buttons, text="开启运行拦截…", command=self.enable_guard).pack(side="left", padx=(0, 6))
            ttk.Button(buttons, text="停止运行拦截", command=controller.stop_guard).pack(side="left")
            ttk.Label(guard, textvariable=controller.guard_status, wraplength=605).pack(anchor="w", pady=(5, 0))

        emergency = ttk.LabelFrame(body, text="Windows 安全与启动排查", padding=10)
        emergency.pack(fill="x", pady=(10, 0))
        ttk.Label(
            emergency, wraplength=605, justify="left",
            text="如果文件正批量改名、打不开或出现勒索提示，先断开这台电脑的 Wi-Fi 和网线。"
                 "单程序断网无法阻止程序修改本地文件。",
        ).pack(anchor="w", pady=(0, 8))
        shortcuts = ttk.Frame(emergency)
        shortcuts.pack(fill="x")
        for index, (label, target) in enumerate((
            ("Windows 安全中心", "ms-settings:windowsdefender"),
            ("网络设置", "ms-settings:network-status"),
            ("启动应用", "ms-settings:startupapps"),
            ("已安装的应用", "ms-settings:appsfeatures"),
            ("任务计划程序", "taskschd.msc"),
            ("服务", "services.msc"),
            ("防火墙高级设置", "wf.msc"),
            ("事件查看器", "eventvwr.msc"),
        )):
            ttk.Button(shortcuts, text=label, command=lambda item=target: self.launch(item)).grid(
                row=index // 4, column=index % 4, padx=(0, 6), pady=(0, 4), sticky="ew",
            )
        ttk.Label(body, textvariable=self.status, wraplength=615, justify="left").pack(anchor="w", pady=(8, 0))

    def launch(self, target):
        try:
            if target.endswith(".msc"):
                directory = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
                subprocess.Popen([os.path.join(directory, "mmc.exe"), os.path.join(directory, target)])
            else:
                os.startfile(target)
        except OSError as error:
            self.status.set(f"无法打开 Windows 设置：{error}")

    def choose(self):
        path = filedialog.askopenfilename(parent=self.dialog, title="选择要限制联网的程序",
                                          filetypes=[("可执行文件", "*.exe")])
        if path:
            self.path.set(path)

    def enable_guard(self):
        path = self.checked_path(True)
        if path and messagebox.askyesno(
            "确认开启运行拦截", f"结束此完整路径的运行实例，并在工具运行时拦截它重新启动？\n\n"
            f"{path}\n\n该程序的未保存数据可能丢失。", parent=self.dialog, default="no",
        ):
            self.controller.start_guard(path)

    def change(self, block, outbound_only=False):
        if self.route_python():
            return
        path = self.checked_path(block)
        if path is None:
            return
        verb = "阻断该程序联网" if block else "解除本工具添加的联网阻断"
        if outbound_only:
            verb = "添加该程序的出站阻止规则"
        if not messagebox.askyesno(
            "确认防火墙操作", f"{verb}？\n\n{path}\n\n请核对完整路径。更改会在退出工具后保留。",
            parent=self.dialog, default="no",
        ):
            return
        hwnd = self.dialog.winfo_id()
        self.run_rule_operation(
            "正在应用更改并检查防火墙规则。",
            lambda: request_firewall_change(path, block, hwnd=hwnd, outbound_only=outbound_only),
        )

    def query(self):
        if self.route_python():
            return
        path = self.checked_path(False)
        if path is not None:
            self.run_rule_operation("正在读取规则状态。", lambda: query_firewall_status(path))

    def route_python(self):
        value = self.path.get().strip().strip('"')
        if self.controller and (python_program(value) or value.lower().endswith((".py",".pyw"))):
            self.controller.python_network(value)
            return True
        return False

    def checked_path(self, block):
        try:
            path = validate_firewall_path(self.path.get(), block)
        except (OSError, ValueError) as error:
            self.status.set(str(error))
            return None
        self.path.set(path)
        return path

    def run_rule_operation(self, message, operation):
        self.status.set(message)
        buttons = (self.block_button, self.outbound_button, self.unblock_button, self.query_button)
        for button in buttons:
            button.configure(state="disabled")
        result = []

        def run():
            try:
                result.append(operation())
            except (OSError, ValueError, RuntimeError) as error:
                result.append(f"防火墙操作未完成：{error}")

        self.job = threading.Thread(target=run, daemon=True)
        self.job.start()
        self.dialog.after(200,self._poll_rule,buttons,result)

    def _poll_rule(self,buttons,result):
        if self.job.is_alive():
            self.dialog.after(200,self._poll_rule,buttons,result)
            return
        self.job = None
        for button in buttons:
            button.configure(state="normal")
        self.status.set(result[0] if result else "防火墙操作未返回结果。请到防火墙高级设置查看。")

    def close(self):
        if self.job:
            self.status.set("请先完成或取消 Windows 防火墙操作。")
        else:
            self.dialog.destroy()


def results_table(parent, columns):
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True)
    table = ttk.Treeview(frame, columns=tuple(key for key, _, _ in columns), show="headings", selectmode="browse")
    for key, label, width in columns:
        table.heading(key, text=label)
        table.column(key, width=width, stretch=key == "path")
    scrollbar = ttk.Scrollbar(frame, command=table.yview)
    table.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    table.pack(side="left", fill="both", expand=True)
    return table


class AudioTrace:
    def __init__(self, root, api, open_connections, audit, python_network=None):
        self.root, self.api = root, api
        self.dialog = panel_window(root)
        self.dialog.title("出声应用")
        self.dialog.geometry("990x415")
        self.dialog.protocol("WM_DELETE_WINDOW", self.dialog.withdraw)
        self.job = None
        self.active = tk.BooleanVar(value=True)
        self.status = tk.StringVar(value="正在检查 Windows 播放会话。")
        self.records = {}
        self.result = []
        self.auto_export = AutoExport("audio", RECENT_RECORD_LIMIT)
        if hasattr(root, "private_logs"):
            self.auto_export.set_redaction(root.private_logs.get())
        self.export_status = tk.StringVar(value=AUTO_EXPORT_HINT)

        body = ttk.Frame(self.dialog, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="检测系统的播放会话和采样音量，尝试读取程序路径。关闭此窗口后可继续追踪。",
                  wraplength=855).pack(anchor="w", pady=(0, 5))
        ttk.Checkbutton(body, variable=self.active, text="持续追踪出声应用").pack(anchor="w", pady=(0, 7))
        self.table = results_table(body, (("time", "上次检测", 95), ("pid", "PID", 70),
                                          ("state", "检测结果", 180), ("path", "程序位置", 550)))
        actions = ttk.Frame(body)
        actions.pack(anchor="w", pady=(5, 0))
        ttk.Button(actions, text="复制所选程序路径", command=self.copy_path).pack(side="left", padx=(0, 6))
        ttk.Button(actions, text="检查所选出声程序联网", command=lambda: self.inspect(open_connections)).pack(
            side="left", padx=(0, 6),
        )
        ttk.Button(actions, text="检查来源和脚本", command=lambda: self.inspect(audit)).pack(side="left")
        if python_network:
            popup_button(actions,"Python 脚本联网…",lambda: self.inspect(python_network),
                         style="Quiet.TButton").pack(side="left",padx=(6,0))
        ttk.Label(body, textvariable=self.status, wraplength=855).pack(anchor="w", pady=(6, 0))
        ttk.Label(body, textvariable=self.export_status, wraplength=855).pack(anchor="w", pady=(4, 0))
        self.tick()

    def tick(self):
        if self.job and not self.job.is_alive():
            self.job = None
            if self.result:
                self.render(*self.result[0])
        if self.active.get() and not self.job:
            self.result = []

            def run():
                try:
                    measurements = []
                    for pid, peak, shared in list_audio_processes():
                        path, started = self.api.process(pid)
                        measurements.append((pid, peak, shared, path, started))
                    self.result.append((measurements, None))
                except OSError as error:
                    self.result.append(([], error))

            self.job = threading.Thread(target=run, daemon=True)
            self.job.start()
        elif not self.active.get() and not self.job:
            self.status.set("追踪已暂停，保留上次记录。")
        export_ready_records(self.auto_export, self.export_status)
        self.root.after(1250, self.tick)

    def render(self, measurements, error):
        if error:
            self.status.set(f"无法读取 Windows 播放会话。可在播报时试用系统音量混合器。{error}")
            return
        active = set()
        stamp = time.strftime("%H:%M:%S")
        recorded_at = datetime.now().astimezone().isoformat(timespec="milliseconds")
        for pid, peak, shared, path, started in measurements:
            key = f"{pid}-{started}"
            active.add(key)
            summary = "检测到音量" if peak is not None and peak >= 0.002 else "活动播放会话"
            if shared:
                summary += " · 共享会话"
            if key not in self.records:
                record_for_auto_export(self.auto_export, self.export_status, {
                    "event": "audio", "time": recorded_at, "pid": pid,
                    "process_creation_filetime": started, "executable": path,
                    "peak": peak, "shared_session": shared,
                })
            self.records.pop(key, None)
            self.records[key] = stamp, pid, summary, path or "未能读取"
        while len(self.records) > RECENT_RECORD_LIMIT:
            self.records.pop(next(iter(self.records)))
        selected = self.table.selection()
        self.table.delete(*self.table.get_children())
        for key, (last_seen, pid, summary, path) in reversed(self.records.items()):
            self.table.insert("", "end", iid=key, values=(last_seen, pid, summary if key in active else "近期记录", path))
        if selected and self.table.exists(selected[0]):
            self.table.selection_set(selected[0])
        self.status.set(f"正在检查播放会话。当前发现 {len(active)} 个进程。共享会话的 PID 仅供定位。")

    def copy_path(self):
        selection = self.table.selection()
        if selection:
            path = self.records[selection[0]][3]
            if path != "未能读取":
                self.root.clipboard_clear()
                self.root.clipboard_append(path)

    def inspect(self, operation):
        selection = self.table.selection()
        if not selection:
            self.status.set("请先选中一个出声程序。")
            return
        _, pid, _, path = self.records[selection[0]]
        started = int(selection[0].split("-", 1)[1])
        if not started:
            messagebox.showinfo("暂时无法识别进程", "下次播报时，可重新选中能读取身份的记录。", parent=self.dialog)
            return
        operation(Window(0, pid, 0, "出声应用", "" if path == "未能读取" else path, started))


class ConnectionsPanel:
    def __init__(self, root, api, window, audit):
        self.api, self.window = api, window
        self.sampler=getattr(root,"daily_sampler",None)
        self.daily_sample=None
        self.daily_capture_after=0
        self.dialog = panel_window(root)
        self.dialog.title(f"联网追踪 · PID {window.pid}")
        self.dialog.geometry("965x450")
        self.dialog.minsize(750, 370)
        self.dialog.protocol("WM_DELETE_WINDOW", self.close)
        self.timer = None
        self.reader = PendingRead(self.dialog)
        self.closed = False
        self.records = {}
        self.log = None
        self.auto_export = AutoExport(f"connections-pid{window.pid}", RECENT_RECORD_LIMIT)
        if hasattr(root, "private_logs"):
            self.auto_export.set_redaction(root.private_logs.get())
        body = ttk.Frame(self.dialog, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=window.path or f"PID {window.pid}，程序路径未能读取", wraplength=910).pack(anchor="w")
        ttk.Label(body, text="追踪本 PID 的 TCP 对端和可读取的累计数据字节。公网对端和发送字节是调查线索。",
                  wraplength=910).pack(anchor="w", pady=(4, 8))
        self.table = results_table(body, (("time", "上次检测", 85), ("path", "对端 IP", 270),
                                          ("port", "对端端口", 75), ("scope", "地址范围", 80),
                                          ("status", "连接状态", 95), ("sent", "累计发送 B", 105),
                                          ("received", "累计接收 B", 105)))
        self.status = tk.StringVar(value="正在读取连接…")
        self.log_status = tk.StringVar(value="日志未开启。")
        self.export_status = tk.StringVar(value=AUTO_EXPORT_HINT)
        ttk.Label(body, textvariable=self.status, wraplength=910).pack(anchor="w", pady=(5, 2))
        ttk.Label(body, textvariable=self.log_status, wraplength=910).pack(anchor="w", pady=(0, 5))
        ttk.Label(body, textvariable=self.export_status, wraplength=910).pack(anchor="w", pady=(0, 5))
        actions = ttk.Frame(body)
        actions.pack(fill="x")
        ttk.Button(actions, text="检查来源和脚本", command=lambda: audit(window)).pack(side="left", padx=(0, 6))
        self.start_button = ttk.Button(actions, text="开始保存日志…", command=self.start_log)
        self.start_button.pack(side="left", padx=(0, 6))
        self.stop_button = ttk.Button(actions, text="停止保存日志", command=self.stop_log, state="disabled")
        self.stop_button.pack(side="left", padx=(0, 6))
        ttk.Button(actions, text="收起追踪", command=self.dialog.withdraw).pack(side="left")
        ttk.Button(actions, text="关闭追踪", command=self.close).pack(side="right")
        self.refresh()

    def refresh(self):
        if self.closed or self.reader.busy:
            return
        if self.timer:
            self.dialog.after_cancel(self.timer)
        self.timer = None
        api, window, observe = self.api, self.window, tcp_observations
        def sample():
            with api.verified_process(window):
                try:
                    return observe(window.pid),None
                except OSError as error:
                    return None,str(error)
        self.reader.start(sample,self.apply_sample)

    def apply_sample(self,result,error):
        if self.closed:
            return
        if error is not None:
            self.status.set(f"已停止检查这一运行实例。{error}")
            self.start_button.configure(state="disabled")
            self.stop_log("process_or_sampling_unavailable")
            return
        connections,read_error = result
        if read_error is not None:
            self.status.set(f"暂时无法读取此进程的 TCP 连接。{read_error}")
            if self.log:
                self.write_log("sample_error",read_error)
            export_ready_records(self.auto_export,self.export_status)
            self.timer = self.dialog.after(2000,self.refresh)
            return
        if self.log:
            self.write_log("sample", connections)
        if self.sampler and self.sampler.modes["联网日志"] and time.monotonic()>=self.daily_capture_after:
            known=[(up,down) for _,_,_,up,down in connections if up is not None and down is not None]
            totals=(len(connections),len(known),sum(u for u,d in known) if known else None,
                    sum(d for u,d in known) if known else None)
            if totals!=self.daily_sample:
                self.sampler.log.write("联网日志","所选进程 TCP 采样",pid=self.window.pid,
                    程序=self.window.process_name,连接组数=totals[0],有计数组数=totals[1],
                    当前可见累计发送字节=totals[2],当前可见累计接收字节=totals[3])
                self.daily_sample=totals
                self.daily_capture_after=time.monotonic()+5
        stamp = time.strftime("%H:%M:%S")
        recorded_at = datetime.now().astimezone().isoformat(timespec="milliseconds")
        observations = {}
        for address, port, state, sent, received in connections:
            key = address, port
            if key in observations:
                state = "多条连接"
                sent, received = None, None
            observations[key] = stamp, state, sent, received
        for key, reading in observations.items():
            if key not in self.records:
                address, port = key
                _, state, sent, received = reading
                record_for_auto_export(self.auto_export, self.export_status, {
                    "event": "tcp_peer", "time": recorded_at, "pid": self.window.pid,
                    "process_creation_filetime": self.window.started, "executable": self.window.path,
                    "remote_ip": address, "remote_port": port, "state": state,
                    "sent_total_bytes": sent, "received_total_bytes": received,
                })
            self.records.pop(key, None)
            self.records[key] = reading
        while len(self.records) > RECENT_RECORD_LIMIT:
            self.records.pop(next(iter(self.records)))
        self.table.delete(*self.table.get_children())
        for (address, port), (last_seen, state, sent, received) in reversed(self.records.items()):
            scope = "公网" if ipaddress.ip_address(address.split("%", 1)[0]).is_global else "非公网"
            self.table.insert("", "end", values=(last_seen, address, port, scope,
                                                state if (address, port) in observations else "近期记录",
                                                sent if sent is not None else "未提供",
                                                received if received is not None else "未提供"))
        self.status.set(f"本次采样有 {len(connections)} 条 TCP 记录。UDP 和短时连接可能不会出现在列表中。")
        export_ready_records(self.auto_export, self.export_status)
        self.timer = self.dialog.after(1000, self.refresh)

    def start_log(self):
        if self.auto_export.redact:
            self.log_status.set("已开启日志脱敏，禁止追加原始联网记录。")
            return
        suffix = time.strftime("%Y%m%d-%H%M%S")
        path = filedialog.asksaveasfilename(
            parent=self.dialog, title="选择日志文件（已有日志将追加）",
            initialfile=f"popupcontrol-network-{suffix}-pid{self.window.pid}.jsonl",
            defaultextension=".jsonl", filetypes=[("JSON Lines 日志", "*.jsonl")], confirmoverwrite=False,
        )
        if not path:
            return
        try:
            self.log = NetworkLog(path, self.window.pid, self.window.started, self.window.path)
        except (OSError, ValueError) as error:
            self.log_status.set(f"无法开始保存日志。{error}")
            return
        self.log_status.set(f"正在追加日志到 {path}")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")

    def write_log(self, method, value):
        try:
            getattr(self.log, method)(value)
        except OSError as error:
            self.stop_log("write_error")
            self.log_status.set(f"日志写入失败。已停止保存。{error}")

    def stop_log(self, reason="user_stop"):
        if not self.log:
            return
        log, self.log = self.log, None
        try:
            log.finish(reason)
        except OSError as error:
            self.log_status.set(f"日志结束记录写入失败。{error}")
        else:
            self.log_status.set("日志已停止保存。")
        self.stop_button.configure(state="disabled")
        if reason in {"user_stop", "write_error"}:
            self.start_button.configure(state="normal")

    def close(self, reason="panel_closed"):
        if self.closed:
            return
        self.closed = True
        self.reader.cancel()
        if self.timer:
            self.dialog.after_cancel(self.timer)
        self.stop_log(reason)
        self.dialog.destroy()


def receiver_snapshot(api, filename):
    path, _, version = checked_release(filename)
    if version == "unknown":
        return version, [], 0
    rows = python_instances(api,str(path))
    matches = [row for row in rows if row.match and row.started and current_session(row.pid)]
    uncertain = sum(not row.started or not row.entry or not os.path.isabs(row.entry)
                    or (row.match and row not in matches) for row in rows)
    return version, matches, uncertain


def stop_reviewed_instance(api, filename, version, selected):
    actual, rows, _ = receiver_snapshot(api,filename)
    if actual!=version or selected not in rows:
        raise ReviewError("文件或进程身份已经变化，未结束任何程序。请重新检查。")
    win = Window(0,selected.pid,0,"接收端",selected.image,selected.started)
    if not api.end(win):
        raise ReviewError("未能确认所选实例已退出，请重新检查。")


class PrivacyPanel:
    """All project edits and runtime actions require separate, explicit confirmation."""
    def __init__(self, owner):
        self.owner = owner
        dlg = self.dialog = panel_window(owner.root)
        dlg.title("隐私与限制")
        dlg.geometry(f"{min(944,dlg.winfo_screenwidth()-24)}x{min(680,dlg.winfo_screenheight()-84)}")
        dlg.minsize(870,568)
        dlg.configure(background="#F1F5F8")
        dlg.protocol("WM_DELETE_WINDOW",self.close)
        self.reader = PendingRead(dlg)
        self.pages_read = PendingRead(dlg)
        self.writing = False
        self.paths = ()
        self.report = None
        self.project = None
        self.version = None
        self.instances = {}
        self.status = tk.StringVar(value="仅操作你有权维护的本机项目。不会修改其他 Python 程序。")
        self.active = "控制"
        self.tabs = {}
        self.tab_buttons = {}
        header = ttk.Frame(dlg,padding=(20,14))
        header.pack(fill="x")
        ttk.Label(header,text="  隐私与限制",image=owner.art["lock"],compound="left",
                  style="Title.TLabel").pack(side="left")
        for key,title in (("核查","源码与日志"),("日志","每日日志"),("控制","限制设置")):
            b = popup_button(header,title,lambda k=key:self.tab(k),padding=(16,8))
            b.pack(side="right",padx=(8,0))
            self.tab_buttons[key] = b
            self.tabs[key] = ttk.Frame(dlg,style="Shell.TFrame",padding=(16,12,16,0))
        bottom = ttk.Frame(dlg,style="Shell.TFrame",padding=(22,8,20,12))
        bottom.pack(side="bottom",fill="x")
        ttk.Label(bottom,textvariable=self.status,style="State.TLabel",wraplength=825).pack(anchor="w")
        self.controls(self.tabs["控制"])
        self.daily_view(self.tabs["日志"])
        self.audit_view(self.tabs["核查"])
        self.tab("控制")
        self.sync_buttons()

    def tab(self, key):
        for name,page in self.tabs.items():
            page.pack_forget()
            self.tab_buttons[name].configure(style="Quiet.TButton" if key==name else "TButton")
        self.tabs[key].pack(fill="both",expand=True)
        self.active=key
        if key=="控制":
            self.status.set("只处理明确核实的本机入口。单独修改文件不会停止已运行的旧进程。")
        elif key=="日志":
            self.status.set("日志仅存本机。收件正文默认明文保存，可在文字收件箱取消。")
            self.refresh_daily()
        else:
            self.status.set("只读取选定文件，不运行脚本、不连接服务器。核查结果不进入手机共享。")

    def controls(self, parent):
        box = ttk.Frame(parent,style="Card.TFrame",padding=(18,14))
        box.pack(fill="x")
        ttk.Label(box,text="本工具的隐私保护",style="Title.TLabel").pack(anchor="w")
        line = ttk.Frame(box)
        line.pack(fill="x",pady=(9,5))
        for title,variable,fn in (("禁止手机共享和日志访问",self.owner.sharing_locked,self.owner.privacy_changed),
                                  ("新日志脱敏",self.owner.redact,self.owner.privacy_changed),
                                  ("保护本工具窗口",self.owner.display_protect,self.owner.change_protection)):
            ttk.Checkbutton(line,text=title,variable=variable,command=fn,cursor="hand2").pack(side="left",padx=(0,23))
        ttk.Label(box,text="每次启动默认开启。脱敏会省略标题、完整路径和对端地址。窗口保护不覆盖桌面或其他应用。",
                  style="Faint.TLabel").pack(anchor="w")
        ttk.Label(box,textvariable=self.owner.protection_status,style="Green.TLabel").pack(anchor="w",pady=(3,0))
        b = ttk.Frame(parent,style="Card.TFrame",padding=(18,14))
        b.pack(fill="both",expand=True,pady=(10,0))
        top = ttk.Frame(b)
        top.pack(fill="x")
        ttk.Label(top,text="接收端联网控制",style="Title.TLabel").pack(side="left")
        self.badge = ttk.Label(top,text="未选择",style="Badge.TLabel")
        self.badge.pack(side="left",padx=12)
        self.check_btn = popup_button(top,"重新核对",self.scan,"refresh",padding=(11,7))
        self.check_btn.pack(side="right")
        self.pick_btn = popup_button(top,"选择 receiver.py",self.pick_project,"folder","Quiet.TButton",padding=(13,7))
        self.pick_btn.pack(side="right",padx=8)
        self.path_label = tk.StringVar(value="选择目标电脑实际运行的入口文件。聊天软件中的副本无法控制另一处正在运行的脚本。")
        ttk.Label(b,textvariable=self.path_label,style="Quiet.TLabel",wraplength=816).pack(anchor="w",pady=(7,6))
        self.live_status = tk.StringVar(value="当前进程尚未核对。不会按 Python 名称或历史 PID 结束进程。")
        ttk.Label(b,textvariable=self.live_status,style="Head.TLabel").pack(anchor="w",pady=(0,5))
        actions = ttk.Frame(b)
        actions.pack(side="bottom",fill="x",pady=(9,0))
        self.stop_btn = popup_button(actions,"结束所选实例",self.stop,"stop","Danger.TButton")
        self.stop_btn.pack(side="left")
        self.net_btn = popup_button(actions,"解释器防火墙",self.network,"lock",padding=(12,8))
        self.net_btn.pack(side="left",padx=(7,0))
        self.edit_buttons = {}
        for key,title,style in (("quiet","启用双模式","Primary.TButton"),("paused","暂停入口","Quiet.TButton"),
                                ("original","恢复备份","TButton")):
            button = popup_button(actions,title,lambda k=key:self.apply(k),style=style,padding=(14,8))
            button.pack(side="right",padx=(8,0))
            self.edit_buttons[key] = button
        ttk.Label(b,text="双模式会先备份并替换入口。下次启动默认完全离线，可手动收一次文字。先退出旧实例。\n解释器防火墙只适用于专用 Python，阻止上传和下载后也无法收文字。",wraplength=807,style="Faint.TLabel",justify="left").pack(
            side="bottom",anchor="w",pady=(8,0))
        self.live = results_table(b,(("pid","当前 PID",106),("time","进程创建时间",186),("path","解释器路径",436)))
        self.live.configure(height=2)
        self.live.bind("<<TreeviewSelect>>",lambda _:self.sync_buttons())

    def sync_buttons(self):
        busy = self.reader.busy or self.writing
        ok = self.version in ("paused","original","quiet","legacy","dual","moved") and not busy
        for key,b in self.edit_buttons.items():
            b.configure(state="normal" if ok and self.version!=key and not self.instances else "disabled")
        self.stop_btn.configure(state="normal" if ok and self.live.selection() else "disabled")
        self.net_btn.configure(state="normal" if ok else "disabled")
        self.check_btn.configure(state="normal" if self.project and not busy else "disabled")
        self.pick_btn.configure(state="disabled" if busy else "normal")
        for b in self.audit_buttons:
            b.configure(state="disabled" if busy else "normal")
        self.save_btn.configure(state="normal" if self.report and not busy else "disabled")
        self.refresh_btn.configure(state="normal" if self.paths and not busy else "disabled")

    def work(self, message, func, ready, *, write=False):
        if self.reader.busy:
            return
        self.status.set(message)
        self.writing = write
        def accept(result,error):
            self.writing=False
            if error:
                self.status.set(str(error) if isinstance(error,ReviewError) else
                                "操作未完成。请检查本地文件、备份及权限，再重新核对。")
            else:
                ready(result)
            self.sync_buttons()
        self.reader.start(func,accept)
        self.sync_buttons()

    def pick_project(self):
        path=filedialog.askopenfilename(parent=self.dialog,title="选择实际运行的本机项目入口",
                                         filetypes=[("接收端源码","receiver.py"),("Python","*.py")])
        if path:
            self.project=path
            self.scan()

    def network(self):
        if not self.project or self.reader.busy or self.writing or self.version in ("unknown",None):
            return
        self.owner.python_network(self.project)
        panel=self.owner.python_panel
        if not panel.job and panel.script.get()==self.project:
            panel.scan()

    def reset_live(self):
        self.live.delete(*self.live.get_children())
        self.instances={}
        self.version=None
        self.badge.configure(text="待核对",style="Badge.TLabel")
        self.live_status.set("没有可确认的运行状态。")

    def scan(self, note=""):
        if self.reader.busy or not self.project:
            return
        self.reset_live()
        target,api = self.project,self.owner.api
        self.path_label.set(str(Path(target)))
        def done(value):
            version,matches,unknown=value
            self.version=version
            self.badge.configure(text=RELEASE_NAMES[version],style="Online.TLabel" if version in ("paused","quiet") else "Badge.TLabel")
            for item in matches:
                when = datetime.fromtimestamp(item.started/10000000-11644473600).strftime("%Y-%m-%d %H:%M:%S")
                self.live.insert("","end",iid=str(item.pid),values=(item.pid,when,item.image))
                self.instances[str(item.pid)]=item
            if version=="unknown":
                self.live_status.set("源码校验值不匹配，已禁止替换和结束操作。")
                self.status.set("可在「源码与日志」页面只读检查其他版本。")
                return
            label = f"精确匹配 {len(matches)} 个实例。" if matches else "未找到以此完整路径启动的实例。"
            if unknown:
                label+=f"另有 {unknown} 个 Python 实例无法核实。"
            self.live_status.set(label)
            info=("请先核对路径、PID 和启动时间。磁盘版本不代表当前进程使用的版本。" if matches else
                  "只核对同一会话的绝对路径入口。未匹配不代表进程已经停止。")
            if version=="quiet" and not matches:
                info="磁盘入口是双模式版。下次启动从完全离线开始。未识别的旧实例不受影响。"
            if version in ("legacy","dual","moved"):
                info="请先退出旧实例，再选择「启用双模式」更新收件日志保存位置。原始备份保留。"
            self.status.set(note or info)
        self.work(note+"正在核对文件和当前 Python 实例…",lambda:receiver_snapshot(api,target),done)

    def stop(self):
        ids=self.live.selection()
        if not ids or self.reader.busy:
            return
        item=self.instances[ids[0]]
        path,version,api=self.project,self.version,self.owner.api
        if not messagebox.askyesno("结束这个运行实例？",
            f"仅结束核实过的 PID {item.pid}，不结束其他 Python 进程。未保存的工作可能丢失，已发送的数据无法撤回。\n\n{path}\n\n请确认你有权维护此设备与接收端。",parent=self.dialog):
            return
        self.reset_live()
        def done(_):
            self.owner.run_event("已结束接收端实例",pid=item.pid)
            self.scan("已结束所选实例。")
        self.work("正在复核进程身份…",lambda:stop_reviewed_instance(api,path,version,item),done,write=True)

    def apply(self, choice):
        if self.reader.busy or not self.version or self.instances:
            return
        path,version,api=self.project,self.version,self.owner.api
        desc = {"paused":"原路径将保留暂停提示。之后通过此文件启动，会在读配置和联网前退出。",
                "quiet":"下次启动默认离线。取件只发一次含班级标识和密钥的请求，内网 HTTP 逐次确认。收件后自动离线。\n\n收件正文默认以明文保存到控制工具的 data 文件夹。可在文字收件箱取消勾选。\n\n不保留看板、计时等功能。不截图、不上传日志、不收附件，不修改防火墙。",
                "original":"恢复校验通过的原始源码。再次启动原版后，它将重新具备远程截图和回传能力。"}[choice]
        if not messagebox.askyesno("确认更改维护项目",f"{desc}\n\n{path}\n\n首次更改会在同目录备份原文件。只修改你有权维护的项目。此操作无法影响其他路径或未识别的运行实例。",parent=self.dialog,default="no"):
            return
        self.reset_live()
        def update():
            ver, rows, _ = receiver_snapshot(api,path)
            if ver!=version or rows:
                raise ReviewError("版本已变或脚本已重新启动。未写入，请重新核对。")
            return change_release(path,version,choice)
        def done(result):
            self.owner.run_event("已更改接收端入口",版本=RELEASE_NAMES[result])
            self.scan("已验证磁盘版本「"+RELEASE_NAMES[result]+"」。这只影响以后通过该路径的启动。")
        self.work("正在备份、写入并验证…",update,done,write=True)

    def daily_view(self,parent):
        panel=ttk.Frame(parent,style="Card.TFrame",padding=(18,14))
        panel.pack(fill="both",expand=True)
        self.journal_rows=[]
        self.day=tk.StringVar(self.dialog,value=daily_now()[:10])
        self.kind=tk.StringVar(self.dialog,value="运行日志")
        self.day_note=tk.StringVar(self.dialog,value="")
        bar=ttk.Frame(panel)
        bar.pack(fill="x")
        ttk.Label(bar,text="本机日志",style="Title.TLabel").pack(side="left",padx=(0,14))
        self.dates=ttk.Combobox(bar,textvariable=self.day,state="readonly",width=13)
        self.kinds=ttk.Combobox(bar,textvariable=self.kind,values=DAILY_KINDS,state="readonly",width=10)
        for widget in (self.dates,self.kinds):
            widget.pack(side="left",padx=(0,8))
            widget.bind("<<ComboboxSelected>>",lambda _:self.refresh_daily())
        popup_button(bar,"打开 data",self.open_data,"folder","Quiet.TButton",padding=(11,7)).pack(side="right")
        self.load_daily=popup_button(bar,"刷新",self.refresh_daily,"refresh",padding=(11,7))
        self.load_daily.pack(side="right",padx=8)
        switches=ttk.Frame(panel)
        switches.pack(fill="x",pady=(10,9))
        self.switches={}
        sampler=self.owner.sampler
        for key,label in (("联网日志","自动记录 TCP 变化"),("出声日志","自动记录播放变化")):
            enabled=tk.BooleanVar(self.dialog,value=bool(sampler and sampler.modes[key]))
            self.switches[key]=enabled
            chk=ttk.Checkbutton(switches,text=label,variable=enabled,cursor="hand2",
                command=lambda k=key:sampler.set_enabled(k,self.switches[k].get()))
            chk.pack(side="left",padx=(0,16))
            if not sampler:
                chk.state(["disabled"])
        ttk.Label(switches,text="开关仅本次有效  ·  不录音，不截屏",style="Faint.TLabel").pack(side="left")
        ttk.Label(panel,textvariable=self.day_note,style="Head.TLabel",wraplength=796).pack(anchor="w",pady=(0,8))
        content=ttk.Frame(panel)
        content.pack(fill="both",expand=True)
        box=ttk.Frame(content,style="Filter.TFrame",width=322,padding=(14,12))
        box.pack(side="right",fill="y",padx=(12,0))
        box.pack_propagate(False)
        ttk.Label(box,text="记录详情",background="#F7F9FB",style="Head.TLabel").pack(anchor="w")
        scroll=ttk.Scrollbar(box,orient="vertical")
        scroll.pack(side="right",fill="y",pady=(8,0))
        self.entry_detail=tk.Text(box,font=("Microsoft YaHei UI",-14),fg="#234560",wrap="char",
                                  bg="#F7F9FB",bd=0,highlightthickness=0,spacing1=4,spacing3=3,
                                  yscrollcommand=scroll.set,state="disabled",exportselection=False)
        scroll.configure(command=self.entry_detail.yview)
        self.entry_detail.pack(fill="both",expand=True,pady=(8,0))
        self.journal_table=results_table(content,(("stamp","时间",96),("action","事件",184),("origin","程序 / 来源",166)))
        self.journal_table.configure(height=6)
        self.journal_table.bind("<<TreeviewSelect>>",self.show_entry)

    def open_data(self):
        if self.owner.daily:
            try:
                os.startfile(str(daily_directory(self.owner.daily.home)))
            except OSError:
                self.day_note.set("无法打开本机 data 目录，请检查写入权限。")

    def show_entry(self,_event=None):
        selected=self.journal_table.selection()
        text="点选左侧记录查看详情。"
        if selected and int(selected[0])<len(self.journal_rows):
            row=self.journal_rows[int(selected[0])]
            fields=[str(row["time"]).replace("T"," "),"来源    "+row["source"],"事件    "+row["event"]]
            for key,value in row.items():
                if key not in ("time","source","event","正文"):
                    label={"pid":"PID"}.get(key,key)
                    fields.append(label+"    "+("是" if value is True else "否" if value is False else str(value)))
            body=row.get("正文")
            if isinstance(body,list):
                fields.extend(["","收件正文",""])
                fields.append("\n\n".join(v for v in body if isinstance(v,str)) or "本次没有文字。")
            elif row["event"]=="收件成功":
                fields.append("未保存正文。")
            text="\n".join(fields)
        self.entry_detail.configure(state="normal")
        self.entry_detail.delete("1.0","end")
        self.entry_detail.insert("1.0",text)
        self.entry_detail.configure(state="disabled")
        self.entry_detail.yview_moveto(0)

    def refresh_daily(self):
        self.journal_rows=[]
        self.journal_table.delete(*self.journal_table.get_children())
        self.show_entry()
        journal=self.owner.daily
        if not journal:
            self.day_note.set("未启动每日日志。")
            return
        if self.pages_read.busy:
            return
        day,kind=self.day.get(),self.kind.get()
        self.day_note.set("正在读取本地文件…")
        self.load_daily.state(["disabled"])
        def display(value,error):
            self.load_daily.state(["!disabled"])
            if (day,kind)!=(self.day.get(),self.kind.get()):
                self.refresh_daily()
                return
            if error:
                self.day_note.set("无法打开日志文件，请检查本地路径和权限。")
                return
            dates,shown,rows,partial=value
            self.dates.configure(values=dates)
            self.journal_rows=rows
            for index,row in enumerate(rows):
                self.journal_table.insert("","end",iid=str(index),values=(row["time"][11:19],
                    row["event"][:32],str(row.get("程序") or row["source"])[:60]))
            note=("最近 "+str(len(rows))+" 条" if partial else str(len(rows))+" 条") if rows else "当天暂无记录"
            if journal.failed:
                note+="  ·  "+str(journal.failed)+" 条写入失败"
            self.day_note.set(f"data / {shown} / {kind}.jsonl     {note}")
        self.pages_read.start(lambda:daily_read_page(journal.home,day,kind),display)

    def audit_view(self,parent):
        p=ttk.Frame(parent,style="Card.TFrame",padding=(18,16))
        p.pack(fill="both",expand=True)
        actions=ttk.Frame(p)
        actions.pack(fill="x")
        self.audit_buttons=[]
        for text,icon,action,style in (("添加文件","folder",self.add,"Quiet.TButton"),
                                         ("重新核查","refresh",self.inspect,"TButton"),
                                         ("清空",None,self.clear,"TButton")):
            b=popup_button(actions,text,action,icon,style)
            b.pack(side="left",padx=(0,8))
            self.audit_buttons.append(b)
        self.refresh_btn=self.audit_buttons[1]
        self.save_btn=popup_button(actions,"导出脱敏报告",self.save,style="Primary.TButton",padding=(14,8))
        self.save_btn.pack(side="right")
        self.file_summary=tk.StringVar()
        ttk.Label(p,textvariable=self.file_summary,style="Quiet.TLabel",wraplength=813).pack(anchor="w",pady=(9,10))
        info=ttk.Frame(p,style="Filter.TFrame",padding=(14,11))
        info.pack(fill="x")
        self.summary=tk.StringVar()
        self.detail=tk.StringVar()
        ttk.Label(info,textvariable=self.summary,style="Head.TLabel",background="#F7F9FB").pack(anchor="w")
        ttk.Label(info,textvariable=self.detail,style="Quiet.TLabel",background="#F7F9FB",wraplength=775).pack(anchor="w",pady=(4,0))
        options=ttk.Frame(p)
        options.pack(fill="x",pady=(10,8))
        self.view=tk.StringVar(value="事件时间线")
        combo=ttk.Combobox(options,values=("事件时间线","源码特征","文件校验值"),textvariable=self.view,state="readonly",width=15)
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>",lambda _:self.render())
        self.tally=tk.StringVar()
        ttk.Label(options,textvariable=self.tally,style="Faint.TLabel").pack(side="right")
        self.table=results_table(p,(("stamp","时间或行号",192),("event","类型",148),("path","证据与说明",478)))
        self.table.configure(height=6)
        for key in ("stamp","event","path"):
            self.table.column(key,anchor="w")
            self.table.heading(key,anchor="w")
        self.table.tag_configure("code",foreground="#1C5268",background="#F2F8FB")
        self.table.tag_configure("alert",foreground="#AA3043",background="#FFF0F2")
        self.table.tag_configure("match",foreground="#164C7B",background="#EAF3FF")
        self.table.tag_configure("download",foreground="#087B69",background="#EBFAF6")
        self.table.tag_configure("audit",foreground="#77571C",background="#FFF7E2")
        self.table.bind("<<TreeviewSelect>>",self.detail_selected)
        self.clear()

    def detail_selected(self,_):
        selected=self.table.selection()
        if selected:
            self.status.set("   ".join(str(x) for x in self.table.item(selected[0],"values")))

    def clear(self):
        if self.reader.busy:
            return
        self.paths=()
        self.report=None
        self.file_summary.set("可从不同目录添加一个 Python 源码、运行 .log、弹窗 .jsonl 和脱敏审计 .csv。")
        self.summary.set("等待选择文件")
        self.detail.set("按本地时间关联 Python 窗口、接收端日志和下载事件。仅凭弹窗或图片文件名无法确认截图回传。")
        self.table.delete(*self.table.get_children())
        self.tally.set("")
        self.sync_buttons()

    def add(self):
        paths=filedialog.askopenfilenames(parent=self.dialog,title="选择本地源码和日志，支持多选",
            filetypes=[("源码和日志","*.py *.pyw *.log *.jsonl *.csv")])
        if paths:
            self.paths=tuple(dict.fromkeys(self.paths+tuple(paths)))
            self.inspect()

    def inspect(self):
        if not self.paths or self.reader.busy:
            return
        files=self.paths
        self.report=None
        self.file_summary.set(f"已选 {len(files)} 个文件")
        self.summary.set("正在核对所选材料")
        self.detail.set("检查文件类型、时间与内容。失败时请清空并重新选择。")
        self.table.delete(*self.table.get_children())
        self.tally.set("")
        def show(r):
            self.report=r
            self.file_summary.set(f"已核对 {len(r['files'])} 个文件   ·   匹配 {len(r['code'])} 项代码特征   ·   "
                                  f"截图报错 {r['capture_errors']} 条   ·   回传报错 {r['send_errors']} 条")
            self.summary.set(f"弹窗 {r['rows']} 条    /    Python {r['python']} 条    /    启动时间吻合 {r['matched']} 条    /    下载图片 {r['image_files']} 条")
            self.detail.set(r["warnings"][0]+(" 同秒只能作为线索。收到图片属于下载。" if r["rows"] else ""))
            self.status.set(" ".join(r["warnings"][1:]) or "本机核查完成。选中一行可查看详情。")
            self.view.set("事件时间线" if r["events"] else "源码特征" if r["code"] else "文件校验值")
            self.render()
        self.work("正在后台核查…",lambda:review_receiver(files),show)

    def render(self):
        self.table.delete(*self.table.get_children())
        r=self.report
        if not r:
            return
        if self.view.get()=="文件校验值":
            data=[(name,f"{size} 字节",digest,"plain") for name,digest,size in r["files"]]
        elif self.view.get()=="源码特征":
            data=r["code"]
        else:
            data=r["events"]
        self.tally.set(f"共 {len(data)} 条"+("   ·   界面最多显示 300 条，导出包含全部" if len(data)>300 else ""))
        for stamp,label,desc,tag in data[:300]:
            self.table.insert("","end",values=(stamp,label,desc),tags=(tag,))

    def save(self):
        if self.reader.busy or not self.report:
            return
        p=filedialog.asksaveasfilename(parent=self.dialog,title="保存为新的文本文件",
             initialfile=time.strftime("隐私核查-%Y%m%d-%H%M%S.txt"),defaultextension=".txt",
             filetypes=[("文本文件","*.txt")])
        if not p:
            return
        if Path(p).suffix.lower()!=".txt" or p.startswith(("//","\\\\")) or ":" in p[2:]:
            self.status.set("请选择新的本地 .txt 文件。")
            return
        r=self.report
        self.work("正在本机保存…",lambda:exclusive_review_write(p,privacy_text(r).encode("utf-8-sig")),
                  lambda _:self.status.set("报告已保存。包含校验值和事件摘要，不含原始消息、文件路径或服务器地址。"),write=True)

    def close(self):
        if self.writing:
            self.status.set("正在完成操作，请稍后关闭。")
            return
        self.reader.cancel()
        self.pages_read.cancel()
        self.dialog.destroy()
        self.owner.privacy_panel=None



FEATURE_HELP = """每日日志
启动后按电脑本地日期写入 data 下的日期文件夹。点主窗口底部「每日日志」，选择日期、类别和记录查看详情，点「刷新」读取最新记录。四类新日志不会进入手机共享。
运行日志记录工具、弹窗与收件端活动。联网日志每 3 秒检查当前 Windows 会话的已建立 TCP 连接数量变化，含收件动作。出声日志每 1.25 秒检查播放会话和音量状态，不录音。短时活动可能漏记。
收件日志默认明文写入实际显示的正文。只在你有权保存的设备和消息上使用。新版文字收件箱可取消「明文保存收件正文」，不会删除旧记录。旧版双模式需要重新启用以更新入口。

隐私与限制
「限制设置」在本次会话里控制日志脱敏、手机共享和本工具窗口保护。保护范围不包括其他应用或相机。旧日志保持原样。
「接收端联网控制」只支持已核实的维护项目。磁盘源码和当前进程可能不同。已发送的内容无法撤回。恢复备份会恢复原有功能。
「启用双模式」先备份并替换所选入口。启动接收端后默认完全离线。选「静默收文字」显示目标，点「收取一次」才发送取件请求并接收 JSON 消息。完成后自动离线。无截图、日志上传、已读回执、附件下载或更新。
内网 HTTP 需要每次确认明文风险。只接受指定的私有 IPv4 地址。HTTPS 可用于内网或外网，证书验证失败会停止。协议会把班级标识和密钥放在取件请求中，服务器可能留存。原版计时、看板等功能不保留。
「解释器防火墙」按专用 Python 路径添加限制。阻止上传和下载会同时阻止收件。切换接收端模式不会移除规则。
「源码与日志」只读分析选定文件。发现截图功能不代表实际执行。对方是否收到图片需由管理员核查服务端审计与存储。

管理员启动
启动时由 Windows 请求管理员授权。取消后工具退出。已经获得管理员权限时直接打开，主界面顶部显示「管理员」。更改防火墙规则前仍要在应用里确认。

关闭与托盘
点主窗口的 × 或按 Alt + F4，可选择「收进托盘」或「退出程序」。收进托盘后，已开启的任务继续运行，双击托盘图标可返回。退出程序会停止监控和共享，已创建的防火墙规则仍然保留。
点「取消」、按 Esc 或点选择框的 × 可返回主界面。主界面右上角的「收进托盘」按钮仍可直接使用。

二级窗口与刷新
在普通二级窗口按 Esc 可以关闭或收起窗口，在确认框按 Esc 可以取消。刷新列表时仍可操作主窗口。Python 联网检查或防火墙操作进行中，请等操作结束再关闭对应面板。

全屏遮挡时
按 Ctrl + Alt + F10 可从托盘呼出工具，临时置顶 10 秒，并尝试选中刚才的前台窗口。核对标题、进程和 PID 后再操作。
只在本机运行期间使用此快捷键。如果提示快捷键不可用，可预先勾选右下角「工具置顶」。权限更高的窗口、独占全屏及 Windows 安全桌面可能无法处理。

持续拦截
「所选窗口及同线程遮罩」同时检查同一进程、同一界面线程的置顶或全屏窗口，适合分开绘制的卡片和遮罩。其他置顶工具栏也可能受影响。隐藏窗口不阻止截图或网络请求。
在右侧选择范围和处理方式，点「开始拦截」。选「所选窗口及同标题弹窗」可处理本次运行内的原窗口和新建同名窗口。无标题时仅处理所选窗口。
「仅所选窗口」只跟踪这个窗口。「仅全屏或置顶窗口」适合标题会变的弹窗，普通窗口不受影响。「该进程全部窗口」也会处理主窗口。所有范围都限于选中进程的本次运行。
工具会响应窗口显示、恢复、标题和位置变化，并定期复查。Windows 可能已绘制第一帧，仍可能短暂闪现。面板显示已发出的操作请求次数。
「停止并恢复窗口」会停止拦截，尝试恢复被隐藏或最小化的窗口。取消置顶不会自动还原。持续静音影响整个进程，停止后需手动解除静音。收进托盘保留后台运行。

找窗口
搜索按标题、程序路径或 PID 筛选。刷新重新读取窗口。显示无标题可列出没有标题的窗口。工具置顶让本工具显示在普通窗口前方。
弹窗记录显示最近检测到的窗口、PID 和可读取的程序路径。双击记录定位仍在运行的原窗口。「只看弹窗」筛选有记录的窗口。红色表示新弹窗，绿色表示由工具隐藏或最小化的窗口。
登录 Windows 后自启只为运行工具的 Windows 账号登记。登录后仍会按系统设置请求管理员确认。可取消勾选关闭。

处理一次
隐藏窗口让目标从桌面消失。最小化窗口把它缩进任务栏。取消置顶撤销窗口的置顶状态。恢复窗口显示由工具隐藏或最小化的窗口。
「请求关闭」向程序发送常规关闭消息。结束进程强制关闭所选运行实例，可能丢失未保存的数据。
「静音」和「解除静音」调整该 PID 已存在的播放会话。出声应用检查活动会话及采样音量，并尝试显示 EXE 路径。
联网线索读取选中 PID 有记录的 TCP 对端。也可以在「出声应用」里选择 PID，再检查联网或来源脚本。
联网追踪展示公网或非公网对端以及 Windows 已提供的 TCP 数据字节。开始保存日志后会向选定的 JSONL 文件追加记录。收起追踪可继续保存，关闭追踪会结束本次记录。
手机查看手动开启后，用访问地址和配对码在浏览器查看监控状态、近期记录和 data 中的日志。异地模式需要手机和电脑接入同一 Tailscale 私有网络。停止共享会关掉服务和配对会话。
公网 HTTPS 模式通过设备管理员配置的 Cloudflare Tunnel 与 Access 提供浏览器访问。可使用任意能访问该地址的网络，手机需要通过账号验证和配对。
弹窗、出声应用和各个联网追踪窗口每积满 300 条新记录，会自动将完整一批写入 EXE 同级的 data 文件夹。

Python 脚本联网
打开「网络与应急 → Python 脚本联网」。选中本地 .py 或 .pyw 入口文件，工具会查找当前使用完整路径启动该脚本的进程，不会执行、编辑或结束它。也可以从「出声应用」进入。
选中绿色记录可查看该 PID 的联网线索。检测到其他脚本共用相同解释器路径或实例身份不明确时，不能添加规则。
Windows 防火墙按 EXE 路径工作。仅在确认该解释器专供此脚本使用后勾选确认。可仅阻止出站，或同时阻止入站和出站。此路径将来启动的程序也会受限。原来已经建立的连接可能继续存在。
规则会保留。要撤销，可在同一窗口点击「解除限制」。脚本已经退出时，可点「选择 EXE 查规则」选中原 Python 解释器来查询或撤销。

网络与应急
「检查来源」读取文件签名、哈希、安装和启动线索，可手动保存报告。
阻断该程序联网为指定 EXE 添加入站和出站阻止规则。解除联网阻断移除本工具的规则。检查规则状态读取本地或正在生效的防火墙规则。规则需要管理员批准，会在工具退出后保留。
仅阻断出站限制已识别独立 EXE 发起的网络连接，包含它主动发起的上传和其他请求。已有入站规则继续由 Windows 防火墙管理。
开启运行拦截反复尝试结束同一 EXE 完整路径正在运行的实例。停止运行拦截停止后续拦截。工具退出时也会停止。
Windows 安全中心可启动扫描。网络设置可向设备管理员提供整机断网入口。启动应用、已安装的应用、任务计划程序、服务、事件查看器和防火墙高级设置用于核对相应系统记录。"""


def main():
    if sys.platform != "win32":
        raise SystemExit("此工具用于 Windows 10 和 Windows 11。")
    try:
        if not require_popup_admin(__file__):
            return
    except (OSError, RuntimeError, ValueError) as error:
        popup_admin_error(error)
        return
    root = tk.Tk()
    app = PopupControl(root, Windows())
    app.start_daily()
    app.display_protect.set(True)
    app.change_protection()
    root.mainloop()


def source_report(window):
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32",
                              "WindowsPowerShell", "v1.0", "powershell.exe")
    encoded = base64.b64encode(SOURCE_AUDIT.encode("utf-16-le")).decode("ascii")
    environment = os.environ.copy()
    environment["CDX_POPUP_AUDIT_EXE"] = window.path
    environment["CDX_POPUP_AUDIT_PID"] = str(window.pid)
    try:
        result = subprocess.run(
            [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            env=environment, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8-sig", errors="replace", timeout=50,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as error:
        partial = (error.stdout or b"").decode("utf-8-sig", errors="replace").strip()
        if partial:
            return partial + "\n\n来源检查超时，以上是已读取的部分结果。"
        raise RuntimeError("来源检查超时。可以通过安全应急页面打开 Windows 工具核对。") from error
    report = result.stdout.strip()
    if not report:
        raise RuntimeError(f"PowerShell 未返回可读报告（退出码 {result.returncode}）。")
    if result.returncode:
        report += f"\n\n检查提前结束（退出码 {result.returncode}）。"
    return report
