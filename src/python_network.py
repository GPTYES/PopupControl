"""Match an explicit local Python script to its live interpreter. Never execute or edit the script."""
import base64
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from firewall_control import _firewall_powershell, _PY_INSTANCE_NAME, request_firewall_change, validate_firewall_path


_PY_INSPECT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$rows = @(Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'python%.exe' OR Name LIKE 'pypy%.exe'" |
    ForEach-Object {
        $stamp = if ($_.CreationDate) { [string]$_.CreationDate.ToFileTimeUtc() } else { '0' }
        [pscustomobject]@{pid=[int]$_.ProcessId; stamp=$stamp; name=$_.Name; image=$_.ExecutablePath;
                          command=$_.CommandLine}
    })
ConvertTo-Json -InputObject $rows -Compress -Depth 3
"""


def python_program(path):
    return bool(_PY_INSTANCE_NAME.fullmatch(os.path.basename(str(path).strip().strip('"'))))


def _python_script_arg(command):
    """Examine only the entry script. Never treat a later argument of -c/-m as a script."""
    if not command or len(command) > 32767 or "\0" in command:
        return ""
    split = ctypes.WinDLL("shell32",use_last_error=True).CommandLineToArgvW
    split.argtypes = (wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_int))
    split.restype = ctypes.POINTER(wintypes.LPWSTR)
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes = (ctypes.c_void_p,)
    free.restype = ctypes.c_void_p
    count = ctypes.c_int()
    argv = split(command,ctypes.byref(count))
    if not argv:
        return ""
    try:
        i = 1
        while i < count.value:
            arg = argv[i]
            if arg == "--":
                i += 1
                break
            if not arg.startswith("-"):
                break
            if arg in ("-X", "-W", "--check-hash-based-pycs"):
                i += 2
            elif re.fullmatch(r"-(?:[bBdEhiIOPqRsStuvVx]+|[XW].+)",arg):
                i += 1
            else:
                return ""
        if i < count.value:
            arg = argv[i]
            if arg.lower().endswith((".py",".pyw")):
                return arg
        return ""
    finally:
        free(argv)


def _script_path(value):
    value = str(value).strip().strip('"')
    if (not re.match(r'^[a-zA-Z]:[\\/]',value) or ":" in value[2:]
            or not value.lower().endswith((".py",".pyw"))):
        raise ValueError("请选择本地 .py 或 .pyw 文件的完整路径。")
    drive = ctypes.WinDLL("kernel32").GetDriveTypeW
    drive.argtypes = (wintypes.LPCWSTR,)
    drive.restype = wintypes.UINT
    if drive(value[:2]+"\\") not in (2,3,6):
        raise ValueError("仅支持本地磁盘上的脚本。")
    path = Path(value).resolve(strict=True)
    if (not re.fullmatch(r"[a-zA-Z]:",path.drive) or drive(path.anchor) not in (2,3,6)
            or not path.is_file() or path.suffix.lower() not in (".py",".pyw")):
        raise ValueError("请核对脚本文件和磁盘位置。")
    return str(path)


def python_process_snapshot():
    encoded = base64.b64encode(_PY_INSPECT.encode("utf-16-le")).decode("ascii")
    try:
        result = subprocess.run(
            [_firewall_powershell(),"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("读取 Python 运行实例超时，请重试。") from error
    if result.returncode:
        raise RuntimeError("无法读取本机 Python 进程信息。请检查当前账户权限和 Windows 管理服务。")
    try:
        data = json.loads(result.stdout.decode("utf-8-sig"))
    except (UnicodeError, ValueError) as error:
        raise RuntimeError("Windows 没有返回可验证的进程列表。") from error
    if not isinstance(data,list):
        raise RuntimeError("Windows 返回的进程列表格式无效。")
    return data


@dataclass(frozen=True)
class PythonInstance:
    pid: int
    started: int
    stamp: int
    name: str
    image: str
    entry: str
    match: bool


def python_instances(api, script):
    script = _script_path(script)
    rows = []
    for row in python_process_snapshot():
        name = (row.get("name") or "").lower()
        if not python_program(name):
            continue
        pid, stamp = int(row["pid"]), int(row["stamp"])
        exe, started = api.process(pid)
        # CIM dates have microsecond precision. Reject a PID recycled since the snapshot.
        if not stamp or not started or not exe or abs(stamp-started) > 10:
            rows.append(PythonInstance(pid,0,stamp,name,"","",False))
            continue
        if os.path.basename(exe).lower() != name or (row["image"] and Path(row["image"]) != Path(exe)):
            rows.append(PythonInstance(pid,0,stamp,name,"","",False))
            continue
        entry = _python_script_arg(row.get("command"))
        same = False
        if entry and re.match(r"^[a-zA-Z]:[\\/]",entry):
            # Compare only absolute paths. Avoid resolving unrelated network or command-line paths.
            same = os.path.normcase(os.path.normpath(entry)) == os.path.normcase(script)
        rows.append(PythonInstance(pid,started,stamp,name,exe,entry,same))
    return rows


def python_share_problem(target, rows):
    if not target.match or not target.image or not target.started:
        return "无法精确匹配这个脚本的入口路径，不能添加限制。"
    validate_firewall_path(target.image, True, python_mode=True)
    for item in rows:
        if item.name != target.name:
            continue
        if not item.image:
            return f"有同名解释器无法核对路径（PID {item.pid}），已暂停添加规则。"
        if Path(item.image) == Path(target.image) and not item.match:
            return f"PID {item.pid} 也使用此解释器，脚本不同或入口未知。无法只限制目标脚本。"
    return ""


def block_python_application(api, script, selected, *, outbound, hwnd):
    current = python_instances(api,script)
    if selected not in current:
        raise ValueError("目标已退出或身份已更换。没有添加规则，请重新匹配。")
    reason = python_share_problem(selected,current)
    if reason:
        raise ValueError(reason)
    keys = [(r.pid,r.stamp) for r in current if r.match and Path(r.image) == Path(selected.image)]
    return request_firewall_change(selected.image,True,hwnd=hwnd,outbound_only=outbound,
                                   python_mode=True,identities=keys)
