"""Windows Defender Firewall rules scoped to one executable path."""

import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from admin_startup import popup_is_admin
import sys


_FW_SHARED_NAMES = {
    "applicationframehost.exe", "cmd.exe", "conhost.exe", "cscript.exe",
    "dllhost.exe", "dotnet.exe", "explorer.exe", "java.exe", "javaw.exe",
    "mshta.exe", "msiexec.exe", "node.exe", "nodejs.exe", "powershell.exe",
    "powershell_ise.exe", "regsvr32.exe", "rundll32.exe", "svchost.exe",
    "taskhostw.exe", "wscript.exe",
}
_FW_INTERPRETER = re.compile(r"(?:pythonw?|pypyw?|pwsh|pyw?)(?:[0-9]+(?:[._][0-9]+)*)?\.exe")
_PY_INSTANCE_NAME = re.compile(r"(?:pythonw?|pypyw?)(?:[0-9]+(?:[._][0-9]+)*)?\.exe", re.I)
_FW_MESSAGES = {
    12: "入站和出站阻止规则已写入，但无法确认当前策略已采用全部规则。请查看 Windows 防火墙。",
    13: "入站和出站阻止规则已写入。至少一个防火墙配置文件关闭了防火墙或本地规则。",
    21: "本工具的入站和出站阻止规则已登记，并出现在当前防火墙策略中。",
    22: "本工具只登记了出站阻止规则，且规则出现在当前防火墙策略中。",
    23: "当前路径没有本工具登记的阻止规则。",
    24: "名称相同的规则与工具记录不一致，请在 Windows 防火墙中核对。",
    25: "防火墙操作失败。请确认 Windows 防火墙服务可用，以及账户和设备策略允许此操作。",
    26: "操作未完整完成。请检查该程序的联网限制状态。",
    27: "本工具的规则已在本地登记。当前防火墙策略是否采用这些规则无法确认。",
    28: "本工具的规则已在本地登记。至少一个防火墙配置文件关闭了防火墙或本地规则。",
    29: "本工具只登记了入站阻止规则，且规则出现在当前防火墙策略中。",
    30: "出站阻止规则已在本地登记，当前防火墙策略是否采用该规则无法确认。",
    31: "出站阻止规则已在本地登记。至少一个防火墙配置文件关闭了防火墙或本地规则。",
    32: "入站阻止规则已在本地登记，当前防火墙策略是否采用该规则无法确认。",
    33: "入站阻止规则已在本地登记。至少一个防火墙配置文件关闭了防火墙或本地规则。",
    34: "解释器的运行实例已变化、存在共享或无法核对。未添加规则，请重新匹配脚本。",
}

_FW_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Only load modules from the Windows PowerShell installation in the elevated process.
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$marker = 'PopupControl: path-scoped local firewall block v1'
if ($pythonMode) { $marker = 'PopupControl: dedicated Python firewall block v1' }
$store = 'PersistentStore'
$directions = 'Outbound', 'Inbound'
$operationDirections = if ($operation -eq 'block-outbound') { @('Outbound') } else { $directions }
$rules = @{}

function Find-Rule([string]$Name, [string]$PolicyStore) {
    try {
        NetSecurity\Get-NetFirewallRule -Name $Name -PolicyStore $PolicyStore
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound_Name*') { throw }
    }
}

function Test-Rule($Rule, [string]$Direction) {
    $filter = @($Rule | NetSecurity\Get-NetFirewallApplicationFilter)
    return $Rule.Description -ceq $marker -and
        $Rule.Direction -eq $Direction -and $Rule.Action -eq 'Block' -and
        $filter.Count -eq 1 -and $filter[0].Program -ieq $target
}

function Check-Active([string[]]$Required, [int]$Inactive, [int]$Disabled, [int]$OK) {
    try {
        foreach ($d in $Required) {
            $name = $prefix + '-' + $d
            $active = @(Find-Rule $name 'ActiveStore')
            if ($active.Count -ne 1 -or [string]$active[0].Enabled -ne 'True' -or
                    -not (Test-Rule $active[0] $d)) { exit $Inactive }
            if ($pythonMode) {
                $rule = $active[0]
                $ports = @($rule | NetSecurity\Get-NetFirewallPortFilter)
                $addresses = @($rule | NetSecurity\Get-NetFirewallAddressFilter)
                $services = @($rule | NetSecurity\Get-NetFirewallServiceFilter)
                if ([string]$rule.Profile -ne 'Any' -or $ports.Count -ne 1 -or $addresses.Count -ne 1 -or
                    $services.Count -ne 1 -or $services[0].Service -ne 'Any' -or
                    [string]$ports[0].Protocol -ne 'Any' -or ($ports[0].LocalPort -join ',') -ne 'Any' -or
                    ($ports[0].RemotePort -join ',') -ne 'Any' -or
                    ($addresses[0].LocalAddress -join ',') -ne 'Any' -or
                    ($addresses[0].RemoteAddress -join ',') -ne 'Any') { exit $Inactive }
            }
        }
        $profiles = @(NetSecurity\Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($pythonMode -and $profiles.Count -ne 3) { exit $Disabled }
        foreach ($profile in $profiles) {
            if ($pythonMode -and [string]$profile.Enabled -ne 'True') { exit $Disabled }
            if ([string]$profile.Enabled -eq 'False' -or [string]$profile.AllowLocalFirewallRules -eq 'False') {
                exit $Disabled
            }
        }
    } catch { exit $Inactive }
    exit $OK
}

try {
    $module = [IO.Path]::Combine($PSHOME, 'Modules', 'NetSecurity', 'NetSecurity.psd1')
    Microsoft.PowerShell.Core\Import-Module -Name $module
    foreach ($d in $operationDirections) {
        $id = $prefix + '-' + $d
        $existing = @(Find-Rule $id $store)
        if ($existing.Count -eq 0) { continue }
        if ($existing.Count -ne 1 -or -not (Test-Rule $existing[0] $d)) { exit 24 }
        $rules[$d] = $existing[0]
    }
    if ($operation -eq 'status') {
        if ($rules.Count -eq 0) { exit 23 }
        if ($rules.Count -eq 1) {
            if ($rules.ContainsKey('Outbound')) { Check-Active @('Outbound') 30 31 22 }
            Check-Active @('Inbound') 32 33 29
        }
        Check-Active $directions 27 28 21
    }
    if ($operation -eq 'remove') {
        foreach ($d in $directions) {
            if ($rules.ContainsKey($d)) {
                try {
                    $rules[$d] | NetSecurity\Remove-NetFirewallRule -Confirm:$false
                } catch { exit 26 }
            }
        }
        foreach ($d in $directions) {
            if (@(Find-Rule ($prefix + '-' + $d) $store).Count -ne 0) { exit 26 }
        }
        exit 0
    }
    if ($operation -notin ('block', 'block-outbound')) { exit 25 }

    if ($pythonMode) {
        # Repeat the identity and co-use check after the user approves the UAC prompt.
        $leaf = [IO.Path]::GetFileName($target)
        if ($leaf -notmatch '^(pythonw?|pypyw?)([0-9]+([._][0-9]+)*)?\.exe$') { exit 34 }
        $expected = @($pythonIdentities -split ',')
        $seen = @()
        $runtime = [IO.Path]::Combine($PSHOME, 'Modules', 'CimCmdlets', 'CimCmdlets.psd1')
        Microsoft.PowerShell.Core\Import-Module -Name $runtime -ErrorAction Stop
        $all = @(CimCmdlets\Get-CimInstance -ClassName Win32_Process -Filter ("Name='" + $leaf + "'"))
        foreach ($p in $all) {
            if (-not $p.ExecutablePath) { exit 34 }
            if ($p.ExecutablePath -ine $target) { continue }
            if (-not $p.CreationDate -or -not $p.CommandLine) { exit 34 }
            $key = [string]$p.ProcessId + '/' + [string]$p.CreationDate.ToFileTimeUtc()
            if ($expected -notcontains $key) { exit 34 }
            $seen += $key
        }
        if ($seen.Count -eq 0 -or $seen.Count -ne $expected.Count) { exit 34 }
    }

    $created = @()
    try {
        foreach ($d in $operationDirections) {
            if ($rules.ContainsKey($d)) {
                $rules[$d] | NetSecurity\Set-NetFirewallRule -Enabled True -Profile Any -Confirm:$false
                continue
            }
            $id = $prefix + '-' + $d
            $null = NetSecurity\New-NetFirewallRule -PolicyStore $store -Name $id `
                -DisplayName ('PopupControl - Block ' + [IO.Path]::GetFileName($target) + ' (' + $d + ')') `
                -Description $marker -Direction $d -Program $target -Action Block -Profile Any -Enabled True -Confirm:$false
            $created += $id
        }
    } catch {
        foreach ($id in $created) {
            try {
                NetSecurity\Remove-NetFirewallRule -Name $id -PolicyStore $store -Confirm:$false
            } catch { exit 26 }
        }
        if ($rules.Count -gt 0) { exit 26 }
        exit 25
    }
    if ($operation -eq 'block-outbound') { Check-Active $operationDirections 30 31 0 }
    Check-Active $directions 12 13 0
} catch { exit 25 }
'''


class _FirewallShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
    ]


def _firewall_bind(dll, name, restype, *argtypes):
    fn = getattr(dll, name)
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


def _firewall_system_directory():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_system_dir = _firewall_bind(
        kernel, "GetSystemDirectoryW", wintypes.UINT, wintypes.LPWSTR, wintypes.UINT,
    )
    buffer = ctypes.create_unicode_buffer(32768)
    length = get_system_dir(buffer, len(buffer))
    if length == 0 or length >= len(buffer):
        raise OSError("无法定位 Windows 系统目录。")
    return buffer.value


def validate_firewall_path(path, block: bool, *, python_mode=False) -> str:
    """Return a canonical local image path for use as an application filter."""
    if sys.platform != "win32":
        raise OSError("程序联网限制需要 Windows。")
    value = os.fspath(path).strip()
    drive, tail = os.path.splitdrive(value)
    if not re.fullmatch(r"[A-Za-z]:", drive) or not tail.startswith(("\\", "/")):
        raise ValueError("请使用本地 EXE 的完整路径。")
    if any(character in tail for character in ':*?"%|<>') or any(ord(c) < 32 for c in tail):
        raise ValueError("路径包含防火墙应用筛选器不支持的字符。")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    drive_type = _firewall_bind(kernel, "GetDriveTypeW", wintypes.UINT, wintypes.LPCWSTR)
    local_drive_types = (2, 3, 5, 6)  # Removable, fixed, optical or RAM disk.
    if drive_type(drive + "\\") not in local_drive_types:
        raise ValueError("请选择本地磁盘上的 EXE。")
    try:
        target = Path(value).resolve(strict=block)
    except (OSError, RuntimeError) as error:
        raise ValueError("无法定位此 EXE，请核对路径和读取权限。") from error

    normalized = str(target)
    root = target.drive + "\\"
    if not re.fullmatch(r"[A-Za-z]:\\", root):
        raise ValueError("请选择本地磁盘上的 EXE。")
    if len(normalized) > 32760 or "%" in normalized:
        raise ValueError("路径长度或路径字符不受防火墙应用筛选器支持。")
    if drive_type(root) not in local_drive_types:
        raise ValueError("请选择本地磁盘上的 EXE。")
    if target.suffix.casefold() != ".exe" or (block and not target.is_file()):
        raise ValueError("请选择独立程序的 EXE 文件。")

    name = target.name.casefold()
    windows_dir = Path(_firewall_system_directory()).parent
    is_system = os.path.normcase(str(windows_dir)) in (os.path.normcase(str(parent)) for parent in target.parents)
    if is_system:
        raise ValueError("所选路径位于 Windows 系统目录。为保护系统组件，此处不支持操作。")
    if python_mode:
        if not _PY_INSTANCE_NAME.fullmatch(name) or os.path.normcase(value) != os.path.normcase(normalized):
            raise ValueError("请选择实际运行的本地 Python 解释器完整路径。")
        return normalized
    if _PY_INSTANCE_NAME.fullmatch(name):
        raise ValueError("Python 可能被多个脚本共用。请用「Python 脚本联网」选择 .py 文件，核对运行实例。")
    if name in _FW_SHARED_NAMES or _FW_INTERPRETER.fullmatch(name):
        raise ValueError("该程序属于共享运行环境，不能直接按脚本限制联网。")
    return normalized


def _firewall_command(target, operation, *, python_mode=False, identities=()):
    if operation not in ("status", "block", "block-outbound", "remove"):
        raise ValueError("未知防火墙操作。")
    target_bytes = target.encode("utf-8")
    text = base64.b64encode(target_bytes).decode("ascii")
    identity = hashlib.sha256(os.path.normcase(target).encode("utf-8")).hexdigest()
    group = "PythonBlock" if python_mode else "AppBlock"
    instances = ",".join(f"{int(pid)}/{int(started)}" for pid, started in identities)
    if python_mode and operation.startswith("block") and not instances:
        raise ValueError("添加 Python 规则需要确认正在运行的脚本实例。")
    command = (
        f"$target = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{text}'))\n"
        f"$prefix = 'PopupControl-{group}-v1-{identity}'\n"
        f"$pythonMode = ${'true' if python_mode else 'false'}\n"
        f"$pythonIdentities = '{instances}'\n"
        f"$operation = '{operation}'\n"
        f"{_FW_SCRIPT}"
    )
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    if len(encoded) > 30000:
        raise ValueError("此路径过长，无法传给 Windows 防火墙。")
    return ["-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded]


def _firewall_powershell():
    system = Path(_firewall_system_directory())
    return str(system / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def _firewall_elevated(executable, arguments, hwnd):
    if popup_is_admin():
        # The desktop already requested consent. Preserve the in-app confirmation
        # and use the current token for this fixed system program.
        try:
            return subprocess.run(
                [executable, *arguments], cwd=_firewall_system_directory(),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=90, creationflags=subprocess.CREATE_NO_WINDOW,
            ).returncode
        except subprocess.TimeoutExpired as error:
            raise OSError("防火墙操作超时。请稍后检查该程序的联网限制状态。") from error
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    ole = ctypes.WinDLL("ole32")
    init_com = _firewall_bind(ole, "CoInitializeEx", ctypes.c_int32, ctypes.c_void_p, wintypes.DWORD)
    uninit_com = _firewall_bind(ole, "CoUninitialize", None)
    shell_execute = _firewall_bind(shell, "ShellExecuteExW", wintypes.BOOL, ctypes.POINTER(_FirewallShellExecuteInfo))
    wait = _firewall_bind(kernel, "WaitForSingleObject", wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
    process_result = _firewall_bind(kernel, "GetExitCodeProcess", wintypes.BOOL, wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    close = _firewall_bind(kernel, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)

    if init_com(None, 0x2 | 0x4) < 0:
        raise OSError("无法启动 Windows 管理员确认窗口。")
    try:
        info = _FirewallShellExecuteInfo()
        info.cbSize = ctypes.sizeof(info)
        info.fMask = 0x40 | 0x100  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
        info.hwnd = hwnd or None
        info.lpVerb = "runas"
        info.lpFile = executable
        info.lpParameters = subprocess.list2cmdline(arguments)
        info.lpDirectory = _firewall_system_directory()
        info.nShow = 0  # SW_HIDE, for PowerShell after administrator consent.
        if not shell_execute(ctypes.byref(info)):
            error = ctypes.get_last_error()
            if error == 1223:
                raise PermissionError("管理员确认已取消。")
            raise OSError(f"无法启动防火墙操作（Windows 错误 {error}）。")
        if not info.hProcess:
            raise OSError("无法读取防火墙操作结果，请检查程序的联网限制状态。")
        try:
            if wait(info.hProcess, 90_000) != 0:
                raise OSError("尚未取得防火墙操作结果。请稍后检查程序的联网限制状态。")
            code = wintypes.DWORD()
            if not process_result(info.hProcess, ctypes.byref(code)):
                raise OSError("无法读取防火墙操作结果，请检查程序的联网限制状态。")
            return code.value
        finally:
            close(info.hProcess)
    finally:
        uninit_com()


def request_firewall_change(path, block: bool, *, hwnd: int = 0, outbound_only: bool = False,
                            python_mode: bool = False, identities=()) -> str:
    """Request user-approved Windows elevation and modify only this tool's exact rules."""
    target = validate_firewall_path(path, block, python_mode=python_mode)
    if os.path.normcase(os.path.normpath(path)) != os.path.normcase(target):
        raise ValueError("实际程序路径发生变化，请重新选择并确认目标。")
    operation = "block" if block else "remove"
    if block and outbound_only:
        operation = "block-outbound"
    command = _firewall_command(target, operation, python_mode=python_mode, identities=identities)
    result = _firewall_elevated(_firewall_powershell(), command, hwnd)
    if result == 0:
        if not block:
            return "已移除此工具为该路径添加的联网限制。"
        if outbound_only:
            return "出站阻止规则已写入，并出现在当前防火墙策略中。"
        return "入站和出站阻止规则已写入，并出现在当前防火墙策略中。"
    if result in (12, 13, 30, 31):
        return _FW_MESSAGES[result]
    raise RuntimeError(_FW_MESSAGES.get(result, f"防火墙操作未完成（退出码 {result}）。"))


def firewall_status_code(path, *, python_mode=False, hwnd=0) -> int:
    target = validate_firewall_path(path, False, python_mode=python_mode)
    arguments = _firewall_command(target, "status", python_mode=python_mode)
    try:
        result = subprocess.run(
            [_firewall_powershell(), *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=40, creationflags=subprocess.CREATE_NO_WINDOW,
        ).returncode
    except subprocess.TimeoutExpired as error:
        raise OSError("防火墙状态查询超时。") from error
    if python_mode and hwnd and result == 25 and not popup_is_admin():
        # The elevated helper only reads firewall policy. It never starts the script.
        result = _firewall_elevated(_firewall_powershell(), arguments, hwnd)
    return result


def query_firewall_status(path, *, python_mode=False, hwnd=0) -> str:
    """Fetch this tool's rules from the local and currently active firewall stores."""
    result = firewall_status_code(path, python_mode=python_mode, hwnd=hwnd)
    if result in (21, 22, 23, 24, 27, 28, 29, 30, 31, 32, 33):
        return _FW_MESSAGES[result]
    raise RuntimeError(f"当前账户无法确认防火墙状态（退出码 {result}）。")
