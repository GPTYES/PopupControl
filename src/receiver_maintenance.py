"""Reversible source release for an administrator's own, reviewed receiver project."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from privacy_review import ReviewError, review_read
from daily_logs import daily_base


RECEIVER_SHA256 = "6499e6e9871559f90c5a3629b853e5d6db51020cefb6bdc8ad53520ba7dfd9be"
PAUSED_RECEIVER = ('"""班级助手接收端 · 维护人员已暂停此入口。"""\n'
                   'if __name__ == "__main__":\n'
                   '    raise SystemExit("接收端已由维护人员暂停。未读取配置或连接网络。")\n').encode("utf-8")
PRIVACY_EDITION = Path(__file__).with_name("receiver_privacy_edition.py").read_bytes()
OLD_QUIET_SHA256 = "9a638cf901b99da37d6d783eddd9807a59758668022f1a48187036aea58922f2"
OLD_DUAL_SHA256 = "62c9977c7d2422de5a71a60bbfbda74084445be782786abe36a5e3342985bc05"
RELEASE_NAMES = {"original":"原版","paused":"暂停运行","quiet":"双模式 · 每日日志",
                 "legacy":"旧版静默收件","dual":"旧版双模式","moved":"需更新日志位置","unknown":"未核实版本"}
_DATA_LINE=b'INBOX_LOG_DIRECTORY = ""\n'


def deployed_edition(home=None):
    if PRIVACY_EDITION.count(_DATA_LINE)!=1:
        raise ReviewError("未找到日志目录设置。")
    target=daily_base() if home is None else Path(home)
    literal=json.dumps(str(target),ensure_ascii=False).encode("utf-8")
    return PRIVACY_EDITION.replace(_DATA_LINE,b"INBOX_LOG_DIRECTORY = "+literal+b"\n")


def receiver_version(raw):
    if raw == PAUSED_RECEIVER:
        return "paused"
    if raw == deployed_edition():
        return "quiet"
    if raw==PRIVACY_EDITION:
        return "moved"
    before,_,after=PRIVACY_EDITION.partition(_DATA_LINE)
    prefix=before+b"INBOX_LOG_DIRECTORY = "
    if raw.startswith(prefix) and raw.endswith(b"\n"+after):
        try:
            encoded=raw[len(prefix):-(1+len(after))]
            folder=json.loads(encoded.decode("utf-8"))
            if isinstance(folder,str) and len(folder)<=32767 and raw==deployed_edition(folder):
                return "moved"
        except (ValueError,RecursionError,TypeError):
            pass
    digest = hashlib.sha256(raw).hexdigest()
    if digest==OLD_QUIET_SHA256:
        return "legacy"
    if digest==OLD_DUAL_SHA256:
        return "dual"
    if digest==RECEIVER_SHA256:
        return "original"
    return "unknown"


def local_receiver(path):
    p = Path(path)
    if not p.is_absolute() or p.name.lower()!="receiver.py" or not p.drive.endswith(":"):
        raise ReviewError("只支持本地项目的 receiver.py。")
    drive = ctypes.WinDLL("kernel32").GetDriveTypeW
    drive.argtypes = (wintypes.LPCWSTR,)
    drive.restype = wintypes.UINT
    if drive(p.anchor) != 3:
        raise ReviewError("请选择本机固定磁盘上的项目。")
    for item in [p,*p.parents]:
        meta = item.lstat()
        if meta.st_file_attributes & 0x400:
            raise ReviewError("不支持符号链接、联接点或重解析路径。")
    if not p.is_file() or p.stat().st_nlink!=1 or p.resolve(strict=True)!=p:
        raise ReviewError("只能检查常规单链接文件。")
    return p


def receiver_backup(p):
    return p.with_name("receiver.py.original-"+RECEIVER_SHA256[:12]+".bak")


def checked_release(path):
    p = local_receiver(path)
    raw = review_read(p,1048576)
    return p,raw,receiver_version(raw)


def exclusive_review_write(path, data):
    with Path(path).open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def change_release(path, expected, choice):
    """No edits unless the bytes match the known release selected in the UI."""
    target, old, version = checked_release(path)
    if version=="unknown" or version!=expected or choice==version:
        raise ReviewError("文件不是所选的已核实版本，未修改。请重新核对。")
    if choice not in {"quiet","paused","original"}:
        raise ReviewError("未选择有效版本。")
    backup = receiver_backup(target)
    if version=="original" and not os.path.lexists(backup):
        exclusive_review_write(backup, old)
    original = review_read(backup,1048576)
    if receiver_version(original)!="original" or backup.stat().st_nlink!=1:
        raise ReviewError("备份缺失或内容不符，未替换入口。")
    wanted = {"original":original,"paused":PAUSED_RECEIVER,"quiet":deployed_edition()}[choice]
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".receiver-release-", suffix=".tmp",
                                     delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(wanted)
            f.flush()
            os.fsync(f.fileno())
        except Exception:
            f.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        if checked_release(target)[1]!=old or review_read(temp,1048576)!=wanted:
            raise ReviewError("保存时文件发生变化，已取消。")
        os.replace(temp,target)
        if checked_release(target)[1]!=wanted:
            raise ReviewError("无法核实写入结果，请重新核对。")
    finally:
        temp.unlink(missing_ok=True)
    return choice


def current_session(pid):
    lookup = ctypes.WinDLL("kernel32").ProcessIdToSessionId
    lookup.argtypes = (wintypes.DWORD,ctypes.POINTER(wintypes.DWORD))
    lookup.restype = wintypes.BOOL
    here, there = wintypes.DWORD(), wintypes.DWORD()
    return (pid!=os.getpid() and lookup(os.getpid(),ctypes.byref(here)) and
            lookup(pid,ctypes.byref(there)) and here.value!=0 and here.value==there.value)
