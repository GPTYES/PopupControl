"""Per-day JSONL, shared by the desktop and the single-file Python 3.8 receiver."""
from datetime import datetime
from pathlib import Path
import ctypes
import json
import os
import queue
import stat
import sys
import threading
import time
import uuid


DAILY_KINDS=("运行日志","联网日志","出声日志","收件日志")


def daily_base():
    entry=sys.executable if getattr(sys,"frozen",False) else __file__
    return Path(entry).absolute().parent/"data"


def daily_regular(path, *, directory=False):
    info=path.lstat()
    check=stat.S_ISDIR if directory else stat.S_ISREG
    if (not check(info.st_mode) or getattr(info,"st_file_attributes",0)&0x400 or
            (not directory and info.st_nlink!=1)):
        raise OSError("不支持链接、重解析点或特殊文件。")
    return info


def daily_directory(home,create=True):
    home=Path(home)
    if (not home.is_absolute() or home.name!="data" or ".." in home.parts or
            (os.name=="nt" and (len(home.drive)!=2 or home.drive[1]!=":" or
             ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(home.anchor)) not in (2,3,6)))):
        raise OSError("日志目录必须位于本机磁盘。")
    for parent in reversed(home.parents):
        daily_regular(parent,directory=True)
    if create:
        home.mkdir(exist_ok=True)
    daily_regular(home,directory=True)
    return home


def daily_day(home,day,create=False):
    if len(day)!=10 or datetime.strptime(day,"%Y-%m-%d").date().isoformat()!=day:
        raise ValueError("无效日期。")
    folder=daily_directory(home,create)/day
    if create:
        folder.mkdir(exist_ok=True)
    daily_regular(folder,directory=True)
    return folder


def _daily_checked_stream(path,create):
    try:
        info=daily_regular(path)
    except FileNotFoundError:
        if not create:
            raise
        try:
            with path.open("xb"):
                pass
        except FileExistsError:
            pass
        info=daily_regular(path)
    stream=path.open("r+b" if create else "rb",buffering=0)
    try:
        opened=os.fstat(stream.fileno())
        if opened.st_nlink!=1 or not os.path.samestat(info,opened):
            raise OSError("日志文件已变化。")
        return stream
    except BaseException:
        stream.close()
        raise


def _daily_append(path,block):
    # Both applications may append to the same file. Hold a byte range beyond
    # normal contents while seeking and writing, released automatically on close.
    with _daily_checked_stream(path,True) as stream:
        if os.name=="nt":
            import msvcrt
            stream.seek(0x7fffffff)
            for attempt in range(30):
                try:
                    msvcrt.locking(stream.fileno(),msvcrt.LK_NBLCK,1)
                    break
                except OSError:
                    if attempt==29:
                        raise
                    time.sleep(.01)
        else:
            import fcntl
            fcntl.flock(stream,fcntl.LOCK_EX)
        end=stream.seek(0,2)
        if end:
            stream.seek(-1,2)
            if stream.read(1)!=b"\n":
                block=b"\n"+block
        view=memoryview(block)
        while view:
            count=stream.write(view)
            if not count:
                raise OSError("日志写入不完整。")
            view=view[count:]
        stream.flush()
        os.fsync(stream.fileno())


def daily_body_allowed(home):
    folder=daily_directory(home)
    setting=folder/"收件设置.json"
    try:
        with _daily_checked_stream(setting,False) as stream:
            settings=json.loads(stream.read(4096).decode("utf-8"))
        return isinstance(settings,dict) and settings.get("save_message_text") is True
    except FileNotFoundError:
        return True
    except (ValueError,RecursionError):
        return False


def daily_body_set(home,value):
    folder=daily_directory(home)
    setting=folder/"收件设置.json"
    if os.path.lexists(setting):
        daily_regular(setting)
    temp=folder/("inbox-"+uuid.uuid4().hex+".tmp")
    try:
        with temp.open("x",encoding="utf-8") as stream:
            json.dump({"save_message_text":bool(value)},stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp,setting)
    finally:
        temp.unlink(missing_ok=True)


def daily_now():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


class DailyJournal:
    """Only explicitly constructed fields enter the queue, never raw HTTP or errors."""
    def __init__(self,source,home=None):
        self.home=Path(home) if home is not None else daily_base()
        self.source=source
        self.items=queue.Queue(maxsize=4096)
        self.stopping=threading.Event()
        self.failed=0
        self.last_saved=""
        self.error=False
        self.writer=threading.Thread(target=self._run,name="Daily file writer",daemon=True)
        self.writer.start()

    def write(self,kind,event,**values):
        if self.stopping.is_set():
            return False
        if kind not in DAILY_KINDS:
            raise ValueError("未知日志类别。")
        record={"time":daily_now(),"source":self.source,"event":event,**values}
        try:
            self.items.put_nowait((kind,record))
            return True
        except queue.Full:
            self.failed+=1
            self.error=True
            return False

    def _run(self):
        while True:
            first=self.items.get()
            if first is None:
                return
            batch=[first]
            end=False
            while len(batch)<256:
                try:
                    more=self.items.get_nowait()
                except queue.Empty:
                    break
                if more is None:
                    end=True
                    break
                batch.append(more)
            grouped={}
            for kind,record in batch:
                grouped.setdefault((record["time"][:10],kind),[]).append(record)
            for (day,kind),records in grouped.items():
                try:
                    folder=daily_day(self.home,day,True)
                    # Recheck consent at write time, in case another instance disabled it.
                    if kind=="收件日志" and not daily_body_allowed(self.home):
                        for r in records:
                            r.pop("正文",None)
                    lines="".join(json.dumps(r,ensure_ascii=False,allow_nan=False,
                                             separators=(",",":"))+"\n" for r in records)
                    _daily_append(folder/(kind+".jsonl"),lines.encode("utf-8","replace"))
                    self.last_saved=records[-1]["time"]
                    self.error=False
                except (OSError,ValueError,TypeError,OverflowError):
                    self.failed+=len(records)
                    self.error=True
            if end or (self.stopping.is_set() and self.items.empty()):
                return

    def close(self):
        if not self.stopping.is_set():
            self.stopping.set()
            try:
                self.items.put_nowait(None)
            except queue.Full:
                pass
        self.writer.join(1.5)
        return not self.writer.is_alive() and not self.failed
