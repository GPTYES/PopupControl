"""Local event sampling for the controller. No network connections or audio recording."""
import ctypes
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import socket
import threading
from audio_sessions import list_audio_processes
from receiver_maintenance import current_session
from tcp_connections import _tcp_table_rows, _TcpV4Row, _TcpV6Row
from daily_logs import DAILY_KINDS, daily_now, daily_directory, daily_day, _daily_checked_stream


def daily_tcp_counts():
    """Read each Windows TCP table once, retaining only per-PID counts."""
    library=ctypes.WinDLL("iphlpapi")
    table=library.GetExtendedTcpTable
    table.argtypes=(ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulong),ctypes.c_int,
                    ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong)
    table.restype=ctypes.c_ulong
    totals={}
    for family,rowtype in ((socket.AF_INET,_TcpV4Row),(socket.AF_INET6,_TcpV6Row)):
        for row in _tcp_table_rows(table,family,rowtype):
            if row.state!=5 or not row.pid or not row.remote_port:
                continue
            address=ipaddress.ip_address(bytes(row.remote_address))
            if family==socket.AF_INET6 and address.ipv4_mapped:
                address=address.ipv4_mapped
            if address.is_loopback or address.is_unspecified:
                continue
            counts=totals.setdefault(row.pid,[0,0])
            counts[0 if address.is_global else 1]+=1
    return totals


class DailySampler:
    def __init__(self,journal,api):
        self.log=journal
        self.api=api
        self.quit=threading.Event()
        self.modes={"联网日志":True,"出声日志":True}
        self.previous={k:{} for k in self.modes}
        self.last_day={}
        self.failed=set()
        self.threads=[]

    def start(self):
        for kind,delay in (("联网日志",3.0),("出声日志",1.25)):
            t=threading.Thread(target=self._poll,args=(kind,delay),daemon=True,name="Local "+kind)
            self.threads.append(t)
            t.start()

    def _poll(self,kind,delay):
        while not self.quit.is_set():
            if self.modes[kind]:
                try:
                    self.sample(kind)
                except Exception:
                    if kind not in self.failed:
                        self.failed.add(kind)
                        self.log.write(kind,"采样暂不可用")
            else:
                self.previous[kind]={}
                self.last_day.pop(kind,None)
            self.quit.wait(delay)

    def sample(self,kind):
        audio=kind=="出声日志"
        current={}
        if audio:
            results={pid:(peak,shared) for pid,peak,shared in list_audio_processes()}
        else:
            results=daily_tcp_counts()
        for pid,pair in results.items():
            if not current_session(pid):
                continue
            path,started=self.api.process(pid)
            program=os.path.basename(path or "")
            if audio:
                peak,shared=pair
                level="音量未知" if peak is None else ("检测到音量" if peak>=.002 else "活动会话")
                data={"播放状态":level,"共享会话":bool(shared)}
            else:
                public,local=pair
                data={"公网连接数":public,"非公网连接数":local}
            current[(pid,started)]=(program,data)
        if self.quit.is_set() or not self.modes[kind]:
            return
        today=daily_now()[:10]
        old=self.previous[kind]
        new_day=self.last_day.get(kind)!=today
        if kind in self.failed:
            self.failed.discard(kind)
            self.log.write(kind,"采样已恢复")
        if new_day:
            self.log.write(kind,"开始采样",应用数=len(current))
        for (pid,started),(name,details) in current.items():
            last=old.get((pid,started))
            if not new_day and last==(name,details):
                continue
            if audio:
                label="播放会话出现" if new_day or not last else "播放状态变化"
            else:
                label="检测到 TCP 连接" if new_day or not last else "TCP 连接数变化"
            self.log.write(kind,label,pid=pid,程序=name,**details)
        for key in old.keys()-current.keys():
            self.log.write(kind,"播放会话消失" if audio else "不再检测到 TCP 连接",
                           pid=key[0],程序=old[key][0])
        self.last_day[kind]=today
        self.previous[kind]=current

    def set_enabled(self,kind,value):
        self.modes[kind]=bool(value)
        self.log.write(kind,"恢复采样" if value else "暂停采样")

    def close(self):
        self.quit.set()


def daily_read_page(home,day,kind):
    if kind not in DAILY_KINDS:
        raise ValueError("日志类别无效。")
    folder=daily_directory(home)
    dates=sorted((p.name for p in folder.iterdir() if len(p.name)==10 and
                  p.name.replace("-","").isdigit() and p.name[4]==p.name[7]=="-"),reverse=True)
    today=daily_now()[:10]
    if today not in dates:
        dates.insert(0,today)
    if not day:
        day=today
    try:
        path=daily_day(folder,day)/(kind+".jsonl")
        with _daily_checked_stream(path,False) as stream:
            size=stream.seek(0,2)
            start=max(0,size-1024*1024)
            stream.seek(start)
            data=stream.read(1024*1024)
    except FileNotFoundError:
        return dates,day,[],False
    if start:
        data=data.partition(b"\n")[2]
    lines=data.splitlines()
    rows=[]
    for line in reversed(lines[-200:]):
        try:
            row=json.loads(line.decode("utf-8"))
        except (ValueError,RecursionError):
            continue
        if not isinstance(row,dict) or not all(isinstance(row.get(s),str) for s in ("time","source","event")):
            continue
        rows.append(row)
    return dates,day,rows,bool(start or len(lines)>200)
