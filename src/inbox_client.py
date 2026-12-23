"""受维护的文字收件端。每次启动都离线，只有手动操作才允许单次读取。兼容 Python 3.8。"""
import ctypes
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import stat
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
import urllib.parse
from daily_logs import DailyJournal, daily_body_allowed, daily_body_set, daily_directory


HERE = Path(sys.executable if getattr(sys, "frozen", False) else __file__).absolute().parent
INBOX_LOG_DIRECTORY = ""
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
LIMIT = 256 * 1024
IDLE_MS = 60000
DEADLINE = 12


class InboxError(ValueError):
    pass


def checked_server(value, *, preview_lan=False):
    if not value or len(value)>512 or not value.isascii() or any(
            ord(c)<=32 or ord(c)==127 or c in "\\@?#%" for c in value):
        raise InboxError("服务器地址无效。请让维护者检查本机配置。")
    try:
        url = urllib.parse.urlsplit(value.rstrip("/"))
        port = url.port
        host = url.hostname
    except ValueError:
        raise InboxError("服务器地址或端口无效。") from None
    if (not host or port==0 or url.netloc.endswith(":") or
            not re.fullmatch(r"[a-zA-Z0-9./_~-]*",url.path)
            or any(seg in (".","..") for seg in url.path.split("/"))):
        raise InboxError("服务器地址格式不受支持。")
    if url.scheme=="http":
        # No host lookup for plaintext. Private IP alone never grants permission to send.
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            raise InboxError("明文收件只允许填写私有内网 IPv4 地址。") from None
        if (not preview_lan or host!=str(ip) or not any(ip in net for net in PRIVATE)
                or url.netloc!=host+(":"+str(port) if port else "")):
            raise InboxError("不允许使用这个 HTTP 地址。请核实内网地址或改用 HTTPS。")
    elif url.scheme=="https":
        if ":" in host:
            ipaddress.IPv6Address(host)
            expected="["+host+"]"
        else:
            if not re.fullmatch(r"[a-z0-9._-]+",host):
                raise InboxError("HTTPS 主机名无效。")
            expected=host
        if url.netloc.lower()!=expected+(":"+str(port) if port else ""):
            raise InboxError("HTTPS 地址含有不支持的内容。")
    else:
        raise InboxError("仅允许 HTTPS 或经本次确认的内网 HTTP。")
    return url


def local_settings(*, preview_lan=False):
    path = HERE / "config.txt"
    if os.name=="nt":
        drive = ctypes.WinDLL("kernel32").GetDriveTypeW
        drive.argtypes=(ctypes.c_wchar_p,)
        drive.restype=ctypes.c_uint
        if not re.fullmatch("[A-Za-z]:",path.drive) or drive(path.anchor)!=3:
            raise InboxError("配置须保存在本机固定磁盘。")
        for part in (*reversed(path.parents),path):
            if getattr(part.lstat(),"st_file_attributes",0) & 0x400:
                raise InboxError("配置路径含链接或重解析点，未读取。")
    if not stat.S_ISREG(path.lstat().st_mode) or path.is_symlink():
        raise InboxError("请选择本地普通配置文件。")
    with path.open("rb") as stream:
        raw=stream.read(16385)
    if len(raw)>16384:
        raise InboxError("本机配置过大，未读取。")
    cfg={}
    for line in raw.decode("utf-8-sig").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        k,v=(s.strip() for s in line.split("=",1))
        if k in ("server","class","key"):
            if k in cfg or not v or len(v)>512 or any(ord(c)<32 for c in v):
                raise InboxError("请检查配置中的重复项、空项或过长内容。")
            cfg[k]=v
    if len(cfg)!=3:
        raise InboxError("缺少服务器、班级标识或访问密钥。请由维护者检查 config.txt。")
    return checked_server(cfg["server"],preview_lan=preview_lan),cfg


def collect_text(data):
    if not isinstance(data,dict) or not isinstance(data.get("messages"),list):
        raise InboxError("没有识别到收件列表。请核对服务版本。")
    entries=[]
    for msg in data["messages"][:200]:
        if not isinstance(msg,dict) or msg.get("kind","call") not in ("call","prep"):
            continue
        text=msg.get("text")
        if isinstance(text,str):
            text=re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069\ud800-\udfff]","",text)
            if text.strip():
                entries.append(text.strip()[:3000])
    return entries


class OneRead:
    """One direct connection, no environment proxies, redirects, cookies or retries."""
    def __init__(self):
        self.stopped=threading.Event()
        self.finished=queue.SimpleQueue()
        self.sock=None
        self.deadline=time.monotonic()+DEADLINE
        self.thread=None
        self.received_bytes=0

    def stop(self):
        self.stopped.set()
        sock=self.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def check(self):
        if self.stopped.is_set() or time.monotonic()>=self.deadline:
            raise InboxError("本次收件已停止或超时。")

    def read(self,server,cfg,approved_lan=None):
        self.check()
        allow=(approved_lan is not None and approved_lan==server.geturl())
        if checked_server(cfg["server"],preview_lan=allow)!=server:
            raise InboxError("配置已变化，请重新选择静默收文字。")
        if server.scheme=="https":
            conn=http.client.HTTPSConnection(server.hostname,server.port,
                       timeout=6,context=ssl.create_default_context())
        else:
            conn=http.client.HTTPConnection(server.hostname,server.port,timeout=6)
        try:
            self.check()
            conn.connect()
            self.sock=conn.sock
            self.check()
            query=urllib.parse.urlencode({"class":cfg["class"],"key":cfg["key"]})
            path=server.path+"/api/poll?"+query
            conn.auto_open=False
            conn.request("GET",path,headers={"Accept":"application/json",
                         "Accept-Encoding":"identity","Connection":"close","Cache-Control":"no-store"})
            self.check()
            with conn.getresponse() as r:
                if 300<=r.status<400:
                    raise InboxError("服务器要求跳转，已拒绝转发收件凭证。")
                if r.status!=200:
                    raise InboxError("服务未接受本次读取。请由维护者核对收件权限。")
                mime=r.getheader("Content-Type","").split(";",1)[0].strip().lower()
                if (mime not in ("application/json","text/json") or r.getheader("Content-Disposition")
                        or r.getheader("Content-Encoding","identity").lower()!="identity"):
                    raise InboxError("响应并非普通 JSON 消息，已停止读取。")
                length=r.getheader("Content-Length")
                if length is not None and (not re.fullmatch(r"[0-9]{1,8}",length) or int(length)>LIMIT):
                    raise InboxError("响应过大或长度异常，已停止读取。")
                raw=bytearray()
                while len(raw)<=LIMIT:
                    self.check()
                    chunk=r.read1(min(16384,LIMIT+1-len(raw)))
                    if not chunk:
                        break
                    raw.extend(chunk)
                    self.received_bytes=len(raw)
                if len(raw)>LIMIT or (length is not None and len(raw)!=int(length)):
                    raise InboxError("消息不完整或超过 256 KiB，已丢弃。")
                self.check()
                return collect_text(json.loads(raw.decode("utf-8-sig")))
        finally:
            self.sock=None
            conn.close()

    def start(self,server,cfg,approved_lan):
        def run():
            try:
                result=(self.read(server,cfg,approved_lan),"")
            except ssl.SSLError:
                result=(None,"HTTPS 验证失败，未改用明文连接。")
            except InboxError as exc:
                result=(None,str(exc))
            except Exception:
                result=(None,"未收到有效文字，请核对网络和服务状态。")
            self.finished.put(result)
        if self.thread is not None:
            raise RuntimeError("同一次收件不能重试。")
        self.thread=threading.Thread(target=run,daemon=True)
        self.thread.start()


INK="#142F46"
TEAL="#007C70"
SUB="#45647C"
BG="#F0F5F8"
LINE="#D7E4EB"
FONT="Microsoft YaHei UI"


class SoftButton(tk.Canvas):
    def __init__(self,parent,title,action,*,wide=False,width=117,primary=False):
        super().__init__(parent,width=width,height=56 if wide else 36,bg=parent["background"],
                         bd=0,highlightthickness=0,takefocus=1)
        self.title,self.action,self.wide=title,action,wide
        self.selected=self.hover=self.focused=False
        self.enabled=True
        self.primary=primary
        self.bind("<Configure>",self.paint)
        self.bind("<Enter>",lambda _:self.change("hover",True))
        self.bind("<Leave>",lambda _:self.change("hover",False))
        self.bind("<FocusIn>",lambda _:self.change("focused",True))
        self.bind("<FocusOut>",lambda _:self.change("focused",False))
        for event in ("<Return>","<space>","<ButtonRelease-1>"):
            self.bind(event,self.invoke)
        self.configure(cursor="hand2")

    def change(self,attr,value):
        setattr(self,attr,value)
        if attr=="enabled":
            self.configure(cursor="hand2" if value else "arrow",takefocus=int(value))
        self.paint()

    def invoke(self,event=None):
        if event is not None and event.type==tk.EventType.ButtonRelease:
            if not (0<=event.x<self.winfo_width() and 0<=event.y<self.winfo_height()):
                return
        if self.enabled:
            self.action()
        return "break"

    def paint(self,_=None):
        w,h=self.winfo_width(),self.winfo_height()
        if w<8 or h<8:
            return
        self.delete("all")
        fill,edge,fg="#FFFFFF",LINE,SUB
        if self.selected or self.hover:
            fill,edge,fg="#E3F6F1",TEAL,TEAL
        if self.primary:
            fill=edge="#006859" if self.hover else TEAL
            fg="#FFFFFF"
        if not self.enabled:
            fill,edge,fg="#E7EEF2","#E0E9ED","#6A8294"
        elif self.focused:
            edge="#1261AA"
        r=12
        x,y=w-2,h-2
        self.create_polygon(2,r,2,2,r,2,x-r,2,x,2,x,r,x,y-r,x,y,x-r,y,r,y,2,y,2,y-r,
             smooth=True,splinesteps=16,fill=fill,outline=edge,width=2 if self.focused or self.selected else 1)
        if self.wide:
            self.create_oval(19,h/2-8,35,h/2+8,outline=fg,width=2)
            if self.selected:
                self.create_oval(23,h/2-4,31,h/2+4,fill=fg,outline=fg)
            self.create_text(48,h/2,text=self.title,font=(FONT,-16,"bold"),fill=fg,anchor="w")
        else:
            self.create_text(w/2,h/2,text=self.title,font=(FONT,-14,"bold"),fill=fg)


class Inbox:
    def __init__(self,root):
        self.root=root
        self.transfer=None
        self.expiry=None
        self.preview=None
        self.reason=""
        self.mode="offline"
        self.log=DailyJournal("文字收件箱",Path(INBOX_LOG_DIRECTORY) if INBOX_LOG_DIRECTORY else HERE/"data")
        self.log.write("运行日志","收件箱启动",模式="完全离线")
        self.secret=""
        self.channel=""
        self.log_hint=tk.StringVar(root,value="仅存本机  ·  清空显示不会删除日志")
        try:
            store_text=daily_body_allowed(self.log.home)
        except OSError:
            store_text=False
            self.log_hint.set("日志目录不可用，已暂停正文保存")
        self.store_text=tk.BooleanVar(root,value=store_text)
        self.allow_http=tk.BooleanVar(master=root,value=False)
        root.title("班级助手接收端 · 隐私维护版")
        root.configure(bg=BG)
        root.geometry("754x627")
        root.minsize(654,575)
        root.protocol("WM_DELETE_WINDOW",self.close)
        root.bind("<Escape>",lambda _:self.offline())
        header=tk.Frame(root,bg="white",padx=22,pady=15)
        header.pack(fill="x")
        symbol=tk.Canvas(header,width=35,height=36,bg="white",highlightthickness=0)
        symbol.pack(side="left",padx=(0,10))
        symbol.create_polygon(17,1,32,7,31,22,26,29,17,35,8,29,3,22,2,7,fill=TEAL)
        symbol.create_line(10,17,15,22,24,12,fill="white",width=2.6,joinstyle="round")
        tk.Label(header,text="文字收件箱",bg="white",fg=INK,font=(FONT,-21,"bold")).pack(side="left")
        self.badge=tk.Label(header,bg="#E4F6F1",fg=TEAL,padx=13,pady=5,font=(FONT,-14,"bold"))
        self.badge.pack(side="right")
        shell=tk.Frame(root,bg=BG,padx=20,pady=14)
        shell.pack(fill="both",expand=True)
        modes=tk.Frame(shell,bg=BG)
        modes.pack(fill="x")
        modes.columnconfigure((0,1),weight=1,uniform="mode")
        self.off=SoftButton(modes,"完全离线",self.offline,wide=True)
        self.off.grid(row=0,column=0,sticky="ew",padx=(0,5))
        self.quiet=SoftButton(modes,"静默收文字",self.prepare,wide=True)
        self.quiet.grid(row=0,column=1,sticky="ew",padx=(5,0))
        details=tk.Frame(shell,bg="white",padx=17,pady=12,highlightbackground=LINE,highlightthickness=1)
        details.pack(fill="x",pady=(10,10))
        self.heading=tk.Label(details,bg="white",fg=INK,font=(FONT,-15,"bold"),anchor="w")
        self.heading.pack(fill="x")
        self.note=tk.Label(details,bg="white",fg=SUB,font=(FONT,-14),justify="left",wraplength=560,
                           height=2,anchor="w")
        self.note.pack(fill="x",pady=(3,4))
        bottom=tk.Frame(details,bg="white")
        bottom.pack(fill="x")
        self.fetch=SoftButton(bottom,"收取一次",self.receive,primary=True,width=118)
        self.fetch.pack(side="right")
        self.tip=tk.Label(bottom,text="",bg="white",font=(FONT,-13),justify="left",fg=SUB,anchor="w")
        self.consent=tk.Checkbutton(bottom,text="我确认该内网地址可信，允许本次明文发送标识和密钥",
                    variable=self.allow_http,command=self.refresh_consent,bg="white",fg="#904311",
                    activebackground="white",activeforeground="#71310E",font=(FONT,-13),cursor="hand2")
        self.line=tk.Label(shell,bg=BG,fg=SUB,font=(FONT,-13),
                    text="只显示文字，不执行远程指令，不截屏、不播报、不发回执或日志。")
        self.line.pack(side="bottom",anchor="w",pady=(10,0))
        prefs=tk.Frame(shell,bg=BG)
        prefs.pack(side="bottom",fill="x",pady=(6,0))
        tk.Checkbutton(prefs,text="明文保存收件正文",variable=self.store_text,command=self.change_storage,
                       bg=BG,activebackground=BG,fg=INK,font=(FONT,-14),cursor="hand2").pack(side="left")
        SoftButton(prefs,"打开日志目录",self.open_logs,width=120).pack(side="right")
        tk.Label(prefs,textvariable=self.log_hint,bg=BG,fg=SUB,font=(FONT,-13),anchor="w",width=1).pack(
            side="left",padx=9,fill="x",expand=True)
        box=tk.Frame(shell,bg="white",highlightbackground=LINE,highlightthickness=1,padx=17,pady=11)
        box.pack(fill="both",expand=True)
        row=tk.Frame(box,bg="white")
        row.pack(fill="x")
        self.summary=tk.Label(row,text="本次会话  ·  暂无文字",bg="white",fg=INK,font=(FONT,-15,"bold"))
        self.summary.pack(side="left")
        self.clear_btn=SoftButton(row,"清空文字",self.clear,width=97)
        self.clear_btn.pack(side="right")
        tk.Frame(box,bg=LINE,height=1).pack(fill="x",pady=(7,10))
        bar=ttk.Scrollbar(box,orient="vertical")
        self.messages=tk.Text(box,font=(FONT,-15),bg="white",fg=INK,wrap="char",relief="flat",bd=0,
                       highlightthickness=0,height=3,spacing1=3,spacing3=3,yscrollcommand=bar.set,
                       state="disabled",exportselection=False)
        bar.configure(command=self.messages.yview)
        bar.pack(side="right",fill="y")
        self.messages.pack(side="left",fill="both",expand=True)
        self.clear()
        self.offline()
        self.report_timer=root.after(1000,self.report_log)

    def report_log(self):
        if self.log.failed:
            self.log_hint.set("有 "+str(self.log.failed)+" 条未保存，请检查目录权限")
        self.report_timer=self.root.after(1000,self.report_log)

    def change_storage(self):
        value=self.store_text.get()
        try:
            daily_body_set(self.log.home,value)
        except OSError:
            self.store_text.set(False)
            self.log_hint.set("设置未存盘，本次不保存正文")
            return
        self.log_hint.set("仅存本机  ·  清空显示不会删除日志" if value else "后续只记条数和结果，旧日志保留")
        self.log.write("运行日志","收件正文设置",保存正文=value)

    def open_logs(self):
        try:
            os.startfile(str(daily_directory(self.log.home)))
        except OSError:
            self.log_hint.set("无法打开日志目录，请检查权限")

    def clear(self):
        self.show_rows(None)

    def show_rows(self,rows):
        self.messages.configure(state="normal")
        self.messages.delete("1.0","end")
        if rows is None:
            self.summary.configure(text="本次会话  ·  暂无文字")
            self.messages.configure(fg=SUB)
            self.messages.insert("1.0","收到的文字会显示在这里。勾选下方选项时，正文会写入本机收件日志。")
        else:
            self.summary.configure(text="最近一次  ·  "+time.strftime("%H:%M:%S")+"  ·  "+str(len(rows))+" 条")
            self.messages.configure(fg=INK)
            self.messages.insert("1.0","\n\n".join(rows) or "本次没有可显示的文字。")
        self.messages.configure(state="disabled")
        self.messages.yview_moveto(0)

    def cancel_expiry(self):
        if self.expiry is not None:
            self.root.after_cancel(self.expiry)
            self.expiry=None

    def set_mode(self,mode,badge,title,note,tip="",warn=False):
        self.mode=mode
        self.off.change("selected",mode=="offline")
        self.quiet.change("selected",mode!="offline")
        self.quiet.change("enabled",mode not in ("reading","stopping"))
        self.badge.configure(text=badge,fg="#984511" if warn else TEAL,
                             bg="#FFF1D9" if warn else "#E4F6F1")
        self.heading.configure(text=title,wraplength=555,justify="left")
        self.note.configure(text=note,fg="#8F4413" if warn else SUB)
        self.consent.pack_forget()
        self.tip.pack_forget()
        self.allow_http.set(False)
        if mode=="lan":
            self.consent.pack(side="left")
        else:
            self.tip.configure(text=tip)
            self.tip.pack(side="left")
        self.refresh_consent()

    def refresh_consent(self):
        self.fetch.change("enabled",self.mode=="ready" or (self.mode=="lan" and self.allow_http.get()))

    def offline(self,note=""):
        self.cancel_expiry()
        self.preview=None
        if self.transfer:
            self.reason=note or "已取消本次收件。已经发出的请求无法撤回。"
            self.transfer.stop()
            self.set_mode("stopping","正在停止","正在关闭本次连接","关闭完成后会自动恢复完全离线。")
            return
        if self.mode!="offline":
            self.log.write("运行日志","回到完全离线")
        self.set_mode("offline","已离线","本收件箱已停止上传和下载",
                 note or "此接收端不会主动联网。需要看文字时，选择「静默收文字」，核对地址后再收取一次。",
                 "每次启动默认离线，收取完成或失败后自动回到这里。")

    def prepare(self):
        if self.transfer:
            return
        self.cancel_expiry()
        self.preview=None
        try:
            server,cfg=local_settings(preview_lan=True)
            if len(server.netloc)>56:
                raise InboxError("目标主机名过长，无法完整显示。请由维护者核对。")
        except InboxError as exc:
            self.log.write("收件日志","本地配置核对失败",请求已开始=False)
            self.offline(str(exc))
            return
        except (ValueError,OSError,KeyError):
            self.log.write("收件日志","本地配置不可用",请求已开始=False)
            self.offline("未能读取本地 config.txt。请检查同目录配置，未发出网络请求。")
            return
        self.preview=(server,cfg)
        self.log.write("运行日志","准备静默收文字",协议=server.scheme.upper())
        if server.scheme=="http":
            self.set_mode("lan","待确认 · 尚未联网","内网 HTTP   "+server.netloc,
                   "HTTP 不加密。能看到流量的人可能读到班级标识、密钥和消息。\n请核对上方地址，只在可信且已获授权的内网使用。",
                   warn=True)
        else:
            self.set_mode("ready","待收取 · 尚未联网","HTTPS   "+server.netloc,
                   "只发送一次带班级标识和访问密钥的请求。服务器可能记录请求。\n不下载附件、声音或更新。",
                   "一分钟内未操作会自动回到离线。")
        self.expiry=self.root.after(IDLE_MS,lambda:self.offline("等待收件已超时，未发出网络请求。"))

    def receive(self):
        if self.transfer or self.mode not in ("ready","lan") or not self.preview:
            return
        server,cfg=self.preview
        if server.scheme=="http" and (self.mode!="lan" or not self.allow_http.get()):
            return
        permit=server.geturl() if self.mode=="lan" else None
        try:
            if local_settings(preview_lan=True)!=self.preview:
                self.log.write("收件日志","配置已变化",请求已开始=False)
                self.offline("配置已更改。请重新选择静默收文字并核对地址。")
                return
        except (OSError,KeyError,ValueError):
            self.log.write("收件日志","配置复核失败",请求已开始=False)
            self.offline("无法再次核对配置。没有发出请求。")
            return
        self.cancel_expiry()
        self.preview=None
        self.reason=""
        self.set_mode("reading","收取中","正在请求   "+server.netloc,
                      "只读取本次消息。点「完全离线」可以停止等待，已经发出的请求无法撤回。")
        self.transfer=OneRead()
        self.channel=server.scheme.upper()
        self.secret=cfg["key"]
        self.log.write("联网日志","发起单次取件",协议=self.channel)
        try:
            self.transfer.start(server,cfg,permit)
        except Exception:
            self.log.write("收件日志","未能启动读取",数量=0)
            self.secret=""
            self.transfer=None
            self.offline("未能开始读取。")
            return
        self.root.after(60,self.poll)

    def poll(self):
        if not self.transfer:
            return
        if time.monotonic()>=self.transfer.deadline and not self.transfer.stopped.is_set():
            self.offline("等待响应超时，本次收件已停止。")
        try:
            rows,error=self.transfer.finished.get_nowait()
        except queue.Empty:
            self.root.after(60,self.poll)
            return
        count=self.transfer.received_bytes
        self.transfer=None
        secret,self.secret=self.secret,""
        if self.reason or error:
            result="已取消或超时" if self.reason else "收件失败"
            self.log.write("联网日志",result,协议=self.channel,已读响应字节=count)
            self.log.write("收件日志",result,数量=0)
            self.offline((self.reason or error)+" 上次显示的文字没有更新。")
        else:
            self.show_rows(rows)
            self.log.write("联网日志","取件连接已关闭",协议=self.channel,已读响应字节=count)
            fields={"数量":len(rows)}
            if self.store_text.get():
                safe_rows=list(rows)
                for token in sorted({secret,urllib.parse.quote_plus(secret),urllib.parse.quote(secret,safe="")},key=len,reverse=True):
                    if token:
                        safe_rows=[s.replace(token,"[已隐藏密钥]") for s in safe_rows]
                fields["正文"]=safe_rows
            self.log.write("收件日志","收件成功",**fields)
            self.offline("本次读取结束，收到 "+str(len(rows))+" 条文字。连接已关闭，后续不会自动刷新。")

    def close(self):
        self.cancel_expiry()
        if self.transfer:
            self.transfer.stop()
            self.log.write("收件日志","退出时停止等待",数量=0)
            self.log.write("联网日志","退出时取消取件",协议=self.channel)
        self.preview=None
        self.secret=""
        self.root.after_cancel(self.report_timer)
        self.log.write("运行日志","收件箱退出")
        self.log.close()
        self.root.destroy()


def main():
    root=tk.Tk()
    Inbox(root)
    root.mainloop()


if __name__=="__main__":
    main()
