"""Exercise message parsing and real HTTP framing using memory-only mock sockets."""
import ast
from contextlib import ExitStack
from pathlib import Path
import io
import http.client
import json
import os
import runpy
import socket
import ssl
import sys
import tempfile
import threading
import time
import tkinter as tk
from unittest.mock import patch
from PIL import ImageGrab

work=Path(__file__).resolve().parents[1]/"src"
source=work/"receiver_privacy_edition.py"
ast.parse(source.read_bytes(),feature_version=(3,8))
if len(sys.argv)>1:
    from PyInstaller.archive.readers import CArchiveReader
    import marshal
    ns={"__name__":"test_dual_client","__file__":str(work/"PopupControl.pyw")}
    exec(marshal.loads(CArchiveReader(sys.argv[1]).extract("PopupControl")),ns)
    assert ns["PRIVACY_EDITION"]==source.read_bytes()
    print("Signed package contains the tested text client.")
box=runpy.run_path(str(source))["Inbox"]
scope=box.prepare.__globals__
local_settings=scope["local_settings"]
server=scope["checked_server"]
limit=scope["LIMIT"]

for addr in ["http://192.168.18.24:9000","http://10.0.0.1","http://172.16.0.1","http://172.31.255.1"]:
    assert server(addr,preview_lan=True).scheme=="http"
    try: server(addr)
    except ValueError: pass
    else: raise AssertionError("Missing HTTP opt-in")
for addr in ["http://127.0.0.1","http://example.invalid","http://192.168.1.10.test.invalid",
             "http://8.8.8.8","http://172.32.0.1","http://169.254.169.254","http://[::1]",
             "http://0x0a000001","http://012.0.0.1","http://10.0.0.1:0","http://10.1.2.3@other.invalid",
             "http://10.0.0.1?url=1","https://example.invalid?key=x","https://user:pw@example.invalid",
             "http://10.1.2.3/#fragment","http://10.1.2.3\\abc","file:///tmp/input",
             "http://10.1.2.3/../a","https://bad.example.invalid:65536","https://example.invalid\r/"]:
    try: server(addr,preview_lan=True)
    except ValueError: pass
    else: raise AssertionError(addr)
assert server("https://trusted.example.invalid:443/notes").port==443
print("Per-request plaintext gate, private IPv4, prohibited destinations and URL validation passed.")

payload={"messages":[{"kind":"call","text":"第一条示例文字","voice":True,"popup":True},
           {"kind":"prep","text":"第二条示例文字"},{"kind":"image","text":"image"},
           {"kind":"file","text":"file"},{"kind":"uninstall","text":"uninstall"},
           {"kind":"timer","text":"timer"},{"kind":"standby","text":"standby"}],
         "shot":True,"update":True}
wire=json.dumps(payload).encode()
def frame(body=wire,status=b"200 OK",extra=b"",mime=b"application/json",length=None):
    if length is None: length=len(body)
    return (b"HTTP/1.1 "+status+b"\r\nContent-Type: "+mime+b"\r\n"+extra+b"Content-Length: "+
            str(length).encode()+b"\r\nConnection: close\r\n\r\n"+body)

sends=[]
opened=[]
responses=[]
clients=[]
block=threading.Event()
started=threading.Event()
stalled=False
tls_error=False
class DemoSocket:
    def __init__(self):
        self.closed=False
    def sendall(self,s):
        sends.append(s)
    def makefile(self,*args,**kwargs):
        if stalled:
            started.set()
            block.wait(3)
        return io.BytesIO(responses.pop(0))
    def close(self):
        self.closed=True
    def shutdown(self,flag):
        block.set()

def dial(conn):
    opened.append((conn.host,conn.port))
    if isinstance(conn,http.client.HTTPSConnection):
        assert conn._context.check_hostname and conn._context.verify_mode==ssl.CERT_REQUIRED
        if tls_error:
            raise ssl.SSLError("test certificate failure")
    conn.sock=DemoSocket()
    clients.append(conn.sock)

with tempfile.TemporaryDirectory(dir=work) as tmp, ExitStack() as stack:
    test=Path(tmp)
    stack.enter_context(patch.dict(scope,{"HERE":test}))
    stack.enter_context(patch.object(socket,"getaddrinfo",side_effect=AssertionError("Unexpected DNS")))
    stack.enter_context(patch.object(socket,"create_connection",side_effect=AssertionError("Unexpected connection")))
    stack.enter_context(patch.object(http.client.HTTPConnection,"connect",dial))
    stack.enter_context(patch.object(http.client.HTTPSConnection,"connect",dial))
    def config(url):
        (test/"config.txt").write_text("server="+url+"\nclass=sample\nkey=ephemeral-test\n",encoding="utf8")
    lan="http://192.168.18.24:9000"
    trusted="https://example.invalid/notes"
    config(lan)
    addr,cfg=local_settings(preview_lan=True)
    for permit in (None,lan+":9000","http://192.168.18.25:9000"):
        try: scope["OneRead"]().read(addr,cfg,permit)
        except ValueError: pass
        else: raise AssertionError("unauthorized connection")
    root=tk.Tk()
    root.geometry("+2800+20")
    errors=[]
    root.report_callback_exception=lambda typ,exc,tb:errors.append((typ.__name__,str(exc)))
    def pump():
        root.update()
        assert not errors,errors
    def wait_ready():
        deadline=time.monotonic()+5
        while ui.transfer:
            pump()
            assert time.monotonic()<deadline
            time.sleep(.01)
        pump()
        assert ui.mode=="offline" and not ui.fetch.enabled and not ui.allow_http.get()
        assert all(c.closed for c in clients)
    def snapshot(label):
        pump()
        if len(sys.argv)==1:
            ImageGrab.grab(window=root.winfo_id()).save(work/("inbox_"+label+".png"))
    try:
        with patch.dict(scope,{"local_settings":lambda **kw: (_ for _ in ()).throw(AssertionError())}):
            ui=box(root)
            pump()
            assert ui.mode=="offline" and not ui.fetch.enabled
        assert not sends and not opened
        snapshot("offline")
        ui.quiet.invoke()
        pump()
        assert ui.mode=="lan" and ui.consent.winfo_ismapped() and not ui.fetch.enabled
        snapshot("lan")
        root.geometry("654x540+2800+20")
        pump()
        assert ui.consent.winfo_width()>=ui.consent.winfo_reqwidth(), (ui.consent.winfo_width(),ui.consent.winfo_reqwidth())
        assert ui.messages.winfo_height()>44
        root.geometry("754x627+2800+20")
        ui.receive()
        assert not sends and not opened
        ui.consent.invoke()
        assert ui.fetch.enabled
        config("http://192.168.18.26")
        ui.fetch.invoke()
        assert not sends and not opened and ui.mode=="offline"
        config(lan)
        ui.quiet.invoke()
        assert ui.mode=="lan" and not ui.allow_http.get()
        ui.consent.invoke()
        responses.append(frame())
        ui.fetch.invoke()
        ui.receive()
        wait_ready()
        assert opened==[("192.168.18.24",9000)] and len(sends)==1
        assert sends[0].startswith(b"GET /api/poll?class=sample&key=ephemeral-test HTTP/1.1")
        assert sends[0].split(b"\r\n\r\n")[1]==b""
        assert ui.messages.get("1.0","end-1c")=="第一条示例文字\n\n第二条示例文字",ui.note["text"]
        ui.quiet.invoke()
        assert not ui.allow_http.get() and not ui.fetch.enabled
        ui.off.invoke()
        ui.clear_btn.invoke()
        for child in [ui.note,ui.tip,ui.heading,ui.summary,ui.badge,ui.consent]:
            assert "ephemeral-test" not in str(child.cget("text"))
        config(trusted)
        ui.quiet.invoke()
        assert ui.mode=="ready" and ui.fetch.enabled and len(sends)==1
        responses.append(frame())
        ui.fetch.invoke()
        wait_ready()
        assert sends[-1].startswith(b"GET /notes/api/poll?") and len(sends)==2
        snapshot("read")
        print("UI offline by default, no passive config or network use. Single GET, no request body or follow-up.")
        print("LAN consent reset, address change, duplicate click, HTTPS and text-only display passed.")
        for reply in (frame(status=b"302 Redirect",extra=b"Location: https://second.example.invalid\r\n"),
                      frame(mime=b"image/jpeg"),frame(extra=b"Content-Disposition: attachment\r\n"),
                      frame(length=limit+1),frame(length=len(wire)+42),frame(b"{garbage}"),
                      frame(b'{"shot":true}'),frame(status=b"403 Forbidden"),
                      frame(extra=b"Content-Encoding: gzip\r\n")):
            before=len(sends)
            ui.clear()
            ui.prepare()
            responses.append(reply)
            ui.receive()
            wait_ready()
            assert len(sends)==before+1 and "暂无文字" in ui.summary["text"] and not responses
            assert "ephemeral-test" not in ui.note["text"]
        tls_error=True
        ui.prepare()
        before=len(sends)
        ui.receive()
        wait_ready()
        assert "HTTPS" in ui.note["text"] and len(sends)==before
        tls_error=False
        for timeout in (False,True):
            stalled=True
            started.clear()
            block.clear()
            ui.prepare()
            responses.append(frame())
            ui.receive()
            assert started.wait(3)
            if timeout: ui.transfer.deadline=time.monotonic()-1
            else: ui.off.invoke()
            wait_ready()
            assert "暂无文字" in ui.summary["text"]
        stalled=False
        with patch.dict(scope,{"IDLE_MS":15}):
            config(lan)
            ui.prepare()
            ui.consent.invoke()
            count=len(sends)
            time.sleep(.05)
            pump()
            assert ui.mode=="offline" and len(sends)==count and not ui.allow_http.get()
        assert (test/"config.txt").read_text().endswith("key=ephemeral-test\n")
        assert {p.name for p in test.iterdir()}=={"config.txt","data"}
        assert ui.store_text.get()
        config(trusted)
        ui.prepare()
        responses.append(frame(json.dumps({"messages":[{"text":"row\n✓ ephemeral-test end"}]}).encode()))
        ui.receive()
        wait_ready()
        def written():
            return "\n".join(p.read_text(encoding="utf-8") for p in (test/"data").rglob("*.jsonl"))
        until=time.monotonic()+3
        while "[已隐藏密钥]" not in written() and time.monotonic()<until:
            time.sleep(.02)
        assert "[已隐藏密钥]" in written()
        ui.store_text.set(False)
        ui.change_storage()
        ui.prepare()
        responses.append(frame(json.dumps({"messages":[{"text":"NEVER_SAVE_THIS"}]}).encode()))
        ui.receive()
        wait_ready()
        assert "NEVER_SAVE_THIS" in ui.messages.get("1.0","end")
        print("Rejected redirects, attachments, oversized, truncated, invalid JSON and bad certs. Timeout, cancellation and idle reset passed.")
    finally:
        ui.close()
    assert not ui.log.failed and not ui.log.writer.is_alive()
    raw=written()
    assert all(x not in raw for x in ("NEVER_SAVE_THIS","ephemeral-test","example.invalid","192.168.18.24","/api/poll"))
    assert not scope["daily_body_allowed"](test/"data")
    records=[json.loads(line) for line in raw.splitlines() if line]
    success=[r for r in records if r["event"]=="收件成功"]
    assert len(success)==4 and "正文" not in success[-1]
    assert success[0]["正文"]==["第一条示例文字","第二条示例文字"]
    assert success[-2]["正文"]==["row\n✓ [已隐藏密钥] end"]
    assert any(r["event"]=="收件箱退出" for r in records)
    print("Test inbox saved only displayed message text, filtered the configured key and persisted opt-out.",flush=True)
