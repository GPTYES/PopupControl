"""Only synthetic application identities and temporary local logs. No real network or audio queries."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
import json
import marshal
import runpy
import sys
import tempfile
import time
import tkinter as tk
import threading
from PIL import ImageGrab

work=Path(__file__).resolve().parents[1]/"src"
exe=sys.argv[1] if len(sys.argv)>1 else ""
if exe:
    from PyInstaller.archive.readers import CArchiveReader
    scope={"__name__":"test_journal","__file__":str(work/"PopupControl.pyw")}
    exec(marshal.loads(CArchiveReader(exe).extract("PopupControl")),scope)
else:
    scope=runpy.run_path(str(work/"PopupControl.pyw"))["main"].__globals__
day=scope["daily_now"]()[:10]
journal=scope["DailyJournal"]
today=scope["daily_now"]
def rows(path):
    return [json.loads(s) for s in path.read_text(encoding="utf-8").splitlines()]

with tempfile.TemporaryDirectory(dir=work) as temp:
    task=Path(temp)
    folder=task/"data"
    other=task/"不同的收件端目录"
    other.mkdir()
    # Use a trusted, generated script only. This temporary file is not the user's file.
    edition=other/"receiver.py"
    edition.write_bytes(scope["deployed_edition"](folder))
    client=runpy.run_path(str(edition))
    assert Path(client["INBOX_LOG_DIRECTORY"])==folder
    assert client["HERE"]==other
    first=journal("弹窗控制",folder)
    second=client["DailyJournal"]("文字收件箱",folder)
    def exercise(s):
        for i in range(351):
            s.write("运行日志","并行测试",编号=i)
            if not i%50:
                time.sleep(.002)
    threads=[threading.Thread(target=exercise,args=(s,)) for s in (first,second)]
    for t in threads:t.start()
    for t in threads:t.join()
    assert first.close() and second.close(),(first.failed,second.failed)
    all_rows=rows(folder/day/"运行日志.jsonl")
    assert len(all_rows)==702
    assert len({(r["source"],r["编号"]) for r in all_rows})==702
    print("Independent writers in separate directories saved 702 intact concurrent records to one data folder.")
    roll=journal("时钟测试",folder)
    for stamp in ["2025-12-31T23:59:59.998+08:00","2026-01-01T00:00:00.001+08:00"]:
        with patch.dict(scope,{"daily_now":lambda:stamp}):
            roll.write("运行日志","滚动日期")
    assert roll.close()
    for name in ["2025-12-31","2026-01-01"]:
        assert rows(folder/name/"运行日志.jsonl")[0]["time"].startswith(name)
    assert scope["daily_read_page"](folder,day,"运行日志")[-1]
    assert not (other/"data").exists()
    print("Event timestamps survive midnight and year rollover, independent of flush time.")
    unsafe=task/"bad"
    unsafe.mkdir()
    (unsafe/"data").write_text("not a folder")
    blocked=journal("写入失败测试",unsafe/"data")
    blocked.write("运行日志","不可写")
    assert not blocked.close() and blocked.failed==1
    assert (unsafe/"data").read_text()=="not a folder"
    # Verify owner TCP table grouping. Do not query the actual Windows tables.
    fake=SimpleNamespace(GetExtendedTcpTable=Mock())
    def tcp_row(address,pid=20,state=5):
        return SimpleNamespace(pid=pid,state=state,remote_address=address,remote_port=443)
    sample=[tcp_row(b"\x7f\0\0\1"),tcp_row(b"\x0a\0\1\2"),tcp_row(b"\x08\x08\x08\x08"),
            tcp_row(b"\x08\x08\x08\x08",state=2)]
    with patch.object(scope["ctypes"],"WinDLL",return_value=fake),patch.dict(scope,{"_tcp_table_rows":Mock(side_effect=[sample,[]])}):
        assert scope["daily_tcp_counts"]()=={20:[1,1]}
    root=tk.Tk()
    root.geometry("+2800+16")
    errors=[]
    root.report_callback_exception=lambda typ,exc,tb:errors.append((typ.__name__,str(exc)))
    api=Mock()
    api.windows.return_value=[]
    api.process.return_value=(r"C:\Private\SamplePlayer.exe",1020)
    responder=Mock(hotkey=True,listening=True)
    responder.drain.return_value=([],None)
    hooks=Mock()
    hooks.drain.return_value=[]
    net={20:[1,1],88:[9,9]}
    audio=[(20,.08,False),(88,.2,True)]
    scope.update(PopupEvents=lambda:hooks,PopupResponder=lambda api:responder,popup_startup_enabled=lambda:False,
                 popup_is_admin=lambda:True,current_session=lambda pid:pid==20,
                 daily_tcp_counts=lambda:net.copy(),list_audio_processes=lambda:audio.copy())
    app=scope["PopupControl"](root,api)
    def pump():
        root.update()
        assert not errors,errors
    def wait_for(ready):
        end=time.monotonic()+5
        while not ready():
            pump()
            assert time.monotonic()<end
            time.sleep(.02)
        pump()
    try:
        app.start_daily(folder)
        wait_for(lambda:all(app.sampler.previous.values()))
        for key in app.sampler.previous:
            app.sampler.sample(key)
        net[20]=[0,2]
        audio[0]=(20,0,False)
        for key in app.sampler.previous:
            app.sampler.sample(key)
        net.clear()
        audio.clear()
        for key in app.sampler.previous:
            app.sampler.sample(key)
        app.capture_popup(scope["Window"](217,20,921,"do not write this title",r"C:\Private\SamplePlayer.exe",1020))
        demo=client["DailyJournal"]("文字收件箱",folder)
        demo.write("收件日志","收件成功",数量=1,正文=["示例通知：今天的读书会改到下午三点。"])
        demo.write("收件日志","收件成功",数量=2,正文=["请带上阅读笔记。","活动地点在二楼阅览室。"])
        assert demo.close()
        app.open_daily()
        panel=app.privacy_panel
        panel.dialog.geometry("944x680+2810+16")
        wait_for(lambda:not panel.pages_read.busy)
        assert len(panel.journal_rows)==200
        assert "2025-12-31" in panel.dates["values"]
        panel.kind.set("收件日志")
        panel.refresh_daily()
        wait_for(lambda:not panel.pages_read.busy)
        assert len(panel.journal_rows)==2 and "阅览室" not in panel.entry_detail.get("1.0","end")
        panel.journal_table.selection_set("0")
        pump()
        assert "阅览室" in panel.entry_detail.get("1.0","end")
        if not exe:
            ImageGrab.grab(window=panel.dialog.winfo_id()).save(work/"daily_preview.png")
        panel.dialog.geometry("870x568+2810+20")
        pump()
        assert panel.entry_detail.winfo_width()>=200
        for key in ("联网日志","出声日志"):
            panel.kind.set(key)
            panel.refresh_daily()
            wait_for(lambda:not panel.pages_read.busy)
            assert "阅览室" not in panel.entry_detail.get("1.0","end")
            assert len(panel.journal_rows)==4,panel.journal_rows
            assert all(r.get("pid",20)==20 for r in panel.journal_rows)
            assert not any("Private" in str(r) for r in panel.journal_rows)
        panel.close()
        assert not root.grab_current()
        mobile=scope["MobileLogs"](folder)
        assert mobile()=={"files":[]}
        try: mobile(day+"/收件日志.jsonl")
        except FileNotFoundError:pass
        else:raise AssertionError("mobile exposure")
        print("Local-only viewer, 200-row tail, detail on selection, session scope and mobile exclusion OK.")
    finally:
        app.close()
    assert not app.daily.failed and not app.daily.writer.is_alive()
    assert {p.name for p in (folder/day).glob("*.jsonl")}=={n+".jsonl" for n in scope["DAILY_KINDS"]}
    timeline=rows(folder/day/"运行日志.jsonl")
    assert timeline[-1]["event"]=="工具退出"
    assert all("do not write this title" not in str(r) for r in timeline)
    print("All four categories written on first events. Exact change detection and clean shutdown verified.")
