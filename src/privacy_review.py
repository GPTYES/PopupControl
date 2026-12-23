"""Offline, bounded inspection. Never import or run the selected program."""
import ast
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit


class ReviewError(ValueError):
    pass


def review_read(path, limit):
    p = Path(path)
    if str(p).startswith(("\\\\","//")) or ":" in p.name:
        raise ReviewError("只接受本机普通文件。")
    meta = p.lstat()
    if not stat.S_ISREG(meta.st_mode) or getattr(meta,"st_file_attributes",0) & 0x400:
        raise ReviewError("不读取链接、设备或文件夹。")
    with p.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ReviewError("所选文件太大，请分批核对。源码限 1 MB，单份日志限 8 MB，合计限 32 MB。")
    return data


def inspect_receiver_code(text):
    # Match actual function bodies, not filenames, comments or text in a log.
    if len(text.splitlines()) > 18000 or any(len(l)>8192 for l in text.splitlines()):
        raise ReviewError("源码单行或总行数超限。")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        raise ReviewError("无法按 Python 源码解析该文件。没有执行任何代码。") from None
    funcs = {f.name:f for f in ast.walk(tree) if isinstance(f,ast.FunctionDef)}
    def nodes(name):
        return list(ast.walk(funcs[name])) if name in funcs else []
    def call(name, target):
        return next((n.lineno for n in nodes(name) if isinstance(n,ast.Call)
                     and (getattr(n.func,"id",None) or getattr(n.func,"attr",None)) == target),0)
    def has(name, part):
        return any(isinstance(n,ast.Constant) and isinstance(n.value,str) and part in n.value
                   for n in nodes(name))
    shot = next((n.lineno for n in ast.walk(tree) if isinstance(n,ast.Assign)
                 and any(getattr(t,"id",None)=="SHOT_PS" for t in n.targets)
                 and isinstance(n.value,ast.Constant) and "CopyFromScreen" in str(n.value.value)),0)
    route = next((n.lineno for n in nodes("apply") if isinstance(n,ast.If) and
                  any(isinstance(k,ast.Constant) and k.value=="shot" for k in ast.walk(n.test)) and
                  any(isinstance(k,ast.Call) and getattr(k.func,"id",None)=="send_shot" for k in ast.walk(n))),0)
    upload = call("send_shot","urlopen") if call("send_shot","grab_screen") and has("send_shot","shot/upload") else 0
    findings = []
    def add(line, label, note):
        if line:
            findings.append((f"源码 L{line}",label,note,"code"))
    if shot and call("grab_screen","run"):
        add(shot,"主屏截图","Windows 截图代码使用主屏画面。识别到能力不代表执行过。")
    add(route,"远程触发","接收端处理服务器发来的截图请求，与显示消息分开。")
    add(upload,"截图回传","可尝试发送截图。该段代码本身无法证明服务器收到了图片。")
    if call("show","announce"):
        add(call("show","announce"),"消息播报","可根据消息设置播放语音。")
    if call("make_backdrop","attributes") and has("make_backdrop","-topmost"):
        add(funcs["make_backdrop"].lineno,"全屏遮罩","消息卡片可搭配置顶的全屏背景。")
    add(call("guard_loop","ensure_win_autostart"),"维护自启","有检查登录启动设置的代码。")
    add(call("update_loop","replace"),"替换版本","自动更新可能改变以后运行的源码，请保留本次校验值。")
    return findings


def review_receiver(paths):
    if not 0 < len(paths) <= 32:
        raise ReviewError("每次可添加 1 至 32 个本地文件。")
    result = {"events":[], "code":[], "files":[], "rows":0, "python":0, "matched":0, "warnings":[],
              "downloads":0,"image_files":0,"capture_errors":0,"send_errors":0,"server_received":0,
              "font_errors":0, "starts":0, "bad":0, "repeated":0,"internal_http":0}
    events, manifest = result["events"], result["files"]
    seen = set()
    starts = set()
    python = []
    total = 0
    numbers = {}
    def event(t, title, desc, tag="plain"):
        if len(events) >= 20000:
            raise ReviewError("时间线事件过多，请减少文件数量。")
        events.append((t, title, desc, tag))
    for filename in paths:
        suffix = Path(filename).suffix.lower()
        if suffix not in (".py",".pyw",".log",".jsonl",".csv"):
            raise ReviewError("请选择 .py、.pyw、.log、弹窗 .jsonl 或脱敏审计 .csv。")
        source = suffix in (".py",".pyw")
        try:
            data = review_read(filename, min(1048576 if source else 8388608,33554432-total))
            text = data.decode("utf-8-sig")
        except OSError:
            raise ReviewError("有文件无法读取，请检查所选文件是否仍在本机。") from None
        except UnicodeError:
            raise ReviewError("请选择 UTF-8 编码的文件。") from None
        total += len(data)
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            result["repeated"] += 1
            continue
        seen.add(digest)
        kind = {".log":"运行",".jsonl":"弹窗",".csv":"审计"}.get(suffix,"源码")
        numbers[kind] = numbers.get(kind,0) + 1
        if source and numbers[kind]>1:
            raise ReviewError("一次只核对一个版本的源码。请清空后重新选择。")
        label = kind+str(numbers[kind])
        manifest.append((label,digest,len(data)))
        if source:
            result["code"] = inspect_receiver_code(text)
            if not result["code"]:
                result["warnings"].append("未匹配已知接收端特征，不能据此认定安全。")
            continue
        if suffix == ".csv":
            # A deliberately narrow schema for authorized, redacted server exports.
            try:
                reader = csv.DictReader(io.StringIO(text),strict=True)
                if reader.fieldnames != ["time","event","bytes","status"]:
                    raise ReviewError("审计表头应为 time,event,bytes,status。请勿导入身份信息。")
                for item in reader:
                    try:
                        if None in item or not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d",item["time"]):
                            raise ValueError()
                        t = datetime.fromisoformat(item["time"])
                        if not re.fullmatch(r"[0-9]{1,12}",item["bytes"]):
                            raise ValueError()
                        size = int(item["bytes"])
                        ref = f"{label} L{reader.line_num}"
                        if item["event"]=="screenshot_received" and item["status"]=="stored" and size>0:
                            event(t,"审计表记载入库",f"{ref} · {size} 字节。仍需核对设备及原始凭据。","audit")
                            result["server_received"] += 1
                        elif item["event"]=="screenshot_requested":
                            event(t,"审计表记载请求",f"{ref} · 请求不能证明图片已保存。","audit")
                        else:
                            result["bad"] += 1
                    except (TypeError,ValueError):
                        result["bad"] += 1
            except csv.Error:
                raise ReviewError("审计表格式无效。") from None
            continue
        for i,line in enumerate(text.splitlines(),1):
            ref = f"{label} L{i}"
            if len(line)>32768 or not line.strip():
                result["bad"] += 1
                continue
            if suffix==".log":
                try:
                    t = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    result["bad"] += 1
                    continue
                msg = line[19:].strip()
                if re.match(r"接收端 v[\w.]+ 启动",msg):
                    starts.add(t)
                    result["starts"] += 1
                    server = re.search(r"服务器=(\S+)",msg)
                    if server:
                        try:
                            url = urlsplit(server[1])
                            ip = ipaddress.ip_address(url.hostname)
                            if url.scheme=="http" and any(ip in ipaddress.ip_network(net) for net in
                                    ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
                                result["internal_http"] += 1
                        except (ValueError,TypeError):
                            pass
                    event(t,"接收端启动",ref)
                elif msg.startswith(("上传截图失败：","上传截图失败:")):
                    result["send_errors"] += 1
                    event(t,"回传报错",ref+" · 可能只发送了错误说明，无法判定是否收到图片。","alert")
                elif msg.startswith(("截图失败：","截图失败:")):
                    result["capture_errors"] += 1
                    event(t,"截图报错",ref+" · 记录了失败，不能排除其他尝试。","alert")
                elif msg.startswith(("已下载文件：","已下载文件:")):
                    result["downloads"] += 1
                    image = msg.casefold().endswith((".png",".jpg",".jpeg",".bmp",".webp"))
                    result["image_files"] += int(image)
                    event(t,"收到图片" if image else "收到文件",ref+" · 文件下载到本机。","download")
                elif msg.startswith("安装字体失败"):
                    result["font_errors"] += 1
                elif msg.startswith("已下载新版本"):
                    event(t,"接收端更新",ref+" · 请复核源码版本。","alert")
                elif msg.startswith("收到消息 #") and "（file）" not in msg:
                    event(t,"接收消息",ref+" · 正文已省略。")
                continue
            try:
                row = json.loads(line)
                if not isinstance(row,dict) or row.get("event")!="popup":
                    raise ValueError()
                ts = datetime.fromisoformat(row["time"])
                if ts.tzinfo is None:
                    raise ValueError()
                result["rows"] += 1
                name = str(row.get("executable") or "").replace("\\","/").split("/")[-1]
                if not re.fullmatch(r"pythonw?(?:\d+(?:\.\d+)*)?\.exe",name,re.I):
                    continue
                pid, ft = row["pid"],row["process_creation_filetime"]
                if type(pid)!=int or type(ft)!=int or not 0<pid<2**32 or ft<=0:
                    raise ValueError()
                created = datetime(1601,1,1,tzinfo=timezone.utc)+timedelta(microseconds=ft//10)
                if created>ts:
                    raise ValueError()
                started = created.astimezone(ts.tzinfo).replace(tzinfo=None,microsecond=0)
                python.append((ts.replace(tzinfo=None),pid,started,ref))
            except (KeyError,ValueError,OverflowError,TypeError,RecursionError):
                result["bad"] += 1
    for t,pid,started,ref in python:
        match = started in starts
        result["matched"] += int(match)
        desc = f"{ref} · PID {pid} · " + ("进程创建与启动日志同秒" if match else "启动时间未匹配")
        event(t,"Python 弹窗",desc,"match" if match else "plain")
    result["python"]=len(python)
    events.sort(key=lambda item:item[0],reverse=True)
    result["events"] = [(t.isoformat(sep=" ",timespec="milliseconds"),title,desc,tag)
                        for t,title,desc,tag in events]
    if not numbers.get("审计"):
        result["warnings"].append("未提供服务端审计。客户端日志无法确认截图是否上传。")
    else:
        result["warnings"].append("审计表由用户提供，未独立验证设备归属、完整性或图片内容。")
    if result["bad"] or result["repeated"]:
        result["warnings"].append(f"忽略无效记录 {result['bad']} 行、重复文件 {result['repeated']} 份。")
    return result


def privacy_text(r):
    lines = ["接收端隐私核查  /  本机只读分析", "",
             f"弹窗记录 {r['rows']} 条，其中 Python 窗口 {r['python']} 条，进程创建时间与接收端启动日志同秒 {r['matched']} 条。",
             f"文件下载 {r['downloads']} 条（图片 {r['image_files']} 条）。下载记录不能证明本机截图上传。",
             f"截图报错 {r['capture_errors']} 条，回传报错 {r['send_errors']} 条。没有报错不能证明成功或未发生。",
             (f"审计表自报图片入库 {r['server_received']} 条。请由管理员核实原始服务器审计。"
              if any(name.startswith("审计") for name,_,_ in r["files"]) else "服务器入库数量未知。"),
             f"启动记录 {r['starts']} 条，其中内网 HTTP {r['internal_http']} 条。字体安装报错 {r['font_errors']} 条。",
             "时间按各文件本地钟面进行比较。跨时区请先统一时间。同秒匹配不证明脚本身份。",
             *r["warnings"],"","源码特征"]
    for key in ("code","events"):
        if key=="events":
            lines.extend(["","时间线（新到旧，未含原始标题、路径或消息正文）"])
        lines.extend("  ".join(row[:3]) for row in r[key])
    lines.extend(["","所选文件   字节   SHA-256"])
    lines.extend(f"{label}   {size}   {digest}" for label,digest,size in r["files"])
    return "\n".join(lines)+"\n"
