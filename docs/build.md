# 从源码运行

使用带 Tk 的 Windows x64 Python 3.12。在项目根目录打开 PowerShell。下面的命令使用独立虚拟环境，不修改系统 Python。

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe src\assemble_popup.py
```

组装脚本会生成 `src/PopupControl.pyw` 和 `src/receiver_privacy_edition.py`。编辑模块、收件箱或手机页面之后，需要重新执行组装步骤。

## 运行与测试

启动控制工具会请求 Windows 管理员授权。运行测试只需要临时窗口和模拟数据。

```powershell
.\.venv\Scripts\python.exe tests\check_inbox.py
.\.venv\Scripts\python.exe tests\check_daily.py
.\.venv\Scripts\pythonw.exe src\PopupControl.pyw
```

收件测试使用内存模拟 HTTP 响应。日志测试使用临时目录、模拟进程和播放会话。测试期间生成的界面图片不会进入 Git。

## 打包

```powershell
.\.venv\Scripts\python.exe -m PyInstaller --onedir --windowed --noupx --name PopupControl --icon src\popup.ico src\PopupControl.pyw
```

将整个 `dist/PopupControl` 目录复制到目标设备上。自行构建的程序不含发布包的自签名。第三方组件的许可文件见 [third-party](../third-party/)。

## 代码位置

| 需要修改的部分 | 对应模块 |
| --- | --- |
| 主界面和面板 | `popup_ui.py`、`popup_control_main.py` |
| 弹窗检测与响应 | `popup_events.py`、`popup_fast.py` |
| 播放会话和 TCP 采样 | `audio_sessions.py`、`tcp_connections.py`、`daily_monitor.py` |
| 日志落盘与按天归档 | `daily_logs.py` |
| 收件、备份与恢复 | `inbox_client.py`、`receiver_maintenance.py` |
| 手机页面与共享范围 | `mobile_dashboard.html`、`mobile_server.py`、`mobile_logs.py` |

提交改动前请检查暂存清单。不要提交任何设备的配置、日志、凭证或真实收件内容。
