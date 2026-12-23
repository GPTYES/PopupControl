from pathlib import Path


work = Path(__file__).resolve().parent
daily = (work/'daily_logs.py').read_text(encoding='utf-8').strip()
daily_monitor = (work/'daily_monitor.py').read_text(encoding='utf-8').split('def daily_tcp_counts():',1)[1]
daily_monitor = 'def daily_tcp_counts():' + daily_monitor
client = (work/'inbox_client.py').read_text(encoding='utf-8')
client = client.replace('from daily_logs import DailyJournal, daily_body_allowed, daily_body_set, daily_directory',daily)
assert 'from daily_logs import' not in client
(work/'receiver_privacy_edition.py').write_bytes(client.encode('utf-8'))
main = (work / 'popup_control_main.py').read_text(encoding='utf-8').strip()
main = main.replace('from daily_logs import DailyJournal, DAILY_KINDS, daily_now, daily_directory\n','')
main = main.replace('from daily_monitor import DailySampler, daily_read_page\n','')
review = (work / 'privacy_review.py').read_text(encoding='utf-8').strip()
maintenance = (work / 'receiver_maintenance.py').read_text(encoding='utf-8').strip()
maintenance = maintenance.replace('from privacy_review import ReviewError, review_read','')
maintenance = maintenance.replace('from daily_logs import daily_base','')
edition = (work / 'receiver_privacy_edition.py').read_bytes()
compile(edition, 'receiver.py', 'exec')
maintenance = maintenance.replace('Path(__file__).with_name("receiver_privacy_edition.py").read_bytes()',repr(edition))
main = main.replace('from privacy_review import ReviewError, review_receiver, privacy_text\n','')
main = main.replace('from receiver_maintenance import (RELEASE_NAMES, checked_release, change_release, current_session,\n                                  exclusive_review_write)\n','')
admin = (work / 'admin_startup.py').read_text(encoding='utf-8').split('import sys\n', 1)[1].strip()
audio = (work / 'audio_sessions.py').read_text(encoding='utf-8').split('from uuid import UUID\n', 1)[1].strip()
tray = (work / 'tray_icon.py').read_text(encoding='utf-8').split('from uuid import uuid4\n', 1)[1].strip()
firewall = (work / 'firewall_control.py').read_text(encoding='utf-8').split('import sys\n', 1)[1].strip()
python_network = (work / 'python_network.py').read_text(encoding='utf-8').split(
    'request_firewall_change, validate_firewall_path\n',1)[1].strip()
guard = (work / 'restart_guard.py').read_text(encoding='utf-8').split('import os\n', 1)[1].strip()
events = (work / 'popup_events.py').read_text(encoding='utf-8').split('from ctypes import wintypes\n', 1)[1].strip()
fast = (work / 'popup_fast.py').read_text(encoding='utf-8').split('import threading\n', 1)[1].strip()
art = (work / 'popup_art.py').read_text(encoding='utf-8').strip()
desktop = (work / 'popup_ui.py').read_text(encoding='utf-8').split('from popup_fast import WATCH_SCOPES\n', 1)[1].strip()
startup = (work / 'own_startup.py').read_text(encoding='utf-8').split('from pathlib import Path\n', 1)[1].strip()
tcp = (work / 'tcp_connections.py').read_text(encoding='utf-8').split('import socket\n', 1)[1].strip()
network_log = (work / 'network_log.py').read_text(encoding='utf-8').split('from uuid import uuid4\n', 1)[1].strip()
auto_exports = (work / 'auto_exports.py').read_text(encoding='utf-8').split('from uuid import uuid4\n', 1)[1].strip()
mobile_server = '_MOBILE_PRIVATE_NETWORKS =' + (work / 'mobile_server.py').read_text(
    encoding='utf-8',
).split('_MOBILE_PRIVATE_NETWORKS =', 1)[1].strip('\n')
mobile_logs = '_MOBILE_LOG_NAME =' + (work / 'mobile_logs.py').read_text(
    encoding='utf-8',
).split('_MOBILE_LOG_NAME =', 1)[1].strip('\n')
mobile_page = (work / 'mobile_dashboard.html').read_text(encoding='utf-8')
cloudflare_access = (work / 'cloudflare_access.py').read_text(encoding='utf-8').strip()
audit = (work / 'source_audit.ps1').read_text(encoding='utf-8-sig').strip()
assert len(audit.encode('utf-16-le')) * 4 // 3 < 32500
main = main.replace(
    'from popup_events import PopupEvents',
    'from uuid import UUID, uuid4\nfrom itertools import islice\nfrom heapq import nlargest'
    '\nfrom http.cookies import CookieError, SimpleCookie\nfrom http.server import BaseHTTPRequestHandler, ThreadingHTTPServer'
    '\nfrom ipaddress import ip_address\nfrom urllib.parse import parse_qs, urlsplit'
    '\nimport hashlib\nimport json\nimport ntpath\nimport re\nimport secrets\nimport socket\nimport stat\nimport winreg',
)
main = main.replace('from admin_startup import popup_is_admin, require_popup_admin, popup_admin_error\n', '')
main = main.replace('from own_startup import popup_startup_enabled, popup_startup_points_here, set_popup_startup\n', '')
main = main.replace('from tcp_connections import tcp_observations\n', '')
main = main.replace('from network_log import NetworkLog\n', '')
main = main.replace('from auto_exports import AutoExport\n', '')
main = main.replace('from mobile_server import MobileShare\n', '')
main = main.replace('from mobile_logs import MobileLogs\n', '')
main = main.replace('from cloudflare_access import CloudflareAccess\n', '')
main = main.replace('from popup_fast import PopupResponder, WATCH_SCOPES, apply_window_request, watch_matches\n', '')
main = main.replace('from popup_ui import build_desktop, messagebox, popup_button\n', '')
main = main.replace('from python_network import python_program, python_instances, python_share_problem, block_python_application, _script_path\n', '')
main = main.replace('from firewall_control import request_firewall_change, query_firewall_status, validate_firewall_path\n','')
audit_literal = 'SOURCE_AUDIT = (\n' + '\n'.join(f'    {line!r}' for line in audit.splitlines(keepends=True)) + '\n)'
mobile_literal = 'MOBILE_HTML = (\n' + '\n'.join(f'    {line!r}' for line in mobile_page.splitlines(keepends=True)) + '\n)'
combined = '\n\n\n'.join((main, admin, art, fast, desktop, audio, tray, firewall, python_network, guard, events, startup, tcp, network_log, auto_exports, audit_literal,
                          mobile_server, mobile_logs, cloudflare_access, mobile_literal, review, daily, maintenance, daily_monitor,
                          'if __name__ == "__main__":\n    main()')) + '\n'
destination = work / 'PopupControl.pyw'
compile(combined, str(destination), 'exec')
destination.write_text(combined, encoding='utf-8')
