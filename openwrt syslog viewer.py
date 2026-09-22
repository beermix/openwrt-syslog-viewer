#!/usr/bin/env python3
"""
OpenWrt Syslog Viewer
High-performance real-time syslog monitor for OpenWrt routers.
Single-file portable implementation with QTableView virtual architecture.
"""

import sys
import socket
import re
import ctypes
import json
import os
import html
import queue
import functools
import time
import subprocess
import zlib
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import List, Optional, Tuple

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QTableView, QHeaderView, QVBoxLayout,
    QWidget, QMenu, QPushButton, QHBoxLayout, QLabel,
    QSystemTrayIcon, QLineEdit, QCheckBox, QFrame,
    QStyledItemDelegate, QStyle, QStyleOptionViewItem, QFileDialog
)
from PyQt6.QtCore import (
    QThread, Qt, QTimer, QSize, QRectF, QPointF, QByteArray,
    pyqtSignal, QAbstractTableModel, QModelIndex, QSortFilterProxyModel
)
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtGui import (
    QColor, QCursor, QIcon, QPainter, QPixmap, QFont, QFontMetrics,
    QTextDocument, QAbstractTextDocumentLayout, QPen, QTextOption,
    QKeySequence, QShortcut
)

# =====================================================================
# 0. GLOBAL EXCEPTION HOOK
# =====================================================================
def handle_exception(exc_type, exc_value, exc_traceback):
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return
    import traceback
    err_str = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
    print(err_str, file=sys.stderr)
    try:
        app_dir = os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(app_dir, "crash.log"), "w", encoding="utf-8") as f:
            f.write(err_str)
    except Exception:
        pass
    sys.__excepthook__(exc_type, exc_value, exc_traceback)

sys.excepthook = handle_exception

# =====================================================================
# 1. CONSTANTS & CONFIGURATION
# =====================================================================
LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 514
MAX_ROWS = 10000

UI_FONT_NAME = "Segoe UI"
UI_FONT_SIZE = 10

LOG_FONT_MONO = "'Cascadia Code', 'Consolas', 'Courier New', monospace"
LOG_FONT_MONO_SIZE = 10
LOG_FONT_MSG = "Tahoma"
LOG_FONT_MSG_SIZE = 9

if getattr(sys, 'frozen', False):
    APPLICATION_PATH = os.path.dirname(sys.executable)
else:
    APPLICATION_PATH = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(APPLICATION_PATH, "config.json")


@dataclass
class AppConfig:
    proc: str = ""
    not_proc: bool = False
    msg: str = ""
    not_msg: bool = False
    alert_keywords: str = ""
    autoscroll: bool = True
    highlight_words: bool = True
    start_minimized: bool = False
    geometry: str = ""

    @classmethod
    def load(cls, file_path: str = CONFIG_FILE) -> "AppConfig":
        if not os.path.exists(file_path):
            return cls()
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return cls(
                proc=data.get("proc", ""),
                not_proc=data.get("not_proc", False),
                msg=data.get("msg", ""),
                not_msg=data.get("not_msg", False),
                alert_keywords=data.get("alert_keywords", ""),
                autoscroll=data.get("autoscroll", True),
                highlight_words=data.get("highlight_words", True),
                start_minimized=data.get("start_minimized", False),
                geometry=data.get("geometry", "")
            )
        except Exception:
            return cls()

    def save(self, file_path: str = CONFIG_FILE) -> bool:
        try:
            data = asdict(self)
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            return True
        except Exception:
            return False


# =====================================================================
# 2. PLATFORM (WINDOWS) INTEGRATION
# =====================================================================
def get_windows_startup_dir() -> str:
    if sys.platform == 'win32':
        appdata = os.environ.get('APPDATA', '')
        if appdata:
            return os.path.join(appdata, r'Microsoft\Windows\Start Menu\Programs\Startup')
    return ""


def is_windows_autostart_active() -> bool:
    startup_dir = get_windows_startup_dir()
    if not startup_dir or not os.path.exists(startup_dir):
        return False
    lnk = os.path.join(startup_dir, "OpenWrt Syslog Viewer.lnk")
    bat = os.path.join(startup_dir, "run_openwrt_syslog_viewer.bat")
    return os.path.exists(lnk) or os.path.exists(bat)


def set_windows_autostart(enable: bool) -> bool:
    if sys.platform != 'win32':
        return False
    startup_dir = get_windows_startup_dir()
    if not startup_dir or not os.path.exists(startup_dir):
        return False

    lnk_path = os.path.join(startup_dir, "OpenWrt Syslog Viewer.lnk")
    bat_in_startup = os.path.join(startup_dir, "run_openwrt_syslog_viewer.bat")

    if enable:
        target_bat = os.path.join(APPLICATION_PATH, "run_openwrt_syslog_viewer.bat")
        ps_script = (
            f"$ws = New-Object -ComObject WScript.Shell; "
            f"$s = $ws.CreateShortcut('{lnk_path}'); "
            f"$s.TargetPath = '{target_bat}'; "
            f"$s.WorkingDirectory = '{APPLICATION_PATH}'; "
            f"$s.WindowStyle = 7; "
            f"$s.Description = 'OpenWrt Syslog Viewer'; "
            f"$s.Save()"
        )
        try:
            flags = subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
            subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                creationflags=flags,
                check=True,
                timeout=5
            )
            return os.path.exists(lnk_path)
        except Exception as e:
            print(f"Error setting autostart: {e}")
            return False
    else:
        try:
            if os.path.exists(lnk_path):
                os.remove(lnk_path)
            if os.path.exists(bat_in_startup):
                os.remove(bat_in_startup)
            return True
        except Exception as e:
            print(f"Error removing autostart: {e}")
            return False


def apply_dark_titlebar(win_id: int):
    if sys.platform != "win32" or not win_id:
        return
    try:
        for attr in (20, 19):
            r = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                win_id, attr, ctypes.byref(ctypes.c_int(1)), ctypes.sizeof(ctypes.c_int)
            )
            if r == 0:
                break
    except Exception:
        pass


class SingleInstanceGuard:
    def __init__(self, name="Local\\OpenWrtSyslogViewer_SingleInstance"):
        self.handle = None
        self.already_running = False
        if sys.platform == "win32" and hasattr(ctypes, "windll"):
            try:
                self.handle = ctypes.windll.kernel32.CreateMutexW(None, False, name)
                if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
                    self.already_running = True
            except Exception:
                pass

    def release(self):
        if self.handle and sys.platform == "win32" and hasattr(ctypes, "windll"):
            try:
                ctypes.windll.kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None


def get_network_state() -> Tuple[str, Tuple[str, ...]]:
    """Returns (primary_route_ip, tuple of active local ipv4s)."""
    route_ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('1.1.1.1', 80))
        route_ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    local_ips = []
    try:
        _, _, ips = socket.gethostbyname_ex(socket.gethostname())
        local_ips = sorted([
            ip for ip in ips
            if not ip.startswith('127.') and not ip.startswith('169.254.')
        ])
    except Exception:
        pass

    return route_ip, tuple(local_ips)


# =====================================================================
# 3. DATA MODELS & FILTER SNAPSHOT
# =====================================================================
@dataclass(slots=True)
class LogRecord:
    timestamp: str
    level: str
    component: str
    html_message: str
    raw_message: str


@dataclass(slots=True)
class FilterSnapshot:
    proc_keywords: List[str] = field(default_factory=list)
    not_proc: bool = False
    msg_keywords: List[str] = field(default_factory=list)
    not_msg: bool = False
    quick_proc: Optional[str] = None
    active: bool = True

    @classmethod
    def from_inputs(
        cls,
        proc_text: str,
        not_proc: bool,
        msg_text: str,
        not_msg: bool,
        quick_proc: Optional[str],
        active: bool
    ) -> "FilterSnapshot":
        proc_kw = [k.strip().lower() for k in proc_text.split(',') if k.strip()] if proc_text else []
        msg_kw = [k.strip().lower() for k in msg_text.split(',') if k.strip()] if msg_text else []
        return cls(
            proc_keywords=proc_kw,
            not_proc=not_proc,
            msg_keywords=msg_kw,
            not_msg=not_msg,
            quick_proc=quick_proc,
            active=active
        )

    def matches(self, proc: str, raw_msg: str) -> bool:
        if not self.active:
            return True
        if self.quick_proc and proc != self.quick_proc:
            return False

        proc_lower = proc.lower()
        if self.proc_keywords:
            match = any(k in proc_lower for k in self.proc_keywords)
            if self.not_proc:
                match = not match
            if not match:
                return False

        raw_lower = raw_msg.lower()
        if self.msg_keywords:
            match = any(k in raw_lower for k in self.msg_keywords)
            if self.not_msg:
                match = not match
            if not match:
                return False

        return True


# =====================================================================
# 4. ANSI & FORMATTING UTILITIES
# =====================================================================
RE_ANSI = re.compile(r'\x1B\[([\d;]*)m')

HIGHLIGHT_WORDS = {
    "error": "#ff4d4f",
    "failed": "#ff4d4f",
    "failure": "#ff4d4f",
    "ошибка": "#ff4d4f",
    "сбой": "#ff4d4f",
    "warning": "#ffd24d",
    "предупреждение": "#ffd24d",
    "timeout": "#ff7875",
    "refused": "#ff7875",
    "denied": "#ff7875",
    "disconnected": "#ff7875",
    "connected": "#7ee787",
    "успешно": "#7ee787",
}

HIGHLIGHT_REGEXES = [
    (re.compile(rf'\b({re.escape(w)})\b', re.IGNORECASE), color)
    for w, color in HIGHLIGHT_WORDS.items()
]

ANSI_BASIC_COLORS = {
    '30': '#a0a0a0', '31': '#ff8b94', '32': '#a8e6cf', '33': '#ffd3b6', '34': '#6fb1fc',
    '35': '#d8b4e2', '36': '#a2dfe3', '37': '#d8d8d8',
    '90': '#bbbbbb', '91': '#ffaaa5', '92': '#c1f0dc', '93': '#ffead2',
    '94': '#8ec5fc', '95': '#e0c3fc', '96': '#befcff', '97': '#f0f0f0',
}

XTERM_STD_MAP = [
    '#000000', '#ff8b94', '#a8e6cf', '#ffd3b6', '#6fb1fc', '#d8b4e2', '#a2dfe3', '#d8d8d8',
    '#767676', '#ffaaa5', '#c1f0dc', '#ffead2', '#8ec5fc', '#e0c3fc', '#befcff', '#ffffff'
]


def xterm_256_to_hex(code: int) -> str:
    if code < 0 or code > 255:
        return "#d8d8d8"
    if code < 16:
        return XTERM_STD_MAP[code]
    elif code < 232:
        c = code - 16
        r = (c // 36) * 51
        g = ((c % 36) // 6) * 51
        b = (c % 6) * 51
        return f"#{r:02x}{g:02x}{b:02x}"
    else:
        gray = 8 + (code - 232) * 10
        return f"#{gray:02x}{gray:02x}{gray:02x}"


def ansi_to_html(text: str) -> str:
    open_spans = 0

    def replace_match(match):
        nonlocal open_spans
        code = match.group(1)
        if code in ('0', '', '00'):
            if open_spans > 0:
                res = '</span>' * open_spans
                open_spans = 0
                return res
            return ''
        parts = code.split(';')
        color_hex = None
        i = 0
        while i < len(parts):
            p = parts[i]
            if p in ANSI_BASIC_COLORS:
                color_hex = ANSI_BASIC_COLORS[p]
                i += 1
            elif p == '38' and i + 2 < len(parts) and parts[i + 1] == '5':
                try:
                    c_idx = int(parts[i + 2])
                    color_hex = xterm_256_to_hex(c_idx)
                except ValueError:
                    pass
                i += 3
            else:
                i += 1
        if color_hex:
            open_spans += 1
            return f'<span style="color:{color_hex}">'
        return ''

    html_text = RE_ANSI.sub(replace_match, text)
    if open_spans > 0:
        html_text += '</span>' * open_spans
    html_text = html_text.replace('\n', '<br>')
    return html_text


def format_log_message(raw_msg: str, highlight: bool = True) -> str:
    escaped_text = html.escape(raw_msg, quote=False)
    if highlight:
        for pattern, color in HIGHLIGHT_REGEXES:
            escaped_text = pattern.sub(rf'<span style="color:{color}; font-weight:bold;">\1</span>', escaped_text)
    return ansi_to_html(escaped_text)


# =====================================================================
# 5. SYSLOG PARSER & OPENWRT HEURISTICS
# =====================================================================
RE_PRI = re.compile(r'^<(\d+)>')
RE_DATE_BRACKET = re.compile(r'^\[[^\]]*\d{2}:\d{2}[^\]]*\]\s*')
RE_DATE_SYSLOG = re.compile(r'^(?:[A-Z][a-z]{2}\s+)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}(?:\s+\d{4})?)\s*', re.IGNORECASE)
RE_DATE_ISO = re.compile(r'^\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s*')

RE_FACILITY_SEV = re.compile(r'^([a-z0-9]+)\.(emerg|alert|crit|err|error|warn|warning|notice|info|debug|dbug)[:\s]\s*', re.IGNORECASE)
RE_HOSTNAME = re.compile(r'^([a-zA-Z0-9_\-]+)\s+(?!:)')
RE_COMP = re.compile(r'^([a-zA-Z0-9_\-\.]+)(?:\[\d+\])?:\s*')
RE_KERNEL_UPTIME = re.compile(r'^\[\s*\d+\.\d+\]\s*')
RE_KMSG_USERPROC = re.compile(r'^(tachyon(?:-[a-zA-Z0-9_\-]+)?|procd|kmodloader|mount_root|urandom-seed|urngd):\s*', re.IGNORECASE)
RE_INNER_DATE = re.compile(r'^\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s*')
RE_SINGBOX_CONN = re.compile(r'^\s*\[(?:\x1B?\[[\d;]*m)?\s*\d+\s*(?:\x1B?\[[\d;]*m)?(?:\s+[^\]]+)?\]\s*')
RE_APP_LVL = re.compile(
    r'^\s*(?:\x1B\[[\d;]*m)?(?:'
    r'\[(emerg|alert|crit|fatal|panic|err|error|warn|warning|notice|info|debug|dbug|trace)\]'
    r'|'
    r'(emerg|alert|crit|fatal|panic|err|error|warn|warning|notice|info|debug|dbug|trace)'
    r'(?:\x1B\[[\d;]*m)?(?:\[\d+\]|\s*:|\s+)'
    r')(?:\x1B\[[\d;]*m)?\s*',
    re.IGNORECASE
)
RE_SUBMODULE_APP_LVL = re.compile(
    r'^\s*(?:\x1B\[[\d;]*m)?\[([a-zA-Z0-9_\-]+)\]\s+(?:\x1B\[[\d;]*m)?\[(emerg|alert|crit|fatal|panic|err|error|warn|warning|notice|info|debug|dbug|trace)\](?:\x1B\[[\d;]*m)?\s*',
    re.IGNORECASE
)

LVL_MAP_STR = {
    'emerg': 'EMERG', 'alert': 'ALERT', 'crit': 'CRIT', 'fatal': 'CRIT', 'panic': 'EMERG',
    'err': 'ERR', 'error': 'ERR', 'warn': 'WARN', 'warning': 'WARN',
    'notice': 'NOTE', 'info': 'INFO', 'debug': 'DBUG', 'dbug': 'DBUG', 'trace': 'DBUG'
}

PRI_MAP = {
    0: "EMERG", 1: "ALERT", 2: "CRIT", 3: "ERR",
    4: "WARN", 5: "NOTE", 6: "INFO", 7: "DBUG"
}

STDERR_DAEMONS = ("torrserver", "sing-box", "qbittorrent-nox", "arti")
RE_ERR_KEYWORDS = re.compile(r'\b(error|failed|failure|panic|fatal)\b', re.IGNORECASE)
RE_LINK_DOWN = re.compile(r'\blink is down\b', re.IGNORECASE)
RE_CONN_REFUSED = re.compile(r'\b(connection refused|ошибка подключения)\b', re.IGNORECASE)


def parse_syslog_line(raw_msg: str, highlight_enabled: bool = True, custom_time: Optional[str] = None) -> LogRecord:
    msg_body = raw_msg

    # 1. Strip bracket date if prefixed before <pri>
    msg_body = RE_DATE_BRACKET.sub('', msg_body).strip()

    # 2. Syslog PRI
    pri_match = RE_PRI.search(msg_body)
    priority = 13
    if pri_match:
        priority = int(pri_match.group(1))
        msg_body = msg_body[pri_match.end():]

    severity = priority & 7
    level = PRI_MAP.get(severity, "UNK")

    msg_body = msg_body.strip()
    timestamp = custom_time if custom_time is not None else datetime.now().strftime("%H:%M:%S")

    # 3. Strip remaining standard dates
    msg_body = RE_DATE_BRACKET.sub('', msg_body)
    msg_body = RE_DATE_SYSLOG.sub('', msg_body)
    msg_body = RE_DATE_ISO.sub('', msg_body)

    # 4. Pre-host facility.severity
    fac_match = RE_FACILITY_SEV.match(msg_body)
    if fac_match:
        level = LVL_MAP_STR.get(fac_match.group(2).lower(), level)
        msg_body = msg_body[fac_match.end():]

    # 5. Hostname
    host_match = RE_HOSTNAME.match(msg_body)
    if host_match and not RE_COMP.match(msg_body):
        msg_body = msg_body[host_match.end():]

    # 5.1 Post-host facility.severity
    fac_match = RE_FACILITY_SEV.match(msg_body)
    if fac_match:
        level = LVL_MAP_STR.get(fac_match.group(2).lower(), level)
        msg_body = msg_body[fac_match.end():]

    # 6. Component / process name
    comp_match = RE_COMP.match(msg_body)
    if comp_match:
        component = comp_match.group(1)
        msg_body = msg_body[comp_match.end():]
    else:
        msg_clean = msg_body.lstrip(":\t ").strip()
        if "device handler type" in msg_clean.lower() or msg_clean.startswith("Added device handler"):
            component = "netifd"
            msg_body = msg_clean
        elif "kernel" in msg_body.lower():
            component = "kernel"
        elif "config snapshot" in msg_clean.lower():
            component = "tachyon"
            msg_body = msg_clean
        else:
            component = "sys"
            msg_body = msg_clean

    # 6.1 Kernel uptime & kmsg redirect
    if component.lower() == "kernel":
        msg_body = RE_KERNEL_UPTIME.sub('', msg_body)
        kmsg_match = RE_KMSG_USERPROC.match(msg_body)
        if kmsg_match:
            component = kmsg_match.group(1).lower()
            msg_body = msg_body[kmsg_match.end():]

    # 7. Inner timestamps & prefix cleanup
    msg_body = msg_body.lstrip()
    msg_body = RE_INNER_DATE.sub('', msg_body).lstrip()

    comp_bracket_prefix = f"[{component.lower()}]"
    if msg_body.lower().startswith(comp_bracket_prefix):
        msg_body = msg_body[len(comp_bracket_prefix):].lstrip()

    # 8. App internal log level parsing
    app_lvl_match = None
    app_sev = None
    sub_lvl_match = RE_SUBMODULE_APP_LVL.match(msg_body)
    if sub_lvl_match:
        sub_tag = sub_lvl_match.group(1)
        app_sev = sub_lvl_match.group(2).lower()
        level = LVL_MAP_STR.get(app_sev, level)
        msg_body = f"[{sub_tag}] " + msg_body[sub_lvl_match.end():]
    else:
        app_lvl_match = RE_APP_LVL.match(msg_body)
        if app_lvl_match:
            app_sev = (app_lvl_match.group(1) or app_lvl_match.group(2)).lower()
            level = LVL_MAP_STR.get(app_sev, level)
            msg_body = msg_body[app_lvl_match.end():]

    # 8.1 Component-specific message cleaning
    if component.lower() == "sing-box":
        msg_body = RE_SINGBOX_CONN.sub('', msg_body)

    raw_message_text = msg_body.strip()

    # 9. OpenWrt-specific heuristics:
    # a) crond normal run -> INFO
    if component.lower() == "crond" and level == "ERR":
        if (raw_message_text.startswith("USER ") and " cmd " in raw_message_text) or "started, log level" in raw_message_text:
            level = "INFO"

    # b) torrserver / sing-box / qbittorrent-nox / arti stderr logging
    if component.lower() in STDERR_DAEMONS and level == "ERR":
        clean_no_ansi = RE_ANSI.sub('', raw_message_text)
        if not RE_ERR_KEYWORDS.search(clean_no_ansi):
            if not (app_lvl_match and app_sev in ('err', 'error', 'fatal', 'panic', 'crit')):
                level = "INFO"

    # c) link is down -> WARN
    if level in ("NOTE", "INFO") and RE_LINK_DOWN.search(raw_message_text):
        level = "WARN"

    # d) connection refused -> WARN
    if level in ("NOTE", "INFO") and RE_CONN_REFUSED.search(raw_message_text):
        level = "WARN"

    html_message = format_log_message(raw_message_text, highlight=highlight_enabled)
    return LogRecord(
        timestamp=timestamp,
        level=level,
        component=component,
        html_message=html_message,
        raw_message=raw_message_text
    )


# =====================================================================
# 6. PALETTES, COLORS & STYLES
# =====================================================================
LEVEL_BADGE = {
    "EMERG": ((255, 77, 79, 35), "#ff4d4f"),
    "ALERT": ((255, 120, 117, 35), "#ff7875"),
    "CRIT":  ((244, 135, 113, 35), "#f48771"),
    "ERR":   ((244, 135, 113, 35), "#f48771"),
    "WARN":  ((255, 210, 77, 35), "#ffd24d"),
    "NOTE":  ((152, 195, 121, 35), "#98c379"),
    "INFO":  ((111, 182, 255, 35), "#6fb6ff"),
    "DBUG":  ((154, 154, 154, 35), "#9a9a9a"),
    "UNK":   ((192, 132, 252, 35), "#c084fc"),
}

PROC_PALETTE = [
    "#4ec9b0", "#569cd6", "#ce9178", "#dcdcaa", "#c586c0",
    "#4fc1ff", "#b5cea8", "#9cdcfe", "#d7ba7d", "#e5c07b",
    "#61afef", "#98c379", "#e06c75", "#c678dd", "#56b6c2",
    "#d19a66", "#85e89d", "#79b8ff", "#f97583", "#b392f0",
    "#ffab70", "#58a6ff", "#7ee787", "#d2a8ff", "#ffa657",
    "#38d4c0", "#ff7b72", "#a5d6ff", "#7ee0c3", "#f3e18a",
    "#e8a2d8", "#80cbc4", "#f69d50", "#6cb6ff", "#bc8cff",
    "#daaa3f", "#2ee09a", "#f47067", "#8ddb8c", "#c9d1d9",
]

KNOWN_PROC_COLORS = {
    "kernel": "#4ec9b0",
    "tachyon": "#c586c0",
    "netifd": "#4fc1ff",
    "dnsmasq": "#9cdcfe",
    "dropbear": "#ce9178",
    "hostapd": "#b5cea8",
    "crond": "#dcdcaa",
    "odhcpd": "#79b8ff",
    "firewall": "#e06c75",
    "procd": "#569cd6",
    "torrserver": "#e5c07b",
    "sing-box": "#f78166",
    "tor": "#79b8ff",
    "adguardhome": "#f3e18a",
    "sqm": "#2ee09a",
    "samba4-server": "#d19a66",
    "qbittorrent-nox": "#6cb6ff",
    "rss-bot": "#38d4c0",
    "gallery-dl-bot": "#d2a8ff",
    "backup_rclone": "#85e89d",
    "upgrade": "#ffab70",
    "ucitrack": "#bc8cff",
    "syslog": "#80cbc4",
    "logd": "#80cbc4",
    "uhttpd": "#d7ba7d",
    "arti": "#ff9e64",
}


@functools.lru_cache(maxsize=1024)
def get_proc_color(comp: str) -> str:
    if not comp:
        return "#cfcfcf"
    c = comp.strip().lower()
    bracket_idx = c.find('[')
    if bracket_idx != -1:
        c = c[:bracket_idx].strip()

    if c in KNOWN_PROC_COLORS:
        return KNOWN_PROC_COLORS[c]
    for k, col in KNOWN_PROC_COLORS.items():
        if c.startswith(k):
            return col

    idx = zlib.crc32(c.encode('utf-8')) % len(PROC_PALETTE)
    return PROC_PALETTE[idx]


def build_stylesheet() -> str:
    fn, fs = UI_FONT_NAME, UI_FONT_SIZE
    return f"""
        QMainWindow {{ background-color: #1f1f1f; }}
        QWidget {{ font-family: '{fn}'; font-size: {fs}pt; }}

        QTableView {{
            background-color: #1f1f1f; color: #f0f0f0; border: none;
            outline: 0; gridline-color: transparent;
        }}
        QTableView::item {{ padding: 0px; border: none; }}
        QTableView::item:focus {{ border: none; outline: none; }}

        QHeaderView {{ border: none; background-color: #252526; }}
        QHeaderView::section {{
            background-color: #252526; color: #a0a0a0;
            border: none; border-bottom: 1px solid #333333;
            border-right: 1px solid #333333;
            padding: 4px 6px; font-weight: bold; text-transform: uppercase;
            font-size: 8pt;
        }}
        QHeaderView::section:last {{ border-right: none; }}

        QPushButton {{
            background-color: #333333; color: #e0e0e0;
            border: 1px solid #454545; border-radius: 4px; padding: 4px 10px;
        }}
        QPushButton:hover {{ background-color: #3a3a3c; border-color: #555555; }}
        QPushButton:checked {{ background-color: #1a3857; border-color: #007acc; color: #6fb6ff; }}

        QPushButton#ToggleFilters {{ background-color: #333333; color: #999; border-color: #454545; }}
        QPushButton#ToggleFilters:checked {{ background-color: #1e3a24; border-color: #4ec9b0; color: #4ec9b0; }}

        QPushButton#HighlightBtn {{ background-color: #333333; color: #999; border-color: #454545; }}
        QPushButton#HighlightBtn:checked {{ background-color: #1a3857; border-color: #007acc; color: #6fb6ff; }}

        QPushButton#QuickFilterBtn {{ background-color: #1a3857; color: #6fb6ff; border: 1px solid #007acc; border-radius: 10px; padding: 2px 8px; font-weight: bold; }}
        QPushButton#QuickFilterBtn:hover {{ background-color: #007acc; color: white; }}

        QPushButton#PauseBtn:checked {{ background-color: #4a1c1c; border-color: #ff4d4f; color: #ff4d4f; font-weight: bold; }}
        QPushButton#ExitBtn {{ background-color: #332222; color: #ff8b8b; border: 1px solid #553333; }}
        QPushButton#ExitBtn:hover {{ background-color: #4d2626; border-color: #884444; color: #ffffff; }}

        QFrame#FilterFrame {{ background-color: #252526; border-bottom: 1px solid #333333; }}
        QWidget#Toolbar {{ background-color: #252526; border-bottom: 1px solid #333333; }}

        QLineEdit, QComboBox {{
            background-color: #2d2d30; color: white;
            border: 1px solid #454545; border-radius: 4px; padding: 2px 6px;
        }}
        QLineEdit:focus, QComboBox:focus {{ border: 1px solid #007acc; background-color: #333333; }}

        QCheckBox {{ color: #b0b0b0; spacing: 6px; }}

        QLabel {{ color: #a0a0a0; }}
        QLabel#StatusLabel {{ color: #888888; font-weight: bold; }}
    """


def create_app_icon() -> QIcon:
    pixmap = QPixmap(64, 64)
    pixmap.fill(QColor("transparent"))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setBrush(QColor("#1e1e1e"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(0, 0, 64, 64, 14, 14)
    painter.setPen(QColor("#4ec9b0"))
    painter.setFont(QFont(UI_FONT_NAME, 26, QFont.Weight.Bold))
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, ">_")
    painter.end()
    return QIcon(pixmap)


# =====================================================================
# 7. WORKER THREADS (UDP & PARSER)
# =====================================================================
class UdpReceiverThread(QThread):
    status_changed = pyqtSignal(str, str)  # code, display_text

    def __init__(self, raw_queue: queue.Queue, parent=None):
        super().__init__(parent)
        self.raw_queue = raw_queue
        self.sock = None

    def _close_sock(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    def run(self):
        wait_start = time.time()
        had_to_wait = False

        while not self.isInterruptionRequested():
            route_ip, local_ips = get_network_state()
            if route_ip:
                if had_to_wait:
                    self.status_changed.emit("READY", f"Сеть готова ({route_ip})")
                    self.msleep(600)
                break
            if time.time() - wait_start > 8.0:
                if local_ips:
                    if had_to_wait:
                        self.status_changed.emit("READY", f"Сеть готова ({local_ips[0]})")
                        self.msleep(400)
                break
            had_to_wait = True
            self.status_changed.emit("WAITING", "Ожидание сети...")
            self.msleep(500)

        while not self.isInterruptionRequested():
            self._close_sock()

            try:
                self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                if os.name == 'nt':
                    try:
                        self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
                    except Exception:
                        pass
                self.sock.bind((LISTEN_IP, LISTEN_PORT))
                self.sock.settimeout(1.0)
            except Exception:
                self.status_changed.emit("ERROR", f"Порт {LISTEN_PORT} занят, повтор...")
                self._close_sock()
                for _ in range(20):
                    if self.isInterruptionRequested():
                        return
                    self.msleep(100)
                continue

            initial_route_ip, initial_ips = get_network_state()
            active_info = initial_route_ip or (initial_ips[0] if initial_ips else "0.0.0.0")
            self.status_changed.emit("LISTENING", f"Слушает UDP :{LISTEN_PORT} ({active_info})")

            last_net_check_time = time.time()

            while not self.isInterruptionRequested():
                try:
                    data, _ = self.sock.recvfrom(65535)
                    self.raw_queue.put(data)
                except socket.timeout:
                    now = time.time()
                    if now - last_net_check_time >= 5.0:
                        last_net_check_time = now
                        current_route_ip, current_ips = get_network_state()
                        if (current_route_ip, current_ips) != (initial_route_ip, initial_ips):
                            initial_route_ip, initial_ips = current_route_ip, current_ips
                            active_info = initial_route_ip or (initial_ips[0] if initial_ips else "0.0.0.0")
                            self.status_changed.emit("LISTENING", f"Слушает UDP :{LISTEN_PORT} ({active_info})")
                    continue
                except OSError as e:
                    if getattr(e, 'winerror', None) == 10054:
                        continue
                    self.status_changed.emit("ERROR", f"Сетевая ошибка ({e}), перезапуск...")
                    self.msleep(1000)
                    break
                except Exception as e:
                    self.status_changed.emit("ERROR", f"Ошибка: {e}, перезапуск...")
                    self.msleep(1000)
                    break

        self._close_sock()


class LogParserThread(QThread):
    batch_parsed = pyqtSignal(list)  # Emits List[LogRecord]

    def __init__(self, raw_queue: queue.Queue, parent=None):
        super().__init__(parent)
        self.raw_queue = raw_queue
        self.highlight_enabled = True

    def run(self):
        batch = []
        last_emit = time.time()

        while not self.isInterruptionRequested():
            try:
                data = self.raw_queue.get(timeout=0.05)
                if data.startswith(b"SOCKET_ERROR: "):
                    err_msg = data.decode('utf-8', errors='replace')
                    entry = LogRecord(
                        timestamp=datetime.now().strftime("%H:%M:%S"),
                        level="CRIT",
                        component="SYS",
                        html_message=err_msg,
                        raw_message=err_msg
                    )
                    batch.append(entry)
                else:
                    raw_text = data.decode('utf-8', errors='replace')
                    for line in raw_text.splitlines():
                        line = line.strip()
                        if line:
                            try:
                                entry = parse_syslog_line(line, highlight_enabled=self.highlight_enabled)
                                batch.append(entry)
                            except Exception:
                                pass
            except queue.Empty:
                pass

            now = time.time()
            if batch and (len(batch) >= 100 or now - last_emit >= 0.05):
                self.batch_parsed.emit(batch)
                batch = []
                last_emit = now

        if batch:
            self.batch_parsed.emit(batch)


# =====================================================================
# 8. QT TABLE MODEL & FILTER PROXY MODEL
# =====================================================================
class LogTableModel(QAbstractTableModel):
    COLUMNS = ["TIME", "LVL", "PROC", "MESSAGE"]

    def __init__(self, max_rows: int = MAX_ROWS, parent=None):
        super().__init__(parent)
        self.max_rows = max_rows
        self.records: List[LogRecord] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.records)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return super().headerData(section, orientation, role)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None

        row = index.row()
        if not (0 <= row < len(self.records)):
            return None

        rec = self.records[row]
        col = index.column()

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return rec.timestamp
            if col == 1:
                return rec.level
            if col == 2:
                return rec.component
            if col == 3:
                return rec.html_message

        elif role == Qt.ItemDataRole.UserRole:
            if col == 3:
                return rec.raw_message
            return rec

        return None

    def append_batch(self, new_records: List[LogRecord]):
        if not new_records:
            return

        total_after = len(self.records) + len(new_records)
        excess = total_after - self.max_rows

        if excess > 0:
            remove_count = min(excess, len(self.records))
            if remove_count > 0:
                self.beginRemoveRows(QModelIndex(), 0, remove_count - 1)
                del self.records[:remove_count]
                self.endRemoveRows()

        start_row = len(self.records)
        end_row = start_row + len(new_records) - 1

        self.beginInsertRows(QModelIndex(), start_row, end_row)
        self.records.extend(new_records)
        self.endInsertRows()

    def clear(self):
        if not self.records:
            return
        self.beginResetModel()
        self.records.clear()
        self.endResetModel()

    def set_highlight_enabled(self, enabled: bool):
        if not self.records:
            return
        for i, rec in enumerate(self.records):
            new_html = format_log_message(rec.raw_message, highlight=enabled)
            self.records[i] = LogRecord(
                timestamp=rec.timestamp,
                level=rec.level,
                component=rec.component,
                html_message=new_html,
                raw_message=rec.raw_message
            )
        top_left = self.index(0, 3)
        bottom_right = self.index(len(self.records) - 1, 3)
        self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.DisplayRole])

    def get_record(self, row: int) -> Optional[LogRecord]:
        if 0 <= row < len(self.records):
            return self.records[row]
        return None

    def get_all_records(self) -> List[LogRecord]:
        return list(self.records)


class LogFilterProxyModel(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.snapshot: Optional[FilterSnapshot] = None

    def set_filter_snapshot(self, snapshot: FilterSnapshot):
        self.snapshot = snapshot
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        if self.snapshot is None or not self.snapshot.active:
            return True

        source_model: LogTableModel = self.sourceModel()
        if source_model is None or not (0 <= source_row < len(source_model.records)):
            return True

        rec = source_model.records[source_row]
        return self.snapshot.matches(rec.component, rec.raw_message)


# =====================================================================
# 9. CUSTOM DELEGATE
# =====================================================================
class LogLineDelegate(QStyledItemDelegate):
    PAD_X = 6
    PAD_Y = 4

    def __init__(self, parent=None):
        super().__init__(parent)

    def _build_doc_internal(self, text: str, col: int, selected: bool) -> QTextDocument:
        fg = "#ffffff" if selected else "#d8d8d8"
        fs_mono = LOG_FONT_MONO_SIZE
        fs_msg = LOG_FONT_MSG_SIZE
        mono = LOG_FONT_MONO
        msg_font = LOG_FONT_MSG

        if col == 0:
            body = (
                f"<div style='color:{'#9fd0ff' if selected else '#6e8ba8'}; "
                f"font-family:{mono}; font-size:{fs_mono}pt; "
                f"white-space: nowrap; text-align: center;'>{text}</div>"
            )
        elif col == 1:
            body = ""
        elif col == 2:
            color = get_proc_color(text)
            body = (
                f"<div style='color:{color}; font-family:{mono}; "
                f"font-size:{fs_mono}pt; white-space: nowrap;'>{text}</div>"
            )
        else:
            body = (
                f"<div style='color:{fg}; font-family:{msg_font}; "
                f"font-size:{fs_msg}pt; margin:0; line-height: 1.3; "
                f"white-space: pre-wrap; word-wrap: break-word;'>{text}</div>"
            )

        doc = QTextDocument()
        doc.setHtml(body)

        font = QFont()
        if col == 3:
            font.setFamily(msg_font)
            font.setPointSize(fs_msg)
        else:
            font.setFamily("Consolas")
            font.setPointSize(fs_mono)
        doc.setDefaultFont(font)

        option = doc.defaultTextOption()
        if col == 3:
            option.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        else:
            option.setWrapMode(QTextOption.WrapMode.NoWrap)
        doc.setDefaultTextOption(option)
        return doc

    @functools.lru_cache(maxsize=10000)
    def _get_doc_height(self, text: str, width: int) -> int:
        doc = self._build_doc_internal(text, 3, False)
        doc.setTextWidth(max(width - 2 * self.PAD_X, 1))
        return int(doc.size().height()) + 2 * self.PAD_Y

    def clear_cache(self):
        self._get_doc_height.cache_clear()

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index):
        options = QStyleOptionViewItem(option)
        self.initStyleOption(options, index)
        style = options.widget.style() if options.widget else QApplication.style()
        col = index.column()

        options.text = ""
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, options, painter, options.widget)
        text_rect = style.subElementRect(QStyle.SubElement.SE_ItemViewItemText, options)

        selected = bool(options.state & QStyle.StateFlag.State_Selected)
        hovered = bool(options.state & QStyle.StateFlag.State_MouseOver)

        if selected:
            painter.fillRect(text_rect, QColor("#1a3857"))
        else:
            row = index.row()
            if hovered:
                painter.fillRect(text_rect, QColor("#242426"))
            elif row % 2 == 1:
                painter.fillRect(text_rect, QColor("#1c1c1e"))
            else:
                painter.fillRect(text_rect, QColor("#1f1f1f"))

        if col < 3:
            painter.save()
            painter.setPen(QPen(QColor("#2a2a2a"), 1))
            x = text_rect.right() - 0.5
            painter.drawLine(QPointF(x, text_rect.top()), QPointF(x, text_rect.bottom()))
            painter.restore()

        inner = text_rect.adjusted(self.PAD_X, self.PAD_Y, -self.PAD_X, -self.PAD_Y)

        if col == 1:
            lvl = (index.data(Qt.ItemDataRole.DisplayRole) or "").strip()
            bg_rgba, fg_hex = LEVEL_BADGE.get(lvl, LEVEL_BADGE["UNK"])

            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setBrush(QColor(*bg_rgba))
            painter.setPen(Qt.PenStyle.NoPen)

            font = QFont(UI_FONT_NAME, 9)
            font.setWeight(QFont.Weight.Bold)
            painter.setFont(font)

            fm = painter.fontMetrics()
            label = lvl[:4]
            tw = fm.horizontalAdvance(label)
            th = fm.height()

            badge_w = tw + 14
            badge_h = th + 4
            bx = inner.left() + (inner.width() - badge_w) / 2
            by = text_rect.top() + (text_rect.height() - badge_h) / 2

            painter.drawRoundedRect(QRectF(bx, by, badge_w, badge_h), 4, 4)
            painter.setPen(QColor(fg_hex))
            painter.drawText(QRectF(bx, by, badge_w, badge_h), Qt.AlignmentFlag.AlignCenter, label)
            painter.restore()
            return

        text = index.data(Qt.ItemDataRole.DisplayRole) or ""
        doc = self._build_doc_internal(text, col, selected)
        doc.setTextWidth(max(1.0, float(inner.width())))

        doc_height = doc.size().height()
        available_height = text_rect.height()
        y_offset = max(0.0, (available_height - doc_height) / 2.0)

        ctx = QAbstractTextDocumentLayout.PaintContext()
        painter.save()
        painter.translate(inner.left(), text_rect.top() + y_offset)
        painter.setClipRect(QRectF(0, 0, inner.width(), doc_height))
        doc.documentLayout().draw(painter, ctx)
        painter.restore()

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        table = self.parent()
        width = table.columnWidth(index.column()) if table is not None else 100
        col = index.column()
        text = index.data(Qt.ItemDataRole.DisplayRole) or ""

        if col == 3:
            h = self._get_doc_height(text, width)
            return QSize(width, max(26, h))
        else:
            font = QFont("Consolas", LOG_FONT_MONO_SIZE)
            fm = QFontMetrics(font)

            if col == 1:
                font.setWeight(QFont.Weight.Bold)
                fm_badge = QFontMetrics(font)
                w = fm_badge.horizontalAdvance(text[:4]) + 24 + 2 * self.PAD_X
            else:
                extra = 10 if col == 0 else 16
                w = fm.horizontalAdvance(text) + 2 * self.PAD_X + extra

            h = fm.height() + 2 * self.PAD_Y
            return QSize(int(w), max(26, h))


# =====================================================================
# 10. MAIN GUI WINDOW
# =====================================================================
class CompactLogViewer(QMainWindow):
    def __init__(self, config: Optional[AppConfig] = None):
        super().__init__()
        self.config = config or AppConfig.load()
        self.filters_active = True
        self.quick_filter_proc: Optional[str] = None
        self._is_quitting = False
        self._last_alert_time = 0.0
        self._current_udp_status = ("STARTING", "Инициализация...")
        self._proc_font_metrics = QFontMetrics(QFont("Consolas", LOG_FONT_MONO_SIZE))

        self.save_config_timer = QTimer(self)
        self.save_config_timer.setSingleShot(True)
        self.save_config_timer.setInterval(500)
        self.save_config_timer.timeout.connect(self.save_config)

        self.app_icon = create_app_icon()
        self.setWindowIcon(self.app_icon)
        self.setWindowTitle(f"OpenWrt Log Monitor : {LISTEN_PORT}")
        self.resize(1300, 800)

        self.setup_tray()
        self.setStyleSheet(build_stylesheet())
        self.apply_dark_titlebar()

        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # 1. TOOLBAR
        toolbar_container = QWidget()
        toolbar_container.setObjectName("Toolbar")
        toolbar = QHBoxLayout(toolbar_container)
        toolbar.setContentsMargins(10, 6, 10, 6)
        toolbar.setSpacing(10)

        self.btn_pause = QPushButton("Pause")
        self.btn_pause.setObjectName("PauseBtn")
        self.btn_pause.setCheckable(True)

        self.btn_copy_all = QPushButton("Copy All")
        self.btn_copy_all.clicked.connect(self.copy_all_logs)

        self.btn_export = QPushButton("Export")
        self.btn_export.clicked.connect(self.export_logs)

        self.btn_clear = QPushButton("Clear")
        self.btn_clear.clicked.connect(self.clear_logs)

        self.btn_autoscroll = QPushButton("Auto Scroll")
        self.btn_autoscroll.setCheckable(True)
        self.btn_autoscroll.setChecked(self.config.autoscroll)
        self.btn_autoscroll.clicked.connect(self.save_config)

        self.btn_highlight = QPushButton("Highlight: ON" if self.config.highlight_words else "Highlight: OFF")
        self.btn_highlight.setObjectName("HighlightBtn")
        self.btn_highlight.setCheckable(True)
        self.btn_highlight.setChecked(self.config.highlight_words)
        self.btn_highlight.clicked.connect(self.on_highlight_toggled)

        self.chk_start_min = QCheckBox("Start in Tray")
        self.chk_start_min.setChecked(self.config.start_minimized)
        self.chk_start_min.stateChanged.connect(self.save_config)

        self.chk_autostart = QCheckBox("Auto-start")
        self.chk_autostart.setToolTip("Запуск при старте Windows (run_openwrt_syslog_viewer.bat)")
        self.chk_autostart.setChecked(is_windows_autostart_active())
        self.chk_autostart.stateChanged.connect(self.on_autostart_changed)

        self.btn_exit = QPushButton("Exit")
        self.btn_exit.setObjectName("ExitBtn")
        self.btn_exit.clicked.connect(self.quit_app)

        self.status_label = QLabel("● Ready")
        self.status_label.setObjectName("StatusLabel")

        toolbar.addWidget(self.btn_pause)
        toolbar.addWidget(self.btn_copy_all)
        toolbar.addWidget(self.btn_export)
        toolbar.addWidget(self.btn_clear)
        toolbar.addWidget(self.btn_autoscroll)
        toolbar.addWidget(self.btn_highlight)
        toolbar.addWidget(self.chk_start_min)
        toolbar.addWidget(self.chk_autostart)
        toolbar.addWidget(self.btn_exit)
        toolbar.addStretch()
        toolbar.addWidget(self.status_label)

        main_layout.addWidget(toolbar_container)

        # 2. FILTER & ALERT BAR
        filter_frame = QFrame()
        filter_frame.setObjectName("FilterFrame")
        frame_layout = QVBoxLayout(filter_frame)
        frame_layout.setContentsMargins(10, 6, 10, 6)
        frame_layout.setSpacing(0)

        row_filters = QHBoxLayout()
        row_filters.setSpacing(8)

        self.btn_toggle_filters = QPushButton("Filters: ON")
        self.btn_toggle_filters.setObjectName("ToggleFilters")
        self.btn_toggle_filters.setCheckable(True)
        self.btn_toggle_filters.setChecked(True)
        self.btn_toggle_filters.setFixedWidth(90)
        self.btn_toggle_filters.clicked.connect(self.toggle_filters_state)

        self.btn_quick_filter = QPushButton()
        self.btn_quick_filter.setObjectName("QuickFilterBtn")
        self.btn_quick_filter.setVisible(False)
        self.btn_quick_filter.clicked.connect(self.clear_quick_filter)

        self.chk_not_proc = QCheckBox("!")
        self.chk_not_proc.setChecked(self.config.not_proc)
        self.chk_not_proc.stateChanged.connect(self.on_config_changed)

        self.inp_proc = QLineEdit()
        self.inp_proc.setPlaceholderText("Process...")
        self.inp_proc.setText(self.config.proc)
        self.inp_proc.textChanged.connect(self.on_config_changed)

        self.chk_not_msg = QCheckBox("!")
        self.chk_not_msg.setChecked(self.config.not_msg)
        self.chk_not_msg.stateChanged.connect(self.on_config_changed)

        self.inp_msg = QLineEdit()
        self.inp_msg.setPlaceholderText("Message...")
        self.inp_msg.setText(self.config.msg)
        self.inp_msg.textChanged.connect(self.on_config_changed)

        lbl_alert = QLabel("🔔 Alert:")
        lbl_alert.setStyleSheet("color: #b0b0b0; font-weight: bold; margin-left: 8px;")

        self.inp_alert = QLineEdit()
        self.inp_alert.setObjectName("AlertInput")
        self.inp_alert.setPlaceholderText("Keywords...")
        self.inp_alert.setText(self.config.alert_keywords)
        self.inp_alert.setMaximumWidth(150)
        self.inp_alert.textChanged.connect(self.on_alert_changed)

        row_filters.addWidget(self.btn_toggle_filters)
        row_filters.addWidget(self.btn_quick_filter)
        row_filters.addWidget(QLabel("Proc:"))
        row_filters.addWidget(self.chk_not_proc)
        row_filters.addWidget(self.inp_proc)
        row_filters.addWidget(QLabel("Msg:"))
        row_filters.addWidget(self.chk_not_msg)
        row_filters.addWidget(self.inp_msg)
        row_filters.addWidget(lbl_alert)
        row_filters.addWidget(self.inp_alert)

        frame_layout.addLayout(row_filters)
        main_layout.addWidget(filter_frame)

        # 3. HIGH PERFORMANCE VIRTUAL TABLE (QTableView + LogTableModel + LogFilterProxyModel)
        self.table = QTableView()
        self.table_model = LogTableModel(max_rows=MAX_ROWS, parent=self)
        self.proxy_model = LogFilterProxyModel(parent=self)
        self.proxy_model.setSourceModel(self.table_model)
        self.table.setModel(self.proxy_model)

        h = self.table.horizontalHeader()
        h.setFixedHeight(24)
        h.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        h.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        h.setStretchLastSection(True)

        self.table.setColumnWidth(0, 78)
        self.table.setColumnWidth(1, 64)
        self.table.setColumnWidth(2, 90)

        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.setMouseTracking(True)
        self.table.setAttribute(Qt.WidgetAttribute.WA_Hover, True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_context_menu)
        self.table.clicked.connect(self.on_cell_clicked)

        self.copy_shortcut = QShortcut(QKeySequence.StandardKey.Copy, self.table)
        self.copy_shortcut.activated.connect(self.copy_selection)

        self._log_delegate = LogLineDelegate(self.table)
        self.table.setItemDelegate(self._log_delegate)

        self._resize_timer = QTimer(self)
        self._resize_timer.setSingleShot(True)
        self._resize_timer.setInterval(150)
        self._resize_timer.timeout.connect(self._on_column_resized)
        self.table.horizontalHeader().sectionResized.connect(self._resize_timer.start)

        self._autofit_timer = QTimer(self)
        self._autofit_timer.setSingleShot(True)
        self._autofit_timer.setInterval(200)
        self._autofit_timer.timeout.connect(self.auto_fit_columns)

        main_layout.addWidget(self.table)

        self.filter_timer = QTimer(self)
        self.filter_timer.setSingleShot(True)
        self.filter_timer.setInterval(200)
        self.filter_timer.timeout.connect(self.apply_filters)

        if self.config.geometry:
            try:
                self.restoreGeometry(QByteArray.fromBase64(self.config.geometry.encode('utf-8')))
            except Exception:
                pass

        self.raw_queue = queue.Queue()
        self.udp_thread = UdpReceiverThread(self.raw_queue, parent=self)
        self.udp_thread.status_changed.connect(self.on_udp_status_changed)

        self.parser_thread = LogParserThread(self.raw_queue, parent=self)
        self.parser_thread.highlight_enabled = self.config.highlight_words
        self.parser_thread.batch_parsed.connect(self.on_log_batch)

        self.table.setFont(QFont(UI_FONT_NAME, UI_FONT_SIZE))

        self.apply_filters()

        self.udp_thread.start()
        self.parser_thread.start()

    def get_filter_snapshot(self) -> FilterSnapshot:
        return FilterSnapshot.from_inputs(
            proc_text=self.inp_proc.text(),
            not_proc=self.chk_not_proc.isChecked(),
            msg_text=self.inp_msg.text(),
            not_msg=self.chk_not_msg.isChecked(),
            quick_proc=self.quick_filter_proc,
            active=self.filters_active
        )

    def setup_tray(self):
        self.setup_ipc_server()
        self.tray_icon = QSystemTrayIcon(self.app_icon, self)
        self.update_tray_tooltip()
        menu = QMenu()
        menu.setStyleSheet("QMenu { background-color: #1e1e1e; color: #f0f0f0; }")
        menu.addAction("Restore / Minimize", self.toggle_window_state)
        menu.addAction("Exit", self.quit_app)
        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self.on_tray_icon_activated)
        self.tray_icon.show()

    def setup_ipc_server(self):
        self.ipc_server = QLocalServer(self)
        self.ipc_server.removeServer("OpenWrtSyslogViewer_IPC_Server")
        self.ipc_server.newConnection.connect(self.on_ipc_connection)
        self.ipc_server.listen("OpenWrtSyslogViewer_IPC_Server")

    def on_ipc_connection(self):
        client = self.ipc_server.nextPendingConnection()
        if client:
            client.readyRead.connect(self.restore_window)
            self.restore_window()

    def update_tray_tooltip(self):
        code, text = self._current_udp_status
        count = self.table_model.rowCount() if hasattr(self, 'table_model') else 0
        tip = f"OpenWrt Syslog Viewer : {LISTEN_PORT}\nЛоги: {count}\n{text}" if count > 0 else f"OpenWrt Syslog Viewer : {LISTEN_PORT}\n{text}"
        if hasattr(self, 'tray_icon') and self.tray_icon:
            self.tray_icon.setToolTip(tip)

    def on_udp_status_changed(self, code: str, text: str):
        self._current_udp_status = (code, text)
        self.update_tray_tooltip()
        if self.table_model.rowCount() == 0:
            if code in ("WAITING", "RECONNECTING"):
                self.status_label.setText(f"◌ {text}")
                self.status_label.setStyleSheet("color: #dcdcaa; font-weight: bold;")
            elif code == "ERROR":
                self.status_label.setText(f"⚠ {text}")
                self.status_label.setStyleSheet("color: #f48771; font-weight: bold;")
            elif code in ("LISTENING", "READY"):
                self.status_label.setText(f"● {text}")
                self.status_label.setStyleSheet("color: #4ec9b0; font-weight: bold;")
            else:
                self.status_label.setText(f"● {text}")
                self.status_label.setStyleSheet("color: #888888; font-weight: bold;")
        else:
            self.status_label.setToolTip(text)

    def quit_app(self):
        self._is_quitting = True
        self.save_config()
        self.udp_thread.requestInterruption()
        self.parser_thread.requestInterruption()
        self.udp_thread.wait(1000)
        self.parser_thread.wait(1000)
        if hasattr(self, 'single_instance_guard') and self.single_instance_guard:
            self.single_instance_guard.release()
        QApplication.instance().quit()

    def apply_dark_titlebar(self):
        apply_dark_titlebar(int(self.winId()))

    def on_tray_icon_activated(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self.toggle_window_state()

    def toggle_window_state(self):
        if self.isVisible() and not self.isMinimized():
            self.minimize_to_tray()
        else:
            self.restore_window()

    def minimize_to_tray(self):
        self.hide()

    def restore_window(self):
        self.show()
        self.showNormal()
        self.activateWindow()
        self.raise_()
        self.auto_fit_columns()
        if sys.platform == "win32" and hasattr(ctypes, "windll"):
            try:
                hwnd = int(self.winId())
                ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                ctypes.windll.user32.SetForegroundWindow(hwnd)
            except Exception:
                pass

    def showEvent(self, event):
        super().showEvent(event)
        self.apply_dark_titlebar()
        self.auto_fit_columns()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._resize_timer.start()

    def auto_fit_columns(self):
        if self.proxy_model.rowCount() == 0:
            return
        self.table.resizeColumnToContents(0)
        self.table.resizeColumnToContents(1)
        self.table.resizeColumnToContents(2)

    def clear_logs(self):
        self.table_model.clear()
        self._log_delegate.clear_cache()
        self.table.setColumnWidth(0, 78)
        self.table.setColumnWidth(1, 64)
        self.table.setColumnWidth(2, 90)
        code, text = self._current_udp_status
        self.status_label.setText(f"● {text}")
        self.update_tray_tooltip()

    def on_alert_changed(self):
        self.save_config_timer.start()

    def apply_filters(self):
        snapshot = self.get_filter_snapshot()
        self.proxy_model.set_filter_snapshot(snapshot)
        self.update_rows_height()
        self.auto_fit_columns()

        if self.btn_autoscroll.isChecked():
            QTimer.singleShot(0, self.table.scrollToBottom)

    def toggle_filters_state(self):
        self.filters_active = self.btn_toggle_filters.isChecked()
        self.btn_toggle_filters.setText("Filters: ON" if self.filters_active else "Filters: OFF")
        self.apply_filters()

    def check_alert(self, comp: str, raw_msg: str) -> Tuple[bool, str]:
        alert_str = self.inp_alert.text()
        if alert_str:
            clean_msg = raw_msg.lower()
            clean_comp = comp.lower()
            keywords = [k.strip().lower() for k in alert_str.split(',') if k.strip()]
            for k in keywords:
                if k in clean_msg or k in clean_comp:
                    return True, f"ALERT: {k.upper()} detected"
        return False, ""

    def _on_column_resized(self):
        self._log_delegate.clear_cache()
        self.update_rows_height()

    def update_rows_height(self):
        col3_width = max(self.table.columnWidth(3), 200)
        approx_char_width = 8
        max_single_line_chars = int(col3_width / approx_char_width)

        viewport = self.table.viewport()
        first_visible = self.table.rowAt(0)
        last_visible = self.table.rowAt(viewport.height())
        total_rows = self.proxy_model.rowCount()

        if first_visible < 0:
            first_visible = 0
        if last_visible < 0 or last_visible >= total_rows:
            last_visible = total_rows - 1

        if total_rows == 0:
            return

        self.table.setUpdatesEnabled(False)
        for r in range(first_visible, last_visible + 1):
            source_idx = self.proxy_model.mapToSource(self.proxy_model.index(r, 3))
            rec = self.table_model.get_record(source_idx.row())
            if rec:
                if len(rec.raw_message) < max_single_line_chars:
                    h = 26
                else:
                    h = max(26, self._log_delegate._get_doc_height(rec.html_message, col3_width))
                self.table.setRowHeight(r, h)
        self.table.setUpdatesEnabled(True)

    def on_log_batch(self, batch: List[LogRecord]):
        if self.btn_pause.isChecked():
            return

        col3_width = max(self.table.columnWidth(3), 200)
        approx_char_width = 8
        max_single_line_chars = int(col3_width / approx_char_width)

        is_first_batch = (len(self.table_model.records) == 0)
        self.table_model.append_batch(batch)

        # Immediate expand if a new process name exceeds current width
        cur_proc_w = self.table.columnWidth(2)
        needed_proc_w = cur_proc_w
        for rec in batch:
            if rec.component:
                w = self._proc_font_metrics.horizontalAdvance(rec.component) + 2 * LogLineDelegate.PAD_X + 16
                if w > needed_proc_w:
                    needed_proc_w = w
        if needed_proc_w > cur_proc_w:
            self.table.setColumnWidth(2, needed_proc_w)

        if is_first_batch:
            self.auto_fit_columns()
        else:
            self._autofit_timer.start()

        # Check alerts
        filters = self.get_filter_snapshot()
        for rec in batch:
            if not filters.active or filters.matches(rec.component, rec.raw_message):
                should_alert, title = self.check_alert(rec.component, rec.raw_message)
                if should_alert:
                    now = time.time()
                    if now - self._last_alert_time >= 2.0:
                        self._last_alert_time = now
                        self.tray_icon.showMessage(
                            title, f"{rec.component}: {rec.raw_message[:100]}",
                            QSystemTrayIcon.MessageIcon.Warning, 3000
                        )

        # Dynamic row height for newly added multi-line rows
        proxy_total = self.proxy_model.rowCount()
        batch_len = len(batch)
        from_proxy_row = max(0, proxy_total - batch_len)
        for r in range(from_proxy_row, proxy_total):
            source_idx = self.proxy_model.mapToSource(self.proxy_model.index(r, 3))
            rec = self.table_model.get_record(source_idx.row())
            if rec and len(rec.raw_message) >= max_single_line_chars:
                h = max(26, self._log_delegate._get_doc_height(rec.html_message, col3_width))
                self.table.setRowHeight(r, h)

        self.status_label.setText(f"● Logs: {self.table_model.rowCount()}")
        self.status_label.setStyleSheet("color: #4ec9b0; font-weight: bold;")
        self.status_label.setToolTip(self._current_udp_status[1])
        self.update_tray_tooltip()
        QTimer.singleShot(500, lambda: self.status_label.setStyleSheet("color: #888888;"))

        if self.btn_autoscroll.isChecked():
            self.table.scrollToBottom()

    def on_cell_clicked(self, index: QModelIndex):
        if index.column() != 2:
            return
        proc = index.data(Qt.ItemDataRole.DisplayRole)
        if not proc:
            return

        if self.quick_filter_proc == proc:
            self.clear_quick_filter()
        else:
            self.quick_filter_proc = proc
            self.btn_quick_filter.setText(f"🔍 {proc}  ✖")
            self.btn_quick_filter.setVisible(True)
            self.apply_filters()

    def clear_quick_filter(self):
        self.quick_filter_proc = None
        self.btn_quick_filter.setVisible(False)
        self.apply_filters()

    def on_highlight_toggled(self):
        enabled = self.btn_highlight.isChecked()
        self.btn_highlight.setText("Highlight: ON" if enabled else "Highlight: OFF")
        self.parser_thread.highlight_enabled = enabled
        self._log_delegate.clear_cache()
        self.table_model.set_highlight_enabled(enabled)
        self.update_rows_height()
        self.save_config()

    def save_config(self):
        self.config.proc = self.inp_proc.text()
        self.config.not_proc = self.chk_not_proc.isChecked()
        self.config.msg = self.inp_msg.text()
        self.config.not_msg = self.chk_not_msg.isChecked()
        self.config.alert_keywords = self.inp_alert.text()
        self.config.autoscroll = self.btn_autoscroll.isChecked()
        self.config.highlight_words = self.btn_highlight.isChecked()
        self.config.start_minimized = self.chk_start_min.isChecked()
        self.config.geometry = self.saveGeometry().toBase64().data().decode('utf-8')
        self.config.save()

    def on_autostart_changed(self, state):
        enable = self.chk_autostart.isChecked()
        set_windows_autostart(enable)
        actual = is_windows_autostart_active()
        if actual != self.chk_autostart.isChecked():
            self.chk_autostart.blockSignals(True)
            self.chk_autostart.setChecked(actual)
            self.chk_autostart.blockSignals(False)

    def on_config_changed(self):
        self.save_config_timer.start()
        self.filter_timer.start()

    def export_logs(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Logs", "", "Text Files (*.txt);;All Files (*)")
        if not path:
            return
        try:
            with open(path, 'w', encoding='utf-8') as f:
                for r in range(self.proxy_model.rowCount()):
                    src_idx = self.proxy_model.mapToSource(self.proxy_model.index(r, 0))
                    rec = self.table_model.get_record(src_idx.row())
                    if rec:
                        f.write(f"{rec.timestamp} [{rec.level}] {rec.component}: {rec.raw_message}\n")
        except Exception as e:
            self.status_label.setText(f"Export error: {e}")

    def copy_all_logs(self):
        lines = []
        for r in range(self.proxy_model.rowCount()):
            src_idx = self.proxy_model.mapToSource(self.proxy_model.index(r, 0))
            rec = self.table_model.get_record(src_idx.row())
            if rec:
                lines.append(f"{rec.timestamp} [{rec.level}] {rec.component}: {rec.raw_message}")
        QApplication.clipboard().setText("\n".join(lines))
        self.btn_copy_all.setText("Copied!")
        QTimer.singleShot(1000, lambda: self.btn_copy_all.setText("Copy All"))

    def show_context_menu(self, pos):
        menu = QMenu(self)
        menu.addAction("Copy Selection (Ctrl+C)", self.copy_selection)
        menu.exec(QCursor.pos())

    def copy_selection(self):
        selected_indexes = self.table.selectionModel().selectedRows()
        if not selected_indexes:
            return

        lines = []
        for proxy_idx in sorted(selected_indexes, key=lambda idx: idx.row()):
            src_idx = self.proxy_model.mapToSource(proxy_idx)
            rec = self.table_model.get_record(src_idx.row())
            if rec:
                lines.append(f"{rec.timestamp} [{rec.level}] {rec.component}: {rec.raw_message}")

        QApplication.clipboard().setText("\n".join(lines))

    def closeEvent(self, event):
        self.save_config()
        if not self._is_quitting:
            event.ignore()
            self.minimize_to_tray()
        else:
            super().closeEvent(event)


# =====================================================================
# 11. APPLICATION ENTRY POINT
# =====================================================================
def main():
    if sys.platform == "win32" and hasattr(ctypes, "windll"):
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('openwrt.logviewer.classic.v28')
        except Exception:
            pass

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)

    # Single instance check via IPC
    ipc_socket = QLocalSocket()
    ipc_socket.connectToServer("OpenWrtSyslogViewer_IPC_Server")
    if ipc_socket.waitForConnected(300):
        ipc_socket.write(b"RESTORE")
        ipc_socket.waitForBytesWritten(500)
        ipc_socket.disconnectFromServer()
        if sys.platform == "win32" and hasattr(ctypes, "windll"):
            hwnd = ctypes.windll.user32.FindWindowW(None, f"OpenWrt Log Monitor : {LISTEN_PORT}")
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                ctypes.windll.user32.SetForegroundWindow(hwnd)
        sys.exit(0)

    guard = SingleInstanceGuard()
    if guard.already_running:
        if sys.platform == "win32" and hasattr(ctypes, "windll"):
            hwnd = ctypes.windll.user32.FindWindowW(None, f"OpenWrt Log Monitor : {LISTEN_PORT}")
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                ctypes.windll.user32.SetForegroundWindow(hwnd)
        sys.exit(0)

    config = AppConfig.load()
    window = CompactLogViewer(config=config)
    window.single_instance_guard = guard

    if config.start_minimized:
        window.minimize_to_tray()
    else:
        window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()