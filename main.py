"""
B4A Bridge APK Sender
Send Android APK files to a device running B4A-Bridge over Wi-Fi.
"""

import os
import sys
import socket
import struct
import threading
import time
import zipfile
import io
import subprocess
import shutil
import tempfile
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinterdnd2 import DND_FILES, TkinterDnD
from PIL import Image, ImageTk

# ---------------- Configuration ----------------
APP_TITLE = "B4A Bridge APK Sender"
DEFAULT_PORT = 6789
DISCOVERY_PORT = 58912
CHUNK_SIZE = 4096

# Modern light theme colors
BG = "#f1f5f9"
CARD = "#ffffff"
CARD2 = "#f8fafc"
ACCENT = "#4f46e5"
ACCENT2 = "#4338ca"
SUCCESS = "#10b981"
WARN = "#f59e0b"
DANGER = "#ef4444"
TEXT = "#0f172a"
MUTED = "#64748b"
BORDER = "#e2e8f0"
SHADOW = "#cbd5e1"
TERMINAL_BG = "#0f172a"
TERMINAL_FG = "#e2e8f0"

# ---------------- Globals ----------------
state = {
    "sock": None,
    "connected": False,
    "device_name": "",
    "device_ip": "",
    "apk_path": None,
    "apk_details": None,
    "apk_icon": None,
    "sending": False,
}


def find_tool(name):
    p = shutil.which(name)
    if p:
        return p
    if name == "aapt":
        base = Path("D:/Program/Android/android-sdk/build-tools")
        if base.exists():
            vers = sorted(base.iterdir(), reverse=True)
            for v in vers:
                cand = v / "aapt.exe"
                if cand.exists():
                    return str(cand)
    if name == "apksigner":
        base = Path("D:/Program/Android/android-sdk/build-tools")
        if base.exists():
            vers = sorted(base.iterdir(), reverse=True)
            for v in vers:
                cand = v / "apksigner.bat"
                if cand.exists():
                    return str(cand)
    if name == "keytool":
        cand = Path("D:/Program/Android/android-sdk/java/jdk-19/bin/keytool.exe")
        if cand.exists():
            return str(cand)
    if name == "adb":
        cand = Path("D:/Program/Android/android-sdk/platform-tools/adb.exe")
        if cand.exists():
            return str(cand)
        p = shutil.which("adb")
        if p:
            return p
    if name == "mitmweb":
        p = shutil.which("mitmweb")
        if p:
            return p
        cand = Path("C:/Users/Morad/AppData/Local/Programs/Python/Python313/Scripts/mitmweb.exe")
        if cand.exists():
            return str(cand)
    return None


AAPT = find_tool("aapt")
APKSIGNER = find_tool("apksigner")
KEYTOOL = find_tool("keytool")
ADB = find_tool("adb")
MITMWEB = find_tool("mitmweb")


# ---------------- Protocol helpers ----------------
def send_prefixed(sock, payload: bytes):
    header = struct.pack("<I", len(payload))
    sock.sendall(header + payload)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _parse_keytool_output(text):
    signer = {}
    for line in text.splitlines():
        l = line.strip()
        if l.startswith("Owner:"):
            signer["owner"] = l.split(":", 1)[1].strip()
        elif l.startswith("Issuer:"):
            signer["issuer"] = l.split(":", 1)[1].strip()
        elif l.startswith("Serial number:"):
            signer["serial"] = l.split(":", 1)[1].strip()
        elif l.startswith("Valid from:"):
            parts = l.split("until:")
            signer["valid_from"] = parts[0].split(":", 1)[1].strip() if ":" in parts[0] else parts[0].strip()
            if len(parts) > 1:
                signer["valid_until"] = parts[1].strip()
        elif l.startswith("SHA1:") or l.startswith("SHA1 "):
            signer["sha1"] = l.split(":", 1)[1].strip() if ":" in l else l
        elif l.startswith("SHA256:") or l.startswith("SHA256 "):
            signer["sha256"] = l.split(":", 1)[1].strip() if ":" in l else l
        elif "Signature algorithm" in l:
            signer["algo"] = l.split(":", 1)[-1].strip() if ":" in l else l
        elif "Public Key Algorithm" in l:
            signer["key_algo"] = l.split(":", 1)[-1].strip() if ":" in l else l
    return signer


def get_signing_info(path):
    signer = {}
    # 1) v1 JAR signature via keytool
    if KEYTOOL:
        try:
            r = subprocess.run([KEYTOOL, "-printcert", "-jarfile", path],
                               capture_output=True, text=True, timeout=60)
            out = r.stdout + "\n" + r.stderr
            if "Owner:" in out:
                signer = _parse_keytool_output(out)
                if signer.get("owner"):
                    return signer
        except Exception:
            pass

    # 2) v2/v3 only: use apksigner to extract cert PEM, then keytool
    if APKSIGNER:
        try:
            r = subprocess.run([APKSIGNER, "verify", "--print-certs-pem", path],
                               capture_output=True, text=True, timeout=120)
            out = r.stdout + "\n" + r.stderr
            # extract first PEM block
            pem = None
            if "-----BEGIN CERTIFICATE-----" in out:
                start = out.index("-----BEGIN CERTIFICATE-----")
                end = out.index("-----END CERTIFICATE-----", start) + len("-----END CERTIFICATE-----")
                pem = out[start:end]
            if pem:
                tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
                tmp.write(pem.encode())
                tmp.close()
                try:
                    r2 = subprocess.run([KEYTOOL, "-printcert", "-file", tmp.name],
                                       capture_output=True, text=True, timeout=60)
                    out2 = r2.stdout + "\n" + r2.stderr
                    if "Owner:" in out2:
                        signer = _parse_keytool_output(out2)
                finally:
                    try:
                        os.unlink(tmp.name)
                    except Exception:
                        pass
            # fallback: parse apksigner summary
            if not signer.get("owner"):
                for line in out.splitlines():
                    if "certificate DN:" in line:
                        signer.setdefault("owner", line.split(":", 1)[-1].strip() if ":" in line else line.strip())
                    elif "SHA-256 digest:" in line:
                        signer.setdefault("sha256", line.split(":", 1)[-1].strip())
                    elif "SHA-1 digest:" in line:
                        signer.setdefault("sha1", line.split(":", 1)[-1].strip())
        except Exception:
            pass

    # 3) last resort: apksigner --print-certs (no pem)
    if not signer.get("owner") and APKSIGNER:
        try:
            r = subprocess.run([APKSIGNER, "verify", "--print-certs", path],
                               capture_output=True, text=True, timeout=120)
            out = r.stdout + "\n" + r.stderr
            for line in out.splitlines():
                if "certificate DN:" in line:
                    signer.setdefault("owner", line.split(":", 1)[-1].strip())
                elif "SHA-256 digest:" in line:
                    signer.setdefault("sha256", line.split(":", 1)[-1].strip())
                elif "SHA-1 digest:" in line:
                    signer.setdefault("sha1", line.split(":", 1)[-1].strip())
                elif "MD5 digest:" in line:
                    signer.setdefault("md5", line.split(":", 1)[-1].strip())
        except Exception:
            pass

    return signer


def parse_apk(path):
    details = {
        "path": path,
        "name": "",
        "package": "",
        "version_name": "",
        "version_code": "",
        "min_sdk": "",
        "target_sdk": "",
        "permissions": [],
        "icon_path": "",
        "size": os.path.getsize(path),
        "signer": {},
    }
    icon_img = None
    if AAPT:
        try:
            r = subprocess.run([AAPT, "dump", "badging", path],
                               capture_output=True, text=True, timeout=60)
            for line in r.stdout.splitlines():
                if line.startswith("package:"):
                    for part in line.split():
                        if part.startswith("name="):
                            details["package"] = part.split("=", 1)[1].strip("'")
                        elif part.startswith("versionCode="):
                            details["version_code"] = part.split("=", 1)[1].strip("'")
                        elif part.startswith("versionName="):
                            details["version_name"] = part.split("=", 1)[1].strip("'")
                elif line.startswith("application-label:"):
                    details["name"] = line.split(":", 1)[1].strip().strip("'")
                elif line.startswith("application:"):
                    for part in line.split():
                        if part.startswith("label="):
                            lbl = part.split("=", 1)[1].strip("'")
                            if lbl and not details["name"]:
                                details["name"] = lbl
                        elif part.startswith("icon="):
                            details["icon_path"] = part.split("=", 1)[1].strip("'")
                elif line.startswith("sdkVersion:"):
                    details["min_sdk"] = line.split(":", 1)[1].strip().strip("'")
                elif line.startswith("targetSdkVersion:"):
                    details["target_sdk"] = line.split(":", 1)[1].strip().strip("'")
                elif line.startswith("uses-permission:"):
                    perm = line.split("name=", 1)[-1].strip().strip("'")
                    if perm:
                        details["permissions"].append(perm)
        except Exception as e:
            details["parse_error"] = str(e)

    # signing info
    details["signer"] = get_signing_info(path)

    # icon bytes
    icon_bytes = None
    try:
        ip = details.get("icon_path")
        if ip:
            with zipfile.ZipFile(path) as zf:
                if ip in zf.namelist():
                    icon_bytes = zf.read(ip)
    except Exception:
        icon_bytes = None

    # fallback icon search if not a usable image
    if icon_bytes is None:
        try:
            with zipfile.ZipFile(path) as zf:
                candidates = []
                for info in zf.infolist():
                    name = info.filename
                    if not name.lower().endswith(".png"):
                        continue
                    low = name.lower()
                    if "notify_panel" in low or "notification" in low:
                        continue
                    score = 0
                    if "ic_launcher" in low or "icon" in low:
                        score += 10
                    if "mipmap" in low:
                        score += 5
                    # density hint
                    for dens in ("xxxhdpi", "xxhdpi", "xhdpi", "hdpi", "mdpi"):
                        if dens in low:
                            score += {"xxxhdpi": 6, "xxhdpi": 5, "xhdpi": 4, "hdpi": 3, "mdpi": 2}[dens]
                            break
                    candidates.append((score, info.file_size, name))
                if candidates:
                    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
                    icon_bytes = zf.read(candidates[0][2])
        except Exception:
            icon_bytes = None

    if not details["name"]:
        details["name"] = Path(path).stem
    return details, icon_bytes


# ---------------- B4A Bridge client ----------------
class BridgeClient:
    def __init__(self):
        self.sock = None
        self.reader_thread = None
        self.keepalive_thread = None
        self.running = False
        self.lock = threading.Lock()
        self.send_lock = threading.Lock()
        self.on_status = None
        self.on_device = None
        self.on_progress = None
        self.on_log = None
        self.ping_event = threading.Event()

    def log(self, msg):
        if self.on_status:
            self.on_status(msg)

    def connect(self, ip, port):
        self.disconnect()
        try:
            s = socket.create_connection((ip, port), timeout=8)
            s.settimeout(None)
            self.sock = s
            self.running = True
            self.reader_thread = threading.Thread(target=self._reader, daemon=True)
            self.reader_thread.start()
            self.keepalive_thread = threading.Thread(target=self._keepalive, daemon=True)
            self.keepalive_thread.start()
            state["sock"] = s
            state["connected"] = True
            state["device_ip"] = ip
            self.log(f"Connected to {ip}:{port}")
            return True, "Connected"
        except Exception as e:
            state["connected"] = False
            state["sock"] = None
            return False, str(e)

    def disconnect(self):
        try:
            self.stop_logcat()
        except Exception:
            pass
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        self.sock = None
        state["sock"] = None
        state["connected"] = False
        state["device_name"] = ""
        if self.on_device:
            self.on_device("")

    def _keepalive(self):
        while self.running and self.sock is not None:
            try:
                self.send(bytes([1]))
            except Exception:
                break
            time.sleep(3)

    def send(self, payload):
        with self.send_lock:
            if self.sock is not None:
                send_prefixed(self.sock, payload)

    def _reader(self):
        sock = self.sock
        try:
            while self.running and sock is not None:
                header = recv_exact(sock, 4)
                length = struct.unpack("<I", header)[0]
                if length == 0 or length > 10_000_000:
                    raise ConnectionError("bad message length")
                payload = recv_exact(sock, length)
                if not payload:
                    continue
                cmd = payload[0]
                if cmd == 1:  # PING
                    # reply to keep connection alive
                    try:
                        self.send(bytes([1]))
                    except Exception:
                        pass
                    self.ping_event.set()
                    self.ping_event.clear()
                elif cmd == 5:
                    name = payload[1:].decode("utf-8", "replace")
                    state["device_name"] = name
                    if self.on_device:
                        self.on_device(name)
                    self.log(f"Device: {name}")
                elif cmd == 8:  # LOGCAT_DATA
                    try:
                        text = payload[1:].decode("utf-8", "replace")
                    except Exception:
                        text = repr(payload[1:])
                    if self.on_log:
                        self.on_log(text)
                elif cmd == 12:  # BRIDGE_LOG_PORT
                    port = payload[1:].decode("utf-8", "replace")
                    self.log(f"Device log UDP port: {port}")
                else:
                    pass
        except Exception as e:
            if self.running:
                self.log(f"Connection lost: {e}")
        finally:
            self.running = False
            state["connected"] = False
            state["sock"] = None

    def start_logcat(self, args=""):
        try:
            payload = bytes([6]) + args.encode("utf-8")
            self.send(payload)
        except Exception as e:
            self.log(f"start logcat failed: {e}")

    def stop_logcat(self):
        try:
            self.send(bytes([7]))
        except Exception as e:
            self.log(f"stop logcat failed: {e}")

    def send_apk(self, path, progress_cb=None, done_cb=None):
        if not state["connected"] or not self.sock:
            if done_cb:
                done_cb(False, "Not connected")
            return
        sock = self.sock
        try:
            total = os.path.getsize(path)
            self.send(bytes([14]) + struct.pack("<I", total))
            time.sleep(0.05)
            self.send(bytes([2]))
            time.sleep(0.05)

            sent = 0
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    self.send(bytes([3]) + chunk)
                    sent += len(chunk)
                    if progress_cb:
                        progress_cb(sent, total)
            self.send(bytes([4]))
            state["sending"] = False
            if done_cb:
                done_cb(True, "APK sent. Install prompt should appear on the device.")
        except Exception as e:
            state["sending"] = False
            if done_cb:
                done_cb(False, str(e))


def discover_devices(timeout=2.5, cb=None):
    devices = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(0.4)
        s.bind(("", 0))
        end = time.time() + timeout
        while time.time() < end:
            try:
                s.sendto(b"\x00", ("255.255.255.255", DISCOVERY_PORT))
            except Exception:
                pass
            try:
                while True:
                    data, addr = s.recvfrom(8192)
                    if data and len(data) >= 1 and data[0] == 2:
                        name = data[1:].decode("utf-8", "replace")
                        devices[addr[0]] = name
            except socket.timeout:
                pass
        s.close()
    except Exception:
        pass
    if cb:
        cb(devices)
    return devices


# ---------------- UI ----------------
class App:
    def __init__(self, root):
        self.root = root
        self.client = BridgeClient()
        self.client.on_status = self.append_log
        self.client.on_device = self.set_device_name
        self.client.on_progress = self.update_progress
        self.client.on_log = self.append_log

        root.title(APP_TITLE)
        root.geometry("960x840")
        root.minsize(900, 720)
        root.configure(bg=BG)

        self._tab_canvases = []
        self._build_ui()
        self.root.bind_all("<MouseWheel>", self._on_global_wheel)
        # auto discover on launch
        threading.Thread(target=self._discover_worker, daemon=True).start()

    def _build_ui(self):
        # Header with gradient bar
        header_canvas = tk.Canvas(self.root, height=96, bg=BG, highlightthickness=0)
        header_canvas.pack(fill="x")
        # draw gradient
        for i in range(96):
            r = int(79 + (99-79)*i/96)
            g = int(70 + (102-70)*i/96)
            b = int(229 + (241-229)*i/96)
            color = f"#{r:02x}{g:02x}{b:02x}"
            header_canvas.create_line(0, i, 2000, i, fill=color)
        header_canvas.create_text(28, 30, text=APP_TITLE, anchor="w", fill="white",
                                  font=("Segoe UI", 22, "bold"))
        header_canvas.create_text(28, 62, text="Connect to B4A-Bridge, drop an APK, review details, then send to your phone.",
                                  anchor="w", fill="#e0e7ff", font=("Segoe UI", 10))

        # Footer with GitHub link (packed first so it stays at the bottom)
        footer = tk.Frame(self.root, bg=BG)
        footer.pack(side="bottom", fill="x", padx=20, pady=(0, 8))
        gh_label = tk.Label(footer, text="GitHub: https://github.com/chehresay", bg=BG, fg=ACCENT,
                            font=("Segoe UI", 9, "underline"), cursor="hand2")
        gh_label.pack(side="right")
        gh_label.bind("<Button-1>", lambda e: __import__("webbrowser").open("https://github.com/chehresay"))
        tk.Label(footer, text="B4A Bridge APK Sender", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")

        # Tabs so all sections fit on small monitors
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(12, 8))
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=CARD2, foreground=MUTED,
                        padding=(16, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", ACCENT)],
                  foreground=[("selected", "white")])
        self.connection_tab = self._scrollable_tab("🔌 Connection")
        self.apk_tab = self._scrollable_tab("📦 APK")
        self.send_tab = self._scrollable_tab("🚀 Send & Log")
        self.adb_tab = self._scrollable_tab("📱 ADB Log")
        self.proxy_tab = self._scrollable_tab("🌐 Proxy")

        # Connection card
        conn = self._card(self.connection_tab, "Connection")
        conn.pack(fill="x", padx=28, pady=8)

        row = tk.Frame(conn, bg=CARD)
        row.pack(fill="x", pady=4)

        tk.Label(row, text="Device IP", bg=CARD, fg=MUTED, font=("Segoe UI", 10)).grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.ip_var = tk.StringVar(value="")
        self.ip_entry = tk.Entry(row, textvariable=self.ip_var, bg=CARD2, fg=TEXT, insertbackground=TEXT,
                                 relief="flat", font=("Segoe UI", 11), width=22, highlightthickness=1,
                                 highlightbackground=BORDER, highlightcolor=ACCENT)
        self.ip_entry.grid(row=1, column=0, sticky="w", ipady=6, padx=(0, 12))

        tk.Label(row, text="Port", bg=CARD, fg=MUTED, font=("Segoe UI", 10)).grid(row=0, column=1, sticky="w", padx=(0, 8))
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        self.port_entry = tk.Entry(row, textvariable=self.port_var, bg=CARD2, fg=TEXT, insertbackground=TEXT,
                                   relief="flat", font=("Segoe UI", 11), width=8, highlightthickness=1,
                                   highlightbackground=BORDER, highlightcolor=ACCENT)
        self.port_entry.grid(row=1, column=1, sticky="w", ipady=6, padx=(0, 12))

        self.refresh_btn = self._button(row, "Refresh", self.on_discover, secondary=True)
        self.refresh_btn.grid(row=1, column=2, padx=(0, 8))
        self.connect_btn = self._button(row, "Connect", self.on_connect)
        self.connect_btn.grid(row=1, column=3, padx=(0, 8))
        self.disconnect_btn = self._button(row, "Disconnect", self.on_disconnect, secondary=True)
        self.disconnect_btn.grid(row=1, column=4)

        # Network IP list (visible)
        list_frame = tk.Frame(conn, bg=CARD)
        list_frame.pack(fill="x", pady=(8, 2))
        tk.Label(list_frame, text="Network devices / IPs", bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        lb_wrap = tk.Frame(list_frame, bg=CARD2, highlightthickness=1, highlightbackground=BORDER)
        lb_wrap.pack(fill="x", pady=(4, 0))
        self.ip_listbox = tk.Listbox(lb_wrap, bg=CARD2, fg=TEXT, font=("Segoe UI", 10), height=4,
                                     selectbackground=ACCENT, selectforeground="white", relief="flat", bd=0,
                                     activestyle="none", exportselection=False)
        sb = tk.Scrollbar(lb_wrap, orient="vertical", command=self.ip_listbox.yview, bg=CARD2)
        self.ip_listbox.config(yscrollcommand=sb.set)
        self.ip_listbox.pack(side="left", fill="both", expand=True, padx=6, pady=4)
        sb.pack(side="right", fill="y")
        self.ip_listbox.bind("<<ListboxSelect>>", self._on_ip_select)
        self.ip_listbox.bind("<Double-Button-1>", lambda e: self.on_connect())
        # show this PC's IPs immediately
        self._ip_list_entries = []
        for ip in self._local_ips():
            self._ip_list_entries.append(ip)
            self.ip_listbox.insert("end", f"{ip}  -  this PC")
        if self._ip_list_entries and not self.ip_var.get().strip():
            self.ip_var.set(self._ip_list_entries[0])
            self.ip_listbox.selection_set(0)

        status_row = tk.Frame(conn, bg=CARD)
        status_row.pack(fill="x", pady=(12, 2))
        self.status_dot = tk.Label(status_row, text="\u25cf", bg=CARD, fg=DANGER, font=("Segoe UI", 12))
        self.status_dot.pack(side="left")
        self.status_text = tk.Label(status_row, text="Disconnected", bg=CARD, fg=MUTED, font=("Segoe UI", 10))
        self.status_text.pack(side="left", padx=(6, 0))
        self.device_label = tk.Label(status_row, text="", bg=CARD, fg=TEXT, font=("Segoe UI", 10, "bold"))
        self.device_label.pack(side="right")

        # Drop zone
        drop_card = self._card(self.apk_tab, "APK File")
        drop_card.pack(fill="x", padx=28, pady=8)
        self.drop_zone = tk.Label(drop_card, text="⬇  Drag & drop an .apk file here\nor click to browse",
                                 bg=CARD2, fg=MUTED, font=("Segoe UI", 13),
                                 relief="flat", bd=0, height=6, cursor="hand2",
                                 highlightthickness=2, highlightbackground=BORDER, highlightcolor=ACCENT)
        self.drop_zone.pack(fill="x", pady=4, ipady=6)
        self.drop_zone.drop_target_register(DND_FILES)
        self.drop_zone.dnd_bind("<<Drop>>", self.on_drop)
        self.drop_zone.bind("<Button-1>", lambda e: self.browse_apk())
        browse_row = tk.Frame(drop_card, bg=CARD)
        browse_row.pack(fill="x", pady=(4, 2))
        self.browse_btn = self._button(browse_row, "Browse...", self.browse_apk, secondary=True)
        self.browse_btn.pack(side="left")
        self.apk_path_label = tk.Label(browse_row, text="No file selected", bg=CARD, fg=MUTED, font=("Segoe UI", 9))
        self.apk_path_label.pack(side="left", padx=12)

        # Details card
        details_card = self._card(self.apk_tab, "App Details")
        details_card.pack(fill="both", expand=True, padx=28, pady=8)

        self.details_frame = tk.Frame(details_card, bg=CARD)
        self.details_frame.pack(fill="both", expand=True)

        self.icon_label = tk.Label(self.details_frame, bg=CARD)
        self.icon_label.pack(side="left", anchor="n", padx=(0, 18), pady=8)

        self.details_text = tk.Text(self.details_frame, bg=CARD2, fg=TEXT, font=("Consolas", 10),
                                    relief="flat", height=12, wrap="word", state="disabled",
                                    highlightthickness=1, highlightbackground=BORDER, padx=10, pady=8)
        self.details_text.pack(side="left", fill="both", expand=True, pady=8)

        # Send card
        send_card = self._card(self.send_tab, "Send")
        send_card.pack(fill="x", padx=28, pady=8)
        send_row = tk.Frame(send_card, bg=CARD)
        send_row.pack(fill="x")
        self.send_btn = self._button(send_row, "Send APK to Phone", self.on_send)
        self.send_btn.pack(side="left")
        self.progress = ttk.Progressbar(send_row, mode="determinate", length=360, maximum=100)
        self.progress.pack(side="left", padx=16, fill="x", expand=True)
        self.progress_label = tk.Label(send_row, text="0%", bg=CARD, fg=MUTED, font=("Segoe UI", 9), width=6)
        self.progress_label.pack(side="left")

        # Log
        log_card = self._card(self.send_tab, "Live Log")
        log_card.pack(fill="x", padx=28, pady=(8, 18))
        # Live log toolbar
        toolbar = tk.Frame(log_card, bg=CARD)
        toolbar.pack(fill="x", pady=(0, 6))
        tk.Label(toolbar, text="Filter", bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        self.log_filter_var = tk.StringVar(value="")
        self.log_filter_entry = tk.Entry(toolbar, textvariable=self.log_filter_var, bg=CARD2, fg=TEXT,
                                        insertbackground=TEXT, relief="flat", font=("Segoe UI", 9), width=24,
                                        highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT)
        self.log_filter_entry.pack(side="left", padx=(6, 12), ipady=3)
        self.log_filter_var.trace_add("write", lambda *a: self._apply_log_filter())
        self.log_level_var = tk.StringVar(value="ALL")
        level_cb = ttk.Combobox(toolbar, textvariable=self.log_level_var, values=["ALL", "V", "D", "I", "W", "E"],
                                width=5, font=("Segoe UI", 9), state="readonly")
        level_cb.pack(side="left", padx=(0, 12))
        level_cb.bind("<<ComboboxSelected>>", lambda e: self._apply_log_filter())
        self.log_autoscroll_var = tk.BooleanVar(value=True)
        tk.Checkbutton(toolbar, text="Auto-scroll", variable=self.log_autoscroll_var, bg=CARD, fg=TEXT,
                       selectcolor=CARD2, activebackground=CARD, font=("Segoe UI", 9)).pack(side="left", padx=(0, 12))
        self.log_pause_var = tk.BooleanVar(value=False)
        tk.Checkbutton(toolbar, text="Pause", variable=self.log_pause_var, bg=CARD, fg=TEXT,
                       selectcolor=CARD2, activebackground=CARD, font=("Segoe UI", 9)).pack(side="left", padx=(0, 12))
        self._button(toolbar, "Clear", self._clear_log, secondary=True).pack(side="right")
        self._button(toolbar, "Save", self._save_log, secondary=True).pack(side="right", padx=(0, 8))

        log_wrap = tk.Frame(log_card, bg=CARD2, highlightthickness=1, highlightbackground=BORDER)
        log_wrap.pack(fill="both", expand=True, pady=(0, 8))
        self.log_text = tk.Text(log_wrap, bg=TERMINAL_BG, fg=TERMINAL_FG, font=("Consolas", 10), height=16,
                                relief="flat", padx=10, pady=8, wrap="none", insertbackground=TERMINAL_FG)
        log_sb_y = tk.Scrollbar(log_wrap, orient="vertical", command=self.log_text.yview)
        log_sb_x = tk.Scrollbar(log_wrap, orient="horizontal", command=self.log_text.xview)
        self.log_text.config(yscrollcommand=log_sb_y.set, xscrollcommand=log_sb_x.set)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        log_sb_y.grid(row=0, column=1, sticky="ns")
        log_sb_x.grid(row=1, column=0, sticky="ew")
        log_wrap.rowconfigure(0, weight=1)
        log_wrap.columnconfigure(0, weight=1)
        self.log_text.tag_config("err", foreground="#f87171")
        self.log_text.tag_config("warn", foreground="#fbbf24")
        self.log_text.tag_config("net", foreground="#60a5fa")
        self.log_text.tag_config("normal", foreground=TERMINAL_FG)

        # ---- ADB Log tab ----
        adb_card = self._card(self.adb_tab, "ADB Logcat")
        adb_card.pack(fill="both", expand=True, padx=4, pady=8)
        adb_top = tk.Frame(adb_card, bg=CARD)
        adb_top.pack(fill="x", pady=4)
        tk.Label(adb_top, text="Device", bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        self.adb_device_var = tk.StringVar(value="")
        self.adb_device_combo = ttk.Combobox(adb_top, textvariable=self.adb_device_var, width=28, font=("Segoe UI", 9))
        self.adb_device_combo.pack(side="left", padx=6)
        self._button(adb_top, "Refresh", self._adb_refresh_devices, secondary=True).pack(side="left", padx=4)
        self._button(adb_top, "Start Logcat", self._adb_start, secondary=False).pack(side="left", padx=4)
        self._button(adb_top, "Stop", self._adb_stop, secondary=True).pack(side="left", padx=4)
        tk.Label(adb_top, text="Filter", bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(12, 4))
        self.adb_filter_var = tk.StringVar(value="")
        tk.Entry(adb_top, textvariable=self.adb_filter_var, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                 font=("Segoe UI", 9), width=20, highlightthickness=1, highlightbackground=BORDER).pack(side="left", ipady=3)
        adb_wrap = tk.Frame(adb_card, bg=CARD2, highlightthickness=1, highlightbackground=BORDER)
        adb_wrap.pack(fill="both", expand=True, pady=4)
        self.adb_text = tk.Text(adb_wrap, bg=TERMINAL_BG, fg=TERMINAL_FG, font=("Consolas", 10), wrap="none",
                                insertbackground=TERMINAL_FG)
        adb_sb_y = tk.Scrollbar(adb_wrap, orient="vertical", command=self.adb_text.yview)
        adb_sb_x = tk.Scrollbar(adb_wrap, orient="horizontal", command=self.adb_text.xview)
        self.adb_text.config(yscrollcommand=adb_sb_y.set, xscrollcommand=adb_sb_x.set)
        self.adb_text.grid(row=0, column=0, sticky="nsew")
        adb_sb_y.grid(row=0, column=1, sticky="ns")
        adb_sb_x.grid(row=1, column=0, sticky="ew")
        adb_wrap.rowconfigure(0, weight=1)
        adb_wrap.columnconfigure(0, weight=1)
        # adb over wifi connect helper
        adb_conn = tk.Frame(adb_card, bg=CARD)
        adb_conn.pack(fill="x", pady=(0, 6))
        # Pairing row (Android 11+ wireless debugging)
        pair_row = tk.Frame(adb_conn, bg=CARD)
        pair_row.pack(fill="x", pady=2)
        tk.Label(pair_row, text="Pair (Android 11+):", bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.adb_pair_addr = tk.StringVar(value="")
        tk.Entry(pair_row, textvariable=self.adb_pair_addr, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                 font=("Segoe UI", 9), width=22, highlightthickness=1, highlightbackground=BORDER).pack(side="left", padx=6, ipady=3)
        tk.Label(pair_row, text="code", bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        self.adb_pair_code = tk.StringVar(value="")
        tk.Entry(pair_row, textvariable=self.adb_pair_code, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                 font=("Segoe UI", 9), width=8, highlightthickness=1, highlightbackground=BORDER).pack(side="left", padx=6, ipady=3)
        self._button(pair_row, "Pair", self._adb_pair, secondary=True).pack(side="left", padx=4)
        # Connect row
        conn_row = tk.Frame(adb_conn, bg=CARD)
        conn_row.pack(fill="x", pady=2)
        tk.Label(conn_row, text="Connect:", bg=CARD, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.adb_wifi_ip = tk.StringVar(value="")
        tk.Entry(conn_row, textvariable=self.adb_wifi_ip, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                 font=("Segoe UI", 9), width=22, highlightthickness=1, highlightbackground=BORDER).pack(side="left", padx=6, ipady=3)
        self._button(conn_row, "adb connect", self._adb_wifi_connect, secondary=True).pack(side="left", padx=4)
        tk.Label(conn_row, text="IP or IP:port (default 5555)", bg=CARD, fg=MUTED, font=("Segoe UI", 8)).pack(side="left", padx=6)
        self.adb_text.tag_config("err", foreground="#dc2626")
        self.adb_proc = None
        self.adb_thread = None
        self._adb_refresh_devices()

        # ---- Proxy tab ----
        proxy_card = self._card(self.proxy_tab, "Network Proxy (mitmproxy)")
        proxy_card.pack(fill="x", padx=4, pady=8)
        proxy_top = tk.Frame(proxy_card, bg=CARD)
        proxy_top.pack(fill="x", pady=4)
        tk.Label(proxy_top, text="Listen port", bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        self.proxy_port_var = tk.StringVar(value="8888")
        tk.Entry(proxy_top, textvariable=self.proxy_port_var, bg=CARD2, fg=TEXT, insertbackground=TEXT, relief="flat",
                 font=("Segoe UI", 9), width=6, highlightthickness=1, highlightbackground=BORDER).pack(side="left", padx=6, ipady=3)
        self._button(proxy_top, "Start mitmweb", self._proxy_start, secondary=False).pack(side="left", padx=4)
        self._button(proxy_top, "Stop", self._proxy_stop, secondary=True).pack(side="left", padx=4)
        self._button(proxy_top, "Open Web UI", self._proxy_open, secondary=True).pack(side="left", padx=4)
        self.proxy_status = tk.Label(proxy_card, text="Stopped", bg=CARD, fg=MUTED, font=("Segoe UI", 9))
        self.proxy_status.pack(anchor="w", pady=2)
        info = tk.Text(proxy_card, bg=CARD2, fg=TEXT, font=("Segoe UI", 9), height=8, relief="flat", wrap="word")
        info.pack(fill="x", pady=4)
        info.insert("end", "Steps to see all network requests of any app:\n")
        info.insert("end", "1. Start mitmweb here.\n")
        info.insert("end", "2. On the phone: Wi-Fi settings -> Proxy -> Manual, host = this PC IP, port = listen port.\n")
        info.insert("end", "3. Open http://mitm.it on the phone and install the mitmproxy certificate.\n")
        info.insert("end", "4. Run the app on the phone. All GET/POST requests appear in mitmweb.\n")
        info.insert("end", "5. Click 'Open Web UI' to view flows.\n")
        info.config(state="disabled")
        self.proxy_proc = None
        self.proxy_url = "http://127.0.0.1:8081"

        # ttk style
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("TCombobox", fieldbackground=CARD2, background=CARD2, foreground=TEXT,
                        bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
        style.map("TCombobox", fieldbackground=[("readonly", CARD2)], foreground=[("readonly", TEXT)])
        style.configure("TProgressbar", troughcolor=CARD2, background=ACCENT, bordercolor=CARD2)

    def _scrollable_tab(self, title):
        outer = tk.Frame(self.notebook, bg=BG)
        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=BG)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        # keep inner width matching canvas
        def _resize(e):
            canvas.itemconfig(window_id, width=e.width)
        canvas.bind("<Configure>", _resize)
        self._tab_canvases.append(canvas)
        self.notebook.add(outer, text=title)
        return inner

    def _on_global_wheel(self, event):
        try:
            x, y = event.x_root, event.y_root
            w = self.root.winfo_containing(x, y)
        except Exception:
            w = None
        # log widget scrolls itself
        if w is not None and (w is self.log_text or str(w).startswith(str(self.log_text))):
            self.log_text.yview_scroll(int(-1 * (event.delta / 120)), "units")
            return "break"
        # find owning tab canvas
        if w is not None:
            for c in self._tab_canvases:
                try:
                    if c.winfo_containing(x - c.winfo_rootx(), y - c.winfo_rooty()) is not None:
                        c.yview_scroll(int(-1 * (event.delta / 120)), "units")
                        return "break"
                except Exception:
                    continue
        return None

    def _card(self, parent, title):
        outer = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        # subtle shadow line
        hdr = tk.Frame(outer, bg=CARD)
        hdr.pack(fill="x", padx=16, pady=(14, 6))
        tk.Label(hdr, text=title, bg=CARD, fg=TEXT, font=("Segoe UI", 12, "bold")).pack(side="left")
        # accent underline
        tk.Frame(outer, bg=ACCENT, height=2).pack(fill="x", padx=16, pady=(0, 8))
        return outer

    def _button(self, parent, text, cmd, secondary=False):
        bg = CARD if secondary else ACCENT
        fg = ACCENT if secondary else "white"
        hover = CARD2 if secondary else ACCENT2
        btn = tk.Label(parent, text=text, bg=bg, fg=fg, font=("Segoe UI", 10, "bold"),
                       padx=18, pady=9, cursor="hand2", relief="flat",
                       highlightthickness=1, highlightbackground=(BORDER if secondary else ACCENT))
        btn.bind("<Button-1>", lambda e: cmd())
        btn.bind("<Enter>", lambda e: btn.config(bg=hover))
        btn.bind("<Leave>", lambda e: btn.config(bg=bg))
        return btn

    # ---------- Actions ----------
    def append_log(self, msg):
        self.root.after(0, lambda: self._append_log(msg))

    def _append_log(self, msg):
        if not hasattr(self, "_log_lines"):
            self._log_lines = []
        ts = time.strftime('%H:%M:%S')
        line = f"[{ts}] {msg}"
        self._log_lines.append(line)
        if getattr(self, "log_pause_var", None) and self.log_pause_var.get():
            return
        if not self._log_matches(line):
            return
        self.log_text.config(state="normal")
        tag = self._log_tag(line)
        self.log_text.insert("end", line + "\n", tag)
        if getattr(self, "log_autoscroll_var", None) and self.log_autoscroll_var.get():
            self.log_text.see("end")
        self.log_text.config(state="disabled")

    def _log_matches(self, line):
        flt = ""
        try:
            flt = self.log_filter_var.get().strip().lower()
        except Exception:
            flt = ""
        if flt and flt not in line.lower():
            return False
        lvl = "ALL"
        try:
            lvl = self.log_level_var.get()
        except Exception:
            lvl = "ALL"
        if lvl and lvl != "ALL":
            # level hint in line
            low = line.lower()
            if lvl == "E" and not any(k in low for k in ("error", "exception", "fail", "e/")):
                return False
            if lvl == "W" and not any(k in low for k in ("warn", "warning", "w/")):
                return False
        return True

    def _log_tag(self, line):
        low = line.lower()
        if any(k in low for k in ("error", "exception", "fail")):
            return "err"
        if any(k in low for k in ("warn",)):
            return "warn"
        if any(k in low for k in ("get ", "post ", "http", "request", "response")):
            return "net"
        return "normal"

    def _apply_log_filter(self):
        if not hasattr(self, "_log_lines"):
            return
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        for line in self._log_lines:
            if not self._log_matches(line):
                continue
            tag = self._log_tag(line)
            self.log_text.insert("end", line + "\n", tag)
        if getattr(self, "log_autoscroll_var", None) and self.log_autoscroll_var.get():
            self.log_text.see("end")
        self.log_text.config(state="disabled")

    def _clear_log(self):
        self._log_lines = []
        self.log_text.config(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.config(state="disabled")

    def _save_log(self):
        try:
            from tkinter import filedialog
            path = filedialog.asksaveasfilename(defaultextension=".txt",
                                                filetypes=[("Text", "*.txt"), ("All", "*.*")])
            if path:
                with open(path, "w", encoding="utf-8") as f:
                    f.write("\n".join(getattr(self, "_log_lines", [])))
                self.append_log(f"Log saved to {path}")
        except Exception as e:
            self.append_log(f"Save failed: {e}")

    def set_status(self, connected, text):
        color = SUCCESS if connected else DANGER
        self.status_dot.config(fg=color)
        self.status_text.config(text=text, fg=(SUCCESS if connected else MUTED))

    def set_device_name(self, name):
        self.root.after(0, lambda: self.device_label.config(text=name))

    def on_discover(self):
        self.append_log("Discovering devices on the network...")
        threading.Thread(target=self._discover_worker, daemon=True).start()

    def _discover_worker(self):
        devices = discover_devices(timeout=2.5)
        self.root.after(0, lambda: self._apply_discover_results(devices))

    def _local_ips(self):
        ips = []
        try:
            # hostname-based
            for info in socket.getaddrinfo(socket.gethostname(), None):
                ip = info[4][0]
                if ":" not in ip and ip not in ips and not ip.startswith("127."):
                    ips.append(ip)
        except Exception:
            pass
        # also parse ipconfig on Windows for all adapters
        try:
            import subprocess as _sp
            r = _sp.run(["ipconfig"], capture_output=True, text=True, timeout=10)
            for line in r.stdout.splitlines():
                if "IPv4" in line or "IP Address" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        ip = parts[-1].strip()
                        if ip and ":" not in ip and not ip.startswith("127.") and ip not in ips:
                            ips.append(ip)
        except Exception:
            pass
        if not ips:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ips.append(s.getsockname()[0])
                s.close()
            except Exception:
                pass
        return ips

    def _apply_discover_results(self, devices):
        self.ip_listbox.delete(0, "end")
        entries = []
        if devices:
            self.append_log(f"Found {len(devices)} device(s).")
            for ip, name in devices.items():
                entries.append((ip, f"{ip}  -  {name}  (B4A-Bridge)"))
        else:
            self.append_log("No B4A-Bridge device found. Showing this PC's network IPs.")
        # add local IPs as suggestions
        for ip in self._local_ips():
            entries.append((ip, f"{ip}  -  this PC"))
        # de-dup by ip keeping first
        seen = set()
        uniq = []
        for ip, label in entries:
            if ip in seen:
                continue
            seen.add(ip)
            uniq.append((ip, label))
        for ip, label in uniq:
            self.ip_listbox.insert("end", label)
        # store mapping on listbox via a parallel list
        self._ip_list_entries = [ip for ip, _ in uniq]
        if not self.ip_var.get().strip() and uniq:
            self.ip_var.set(uniq[0][0])
            self.ip_listbox.selection_set(0)

    def _on_ip_select(self, event=None):
        sel = self.ip_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        if hasattr(self, "_ip_list_entries") and idx < len(self._ip_list_entries):
            self.ip_var.set(self._ip_list_entries[idx])

    def on_connect(self):
        raw = self.ip_var.get().strip()
        ip = raw.split()[0] if raw else ""
        port_str = self.port_var.get().strip()
        if not ip:
            messagebox.showwarning("Missing IP", "Enter or select the device IP address.")
            return
        try:
            port = int(port_str)
        except ValueError:
            messagebox.showwarning("Bad port", "Port must be a number.")
            return
        self.append_log(f"Connecting to {ip}:{port} ...")
        threading.Thread(target=self._connect_worker, args=(ip, port), daemon=True).start()

    def _connect_worker(self, ip, port):
        ok, msg = self.client.connect(ip, port)
        if ok:
            self.root.after(0, lambda: self.set_status(True, "Connected"))
            self.root.after(0, lambda: self.append_log(msg))
            self.client.start_logcat("")
            self.root.after(0, lambda: self.append_log("Live device logs started."))
        else:
            self.root.after(0, lambda: self.set_status(False, "Disconnected"))
            self.root.after(0, lambda: self.append_log(f"Connect failed: {msg}"))

    def on_disconnect(self):
        try:
            self.client.stop_logcat()
        except Exception:
            pass
        self.client.disconnect()
        self.set_status(False, "Disconnected")
        self.append_log("Disconnected.")

    def browse_apk(self):
        path = filedialog.askopenfilename(title="Select APK",
                                         filetypes=[("Android APK", "*.apk"), ("All files", "*.*")])
        if path:
            self.load_apk(path)

    def on_drop(self, event):
        data = event.data
        paths = []
        i = 0
        cur = ""
        in_brace = False
        for ch in data:
            if ch == "{":
                in_brace = True
            elif ch == "}":
                in_brace = False
                paths.append(cur)
                cur = ""
            elif ch == " " and not in_brace:
                if cur:
                    paths.append(cur)
                    cur = ""
            else:
                cur += ch
        if cur:
            paths.append(cur)
        for p in paths:
            p = p.strip()
            if p.lower().endswith(".apk"):
                self.load_apk(p)
                break

    def load_apk(self, path):
        if not os.path.exists(path):
            messagebox.showerror("File not found", path)
            return
        self.apk_path_label.config(text=path, fg=TEXT)
        self.append_log(f"Loading APK: {path}")
        threading.Thread(target=self._load_apk_worker, args=(path,), daemon=True).start()

    def _load_apk_worker(self, path):
        details, icon_bytes = parse_apk(path)
        state["apk_path"] = path
        state["apk_details"] = details
        state["apk_icon"] = icon_bytes
        self.root.after(0, lambda: self._render_details(details, icon_bytes))

    def _render_details(self, d, icon_bytes):
        tkimg = None
        if icon_bytes:
            try:
                img = Image.open(io.BytesIO(icon_bytes)).convert("RGBA")
                # crop to square-ish by resizing
                img = img.resize((80, 80), Image.LANCZOS)
                tkimg = ImageTk.PhotoImage(img)
            except Exception:
                tkimg = None
        if tkimg is not None:
            self.icon_label.config(image=tkimg, text="")
            self.icon_label.image = tkimg
        else:
            self.icon_label.config(image="", text="\U0001F4F1", font=("Segoe UI", 44), fg=MUTED)

        self.details_text.config(state="normal")
        self.details_text.delete("1.0", "end")
        lines = []
        lines.append(f"App name:        {d.get('name','')}")
        lines.append(f"Package:         {d.get('package','')}")
        lines.append(f"Version name:    {d.get('version_name','')}")
        lines.append(f"Version code:    {d.get('version_code','')}")
        lines.append(f"Min SDK:         {d.get('min_sdk','')}")
        lines.append(f"Target SDK:      {d.get('target_sdk','')}")
        size = d.get("size", 0)
        lines.append(f"File size:       {size/1024/1024:.2f} MB ({size} bytes)")
        lines.append(f"Permissions:     {len(d.get('permissions', []))}")
        lines.append("")
        lines.append("Signing certificate:")
        s = d.get("signer", {}) or {}
        if s and (s.get("owner") or s.get("sha256") or s.get("sha1")):
            lines.append(f"  Owner:         {s.get('owner','')}")
            if s.get("issuer"):
                lines.append(f"  Issuer:        {s.get('issuer','')}")
            if s.get("serial"):
                lines.append(f"  Serial:        {s.get('serial','')}")
            if s.get("valid_from"):
                lines.append(f"  Valid from:    {s.get('valid_from','')}")
            if s.get("valid_until"):
                lines.append(f"  Valid until:   {s.get('valid_until','')}")
            if s.get("algo"):
                lines.append(f"  Algorithm:     {s.get('algo','')}")
            if s.get("key_algo"):
                lines.append(f"  Key:           {s.get('key_algo','')}")
            if s.get("sha1"):
                lines.append(f"  SHA1:          {s.get('sha1','')}")
            if s.get("sha256"):
                lines.append(f"  SHA256:        {s.get('sha256','')}")
            if s.get("md5"):
                lines.append(f"  MD5:           {s.get('md5','')}")
        else:
            lines.append("  (no signing info found)")
            if not KEYTOOL and not APKSIGNER:
                lines.append("  Install Android build-tools / JDK to read signing info.")
        if d.get("parse_error"):
            lines.append("")
            lines.append(f"Parse note: {d['parse_error']}")
        if d.get("permissions"):
            lines.append("")
            lines.append("Permissions list:")
            for p in d["permissions"]:
                lines.append(f"  - {p}")
        self.details_text.insert("end", "\n".join(lines))
        self.details_text.config(state="disabled")

    def update_progress(self, sent, total):
        self.root.after(0, lambda: self._update_progress(sent, total))

    def _update_progress(self, sent, total):
        pct = int(sent * 100 / total) if total else 0
        self.progress["value"] = pct
        self.progress_label.config(text=f"{pct}%")

    def on_send(self):
        path = state.get("apk_path")
        if not path:
            messagebox.showwarning("No APK", "Load an APK file first.")
            return
        if not state.get("connected"):
            messagebox.showwarning("Not connected", "Connect to the device first.")
            return
        if state.get("sending"):
            return
        state["sending"] = True
        self.progress["value"] = 0
        self.progress_label.config(text="0%")
        self.append_log(f"Sending {path} ...")
        threading.Thread(target=self._send_worker, args=(path,), daemon=True).start()

    def _send_worker(self, path):
        def progress(sent, total):
            self.update_progress(sent, total)
        def done(ok, msg):
            state["sending"] = False
            self.root.after(0, lambda: self.append_log(msg))
            if ok:
                self.root.after(0, lambda: self.progress.config(value=100))
                self.root.after(0, lambda: self.progress_label.config(text="100%"))
        self.client.send_apk(path, progress_cb=progress, done_cb=done)

    def _adb_pair(self):
        addr = self.adb_pair_addr.get().strip()
        code = self.adb_pair_code.get().strip()
        if not addr or not code or not ADB:
            return
        try:
            r = subprocess.run([ADB, "pair", addr, code], capture_output=True, text=True, timeout=20)
            self.append_log((r.stdout + r.stderr).strip())
        except Exception as e:
            self.append_log(f"adb pair failed: {e}")
        self._adb_refresh_devices()

    def _adb_wifi_connect(self):
        addr = self.adb_wifi_ip.get().strip()
        if not addr or not ADB:
            return
        if ":" not in addr:
            addr = f"{addr}:5555"
        try:
            r = subprocess.run([ADB, "connect", addr], capture_output=True, text=True, timeout=20)
            self.append_log((r.stdout + r.stderr).strip())
        except Exception as e:
            self.append_log(f"adb connect failed: {e}")
        self._adb_refresh_devices()

    def _adb_refresh_devices(self):
        if not ADB:
            self.adb_device_combo["values"] = ["adb not found"]
            return
        try:
            r = subprocess.run([ADB, "devices"], capture_output=True, text=True, timeout=10)
            devs = []
            for line in r.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "device":
                    devs.append(parts[0])
            self.adb_device_combo["values"] = devs if devs else ["no devices"]
            if devs:
                if (not self.adb_device_var.get().strip() or
                        self.adb_device_var.get().strip() not in devs):
                    self.adb_device_var.set(devs[0])
            else:
                self.adb_device_var.set("no devices")
        except Exception as e:
            self.append_log(f"adb devices failed: {e}")

    def _adb_start(self):
        if not ADB:
            self.append_log("adb not found.")
            return
        if getattr(self, "adb_proc", None) and self.adb_proc.poll() is None:
            self.append_log("adb logcat already running.")
            return
        dev = self.adb_device_var.get().strip()
        cmd = [ADB]
        if dev and dev not in ("no devices", "adb not found"):
            cmd += ["-s", dev]
        cmd += ["logcat"]
        try:
            self.adb_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except Exception as e:
            self.append_log(f"adb start failed: {e}")
            return
        self.append_log("adb logcat started.")
        self.adb_text.config(state="normal")
        self.adb_text.delete("1.0", "end")
        self.adb_text.config(state="disabled")
        self.adb_thread = threading.Thread(target=self._adb_reader, daemon=True)
        self.adb_thread.start()

    def _adb_reader(self):
        proc = self.adb_proc
        if not proc:
            return
        flt = ""
        try:
            for line in proc.stdout:
                flt = self.adb_filter_var.get().strip().lower()
                if flt and flt not in line.lower():
                    continue
                self.root.after(0, lambda l=line: self._adb_append(l))
        except Exception as e:
            self.root.after(0, lambda: self.append_log(f"adb read error: {e}"))

    def _adb_append(self, line):
        self.adb_text.config(state="normal")
        tag = "err" if any(k in line.lower() for k in ("error", "exception", "fatal")) else "normal"
        self.adb_text.insert("end", line, tag)
        self.adb_text.see("end")
        self.adb_text.config(state="disabled")

    def _adb_stop(self):
        if getattr(self, "adb_proc", None) and self.adb_proc.poll() is None:
            try:
                self.adb_proc.terminate()
            except Exception:
                pass
        self.adb_proc = None
        self.append_log("adb logcat stopped.")

    def _proxy_start(self):
        if not MITMWEB:
            self.append_log("mitmweb not found.")
            return
        if getattr(self, "proxy_proc", None) and self.proxy_proc.poll() is None:
            self.append_log("mitmweb already running.")
            return
        port = self.proxy_port_var.get().strip() or "8080"
        web_port = "8889"
        try:
            self.proxy_proc = subprocess.Popen([MITMWEB, "--listen-port", port, "--web-port", web_port],
                                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except Exception as e:
            self.append_log(f"mitmweb start failed: {e}")
            return
        # wait briefly and check it started
        time.sleep(2.5)
        if self.proxy_proc.poll() is not None:
            out = self.proxy_proc.communicate()[0]
            self.append_log(f"mitmweb failed to start: {out.strip()[:300]}")
            self.proxy_proc = None
            self.proxy_status.config(text="Failed to start", fg=DANGER)
            return
        self.proxy_url = f"http://127.0.0.1:{web_port}"
        self.proxy_status.config(text=f"Running on port {port} | Web UI: {self.proxy_url}", fg=SUCCESS)
        self.append_log(f"mitmweb started on port {port}.")

    def _proxy_stop(self):
        if getattr(self, "proxy_proc", None) and self.proxy_proc.poll() is None:
            try:
                self.proxy_proc.terminate()
            except Exception:
                pass
        self.proxy_proc = None
        self.proxy_status.config(text="Stopped", fg=MUTED)
        self.append_log("mitmweb stopped.")

    def _proxy_open(self):
        import webbrowser
        webbrowser.open(self.proxy_url)

    def run(self):
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.mainloop()

    def _on_close(self):
        try:
            self.client.disconnect()
        except Exception:
            pass
        self.root.destroy()


def main():
    root = TkinterDnD.Tk()
    app = App(root)
    app.run()


if __name__ == "__main__":
    main()
