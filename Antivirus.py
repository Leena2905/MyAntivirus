#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtGui import QFont, QIcon
import configparser
import webbrowser
import requests
import hashlib
import sys
import os
import json
import shutil
import time
from datetime import datetime

# virustotal_python is optional — used only when performing uploads
try:
    from virustotal_python import Virustotal
    _HAS_VIRUSTOTAL_PKG = True
except Exception:
    _HAS_VIRUSTOTAL_PKG = False

# ------------------------------------------------------------------------
# Paths & config
current_dir = os.path.abspath(os.path.dirname(__file__))
settings_file_path = os.path.join(current_dir, 'settings', 'settings.ini')
quarantine_dir = os.path.join(current_dir, 'quarantine')
quarantine_metadata = os.path.join(quarantine_dir, 'metadata.json')
res_icons_dir = os.path.join(current_dir, 'res', 'icons')

# default config
config = configparser.ConfigParser()
if os.path.exists(settings_file_path):
    try:
        config.read(settings_file_path)
    except Exception:
        config['-settings-'] = {}
else:
    config['-settings-'] = {
        'VirusTotalScan': 'True',
        'VirusTotalApiKey': '',
        'MetaDefenderScan': 'True',
        'MetaDefenderApiKey': '',
        'Style': 'Dark',
        'NeverUploadVT': 'False'
    }

# ensure quarantine folder exists and metadata file
os.makedirs(quarantine_dir, exist_ok=True)
if not os.path.exists(quarantine_metadata):
    with open(quarantine_metadata, 'w', encoding='utf-8') as f:
        json.dump({}, f, indent=2)

# Sample local signature files (optional)
SHA256_HASHES_pack1 = os.path.join(current_dir, 'hard_signatures', 'SHA256-Hashes_pack1.txt')
SHA256_HASHES_pack2 = os.path.join(current_dir, 'hard_signatures', 'SHA256-Hashes_pack2.txt')
SHA256_HASHES_pack3 = os.path.join(current_dir, 'hard_signatures', 'SHA256-Hashes_pack3.txt')

VERSION = "2.9"
DEV     = "Parimala"

Report_issues = "https://github.com/Leena2905/Python-Antivirus/issues/new"
meta_defender_api = "https://api.metadefender.com/v4/hash/"

# ------------------------------------------------------------------------
# Utility: safely load an icon if file exists
def load_icon(name, fallback=None):
    """
    name: filename inside res_icons_dir (e.g. 'home.svg')
    fallback: QIcon or None
    """
    try:
        path = os.path.join(res_icons_dir, name)
        if os.path.exists(path):
            return QIcon(path)
    except Exception:
        pass
    return fallback if fallback else QIcon()

# ------------------------------------------------------------------------
# Cloud query helpers
def query_virustotal_hash(file_hash, api_key, timeout=15):
    headers = {"x-apikey": api_key}
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    try:
        r = requests.get(url, headers=headers, timeout=timeout)
    except Exception as e:
        return 0, 0, [], f"vt_error:{e}"
    if r.status_code == 429:
        return 0, 0, ["[VirusTotal rate limited]"], "rate_limited"
    if r.status_code == 200:
        j = r.json()
        stats = j.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        results = j.get("data", {}).get("attributes", {}).get("last_analysis_results", {})
        malicious = stats.get("malicious", 0) if isinstance(stats.get("malicious", 0), int) else 0
        suspicious = stats.get("suspicious", 0) if isinstance(stats.get("suspicious", 0), int) else 0
        undetected = stats.get("undetected", 0) if isinstance(stats.get("undetected", 0), int) else 0
        detections = malicious + suspicious
        total = sum(v for v in [malicious, suspicious, undetected] if isinstance(v, int))
        flagged = []
        if isinstance(results, dict):
            for engine, entry in results.items():
                cat = entry.get("category", "")
                if cat in ("malicious", "suspicious"):
                    flagged.append(f"{engine}: {entry.get('result', '')}")
        return detections, total, flagged, ""
    if r.status_code == 404:
        return 0, 0, [], "not_found"
    return 0, 0, [], f"vt_http_{r.status_code}"

def query_metadefender_hash(file_hash, api_key, timeout=15):
    headers = {"apikey": api_key}
    url = meta_defender_api + file_hash
    try:
        r = requests.get(url, headers=headers, timeout=timeout)
    except Exception as e:
        return 0, 0, [], f"md_error:{e}"
    if r.status_code == 429:
        return 0, 0, ["[MetaDefender rate limited]"], "rate_limited"
    if r.status_code == 200:
        j = r.json()
        scan_results = j.get("scan_results", {})
        total_detected = scan_results.get("total_detected_avs", 0)
        total_avs = scan_results.get("total_avs", 0)
        details = scan_results.get("scan_details", {}) or {}
        flagged = []
        for engine, info in (details.items() if isinstance(details, dict) else []):
            threat = info.get("threat_found", "")
            if threat:
                flagged.append(f"{engine}: {threat}")
        return total_detected, total_avs, flagged, ""
    if r.status_code == 404:
        return 0, 0, [], "not_found"
    return 0, 0, [], f"md_http_{r.status_code}"

def combine_verdicts(local_flag, vt_tuple, md_tuple):
    engines = []
    details = {"vt": vt_tuple[3] if len(vt_tuple) > 3 else "", "md": md_tuple[3] if len(md_tuple) > 3 else ""}
    if local_flag:
        return "Malicious", ["Local signature DB"], details
    vt_det = vt_tuple[0] if vt_tuple else 0
    md_det = md_tuple[0] if md_tuple else 0
    detections = (vt_det or 0) + (md_det or 0)
    if vt_tuple and isinstance(vt_tuple[2], list) and vt_tuple[2]:
        engines.extend(vt_tuple[2])
    elif vt_tuple and vt_tuple[3] == "rate_limited":
        engines.append("[VirusTotal rate limited]")
    elif vt_tuple and isinstance(vt_tuple[3], str) and vt_tuple[3].startswith("vt_http"):
        engines.append(f"[VT HTTP {vt_tuple[3].split('_')[-1]}]")
    if md_tuple and isinstance(md_tuple[2], list) and md_tuple[2]:
        engines.extend(md_tuple[2])
    elif md_tuple and md_tuple[3] == "rate_limited":
        engines.append("[MetaDefender rate limited]")
    elif md_tuple and isinstance(md_tuple[3], str) and md_tuple[3].startswith("md_http"):
        engines.append(f"[MD HTTP {md_tuple[3].split('_')[-1]}]")
    if detections >= 3:
        return "Malicious", engines, details
    elif detections > 0:
        return "Suspicious", engines, details
    else:
        return "Clean", engines, details

# ------------------------------------------------------------------------
# Quarantine metadata helpers
def _load_quarantine_metadata():
    try:
        with open(quarantine_metadata, 'r', encoding='utf-8') as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}

def _save_quarantine_metadata(d):
    try:
        with open(quarantine_metadata, 'w', encoding='utf-8') as f:
            json.dump(d, f, indent=2)
    except Exception:
        pass

def move_to_quarantine(fullpath):
    if not os.path.exists(fullpath):
        return None
    try:
        base = os.path.basename(fullpath)
        ts = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        quarantined_name = f"{ts}__{base}"
        dest = os.path.join(quarantine_dir, quarantined_name)
        shutil.move(fullpath, dest)
        md = _load_quarantine_metadata()
        md[quarantined_name] = {
            "original_path": fullpath,
            "moved_at": ts
        }
        _save_quarantine_metadata(md)
        return dest
    except Exception:
        return None

def restore_from_quarantine(quarantined_name, target_path=None):
    md = _load_quarantine_metadata()
    if quarantined_name not in md:
        return False
    src = os.path.join(quarantine_dir, quarantined_name)
    if not os.path.exists(src):
        del md[quarantined_name]
        _save_quarantine_metadata(md)
        return False
    if target_path is None:
        target_path = md[quarantined_name].get("original_path", os.path.join(os.path.expanduser("~"), quarantined_name))
    try:
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        shutil.move(src, target_path)
        del md[quarantined_name]
        _save_quarantine_metadata(md)
        return True
    except Exception:
        return False

def delete_from_quarantine(quarantined_name):
    md = _load_quarantine_metadata()
    if quarantined_name not in md:
        return False
    path = os.path.join(quarantine_dir, quarantined_name)
    try:
        if os.path.exists(path):
            os.remove(path)
        del md[quarantined_name]
        _save_quarantine_metadata(md)
        return True
    except Exception:
        return False

# ------------------------------------------------------------------------
# Save settings
def SaveSettings(ui):
    api_key = ui.VirusTotalApiKey.text()
    MetaDefenderApiKey = ui.MetaDefenderApiKey.text()
    virus_total_scan = ui.UseVirusTotalApiCheckBox.isChecked()
    meta_defender_scan = ui.UseMetaDefenderApiCheckBox.isChecked()
    never_upload = ui.NeverUploadVTCheckBox.isChecked()
    if '-settings-' not in config:
        config['-settings-'] = {}
    config['-settings-']['VirusTotalScan'] = str(virus_total_scan)
    config['-settings-']['VirusTotalApiKey'] = str(api_key)
    config['-settings-']['MetaDefenderScan'] = str(meta_defender_scan)
    config['-settings-']['MetaDefenderApiKey'] = str(MetaDefenderApiKey)
    config['-settings-']['NeverUploadVT'] = str(never_upload)
    config['-settings-']['Style'] = 'Light' if ui.LightModeButton.text() == "Dark Mode" else 'Dark'
    os.makedirs(os.path.dirname(settings_file_path), exist_ok=True)
    with open(settings_file_path, 'w') as configfile:
        config.write(configfile)
    QtWidgets.QMessageBox.information(None, "Settings", "Settings saved.")

# ------------------------------------------------------------------------
# Worker thread for scanning
class ScanWorker(QtCore.QObject):
    finished = QtCore.pyqtSignal()
    progress = QtCore.pyqtSignal(int)
    result = QtCore.pyqtSignal(dict)
    status = QtCore.pyqtSignal(str)

    def __init__(self, filepath, settings):
        super().__init__()
        self.filepath = filepath
        self.settings = settings
        self._running = True

    def run(self):
        try:
            self.status.emit("Reading file & computing hash...")
            self.progress.emit(5)
            with open(self.filepath, "rb") as f:
                bytes_data = f.read()
                readable_hash = hashlib.sha256(bytes_data).hexdigest()

            result = {
                "file": os.path.basename(self.filepath),
                "path": self.filepath,
                "hash": readable_hash,
                "local_match": False,
                "vt": {"detections": 0, "total": 0, "engines": [], "status": ""},
                "md": {"detections": 0, "total": 0, "engines": [], "status": ""},
            }

            self.status.emit("Checking local signature DB...")
            self.progress.emit(12)

            def check_hash_list(hashfile, target_hash):
                if not os.path.exists(hashfile):
                    return False
                try:
                    with open(hashfile, 'r', encoding='utf-8', errors='ignore') as hf:
                        for line in hf:
                            if not line:
                                continue
                            if str(target_hash) == str(line.split(";")[0]).strip():
                                return True
                except Exception:
                    return False
                return False

            if check_hash_list(SHA256_HASHES_pack1, readable_hash) or \
               check_hash_list(SHA256_HASHES_pack2, readable_hash) or \
               check_hash_list(SHA256_HASHES_pack3, readable_hash):
                result["local_match"] = True

            vt_enabled = self.settings.get("vt_enabled", False)
            vt_api = self.settings.get("vt_api", "").strip()
            never_upload = self.settings.get("never_upload", False)
            md_enabled = self.settings.get("md_enabled", False)
            md_api = self.settings.get("md_api", "").strip()

            if vt_enabled and os.path.getsize(self.filepath) < 32000000:
                self.status.emit("Querying VirusTotal (by hash)...")
                self.progress.emit(30)
                if not vt_api:
                    result["vt"]["status"] = "no_api"
                else:
                    vt_dets, vt_total, vt_engines, vt_status = query_virustotal_hash(readable_hash, vt_api)
                    result["vt"]["detections"] = vt_dets
                    result["vt"]["total"] = vt_total
                    result["vt"]["engines"] = vt_engines
                    result["vt"]["status"] = vt_status

                    if vt_status == "not_found" and not never_upload:
                        if not _HAS_VIRUSTOTAL_PKG:
                            result["vt"]["status"] = "no_vt_pkg"
                        else:
                            try:
                                self.status.emit("Uploading to VirusTotal for analysis...")
                                self.progress.emit(45)
                                vtotal = Virustotal(API_KEY=vt_api)
                                files = {"file": (os.path.basename(self.filepath), open(os.path.abspath(self.filepath), "rb"))}
                                resp = vtotal.request("files", files=files, method="POST")
                                vt_id = resp.data.get("id")
                                attempts = 0
                                while attempts < 6:
                                    time.sleep(1.2)
                                    attempts += 1
                                    try:
                                        analysis = requests.get(f"https://www.virustotal.com/api/v3/analyses/{vt_id}",
                                                                headers={"x-apikey": vt_api}, timeout=10)
                                        if analysis.status_code == 200:
                                            analysis_json = analysis.json()
                                            stats = analysis_json.get("data", {}).get("attributes", {}).get("stats", {})
                                            vt_dets = stats.get("malicious", 0) + stats.get("suspicious", 0)
                                            vt_total = sum(v for v in [stats.get("malicious",0), stats.get("suspicious",0), stats.get("undetected",0)] if isinstance(v,int))
                                            result["vt"]["detections"] = vt_dets
                                            result["vt"]["total"] = vt_total
                                            break
                                    except Exception:
                                        pass
                            except Exception:
                                result["vt"]["status"] = "vt_upload_failed"

            self.progress.emit(70)

            if md_enabled:
                self.status.emit("Querying MetaDefender (by hash)...")
                self.progress.emit(80)
                if not md_api:
                    result["md"]["status"] = "no_api"
                else:
                    md_dets, md_total, md_engines, md_status = query_metadefender_hash(readable_hash, md_api)
                    result["md"]["detections"] = md_dets
                    result["md"]["total"] = md_total
                    result["md"]["engines"] = md_engines
                    result["md"]["status"] = md_status

            self.progress.emit(92)
            self.status.emit("Combining verdicts...")
            vt_tuple = (result["vt"]["detections"], result["vt"]["total"], result["vt"]["engines"], result["vt"]["status"])
            md_tuple = (result["md"]["detections"], result["md"]["total"], result["md"]["engines"], result["md"]["status"])
            final_status, engines, details = combine_verdicts(result["local_match"], vt_tuple, md_tuple)
            result["final_verdict"] = final_status
            result["flagged_engines"] = engines
            result["details"] = details
            self.progress.emit(100)
            self.status.emit("Done")
            self.result.emit(result)
        except Exception as e:
            self.status.emit(f"Scan failed: {e}")
            self.result.emit({"error": str(e)})
        finally:
            self.finished.emit()

# ------------------------------------------------------------------------
# UI
class Ui_MainWindow(object):
    def setupUi(self, MainWindow):
        MainWindow.setObjectName("MainWindow")
        MainWindow.resize(980, 560)
        MainWindow.setWindowTitle(f"-AntiVirus- [v{VERSION}] [dev; {DEV}]")
        # central widget & layout
        self.central = QtWidgets.QWidget(MainWindow)
        self.central.setObjectName("central")
        self.hlayout = QtWidgets.QHBoxLayout(self.central)
        self.hlayout.setContentsMargins(0, 0, 0, 0)
        self.hlayout.setSpacing(0)

        # ---- LEFT SIDEBAR ----
        self.sidebar = QtWidgets.QFrame(self.central)
        self.sidebar.setMinimumWidth(280)
        self.sidebar.setMaximumWidth(340)
        self.sidebar.setStyleSheet("background-color: #071018; color: #e6eef6;")
        self.sidebar_layout = QtWidgets.QVBoxLayout(self.sidebar)
        self.sidebar_layout.setContentsMargins(12, 12, 12, 12)
        self.sidebar_layout.setSpacing(8)

        # Title + logo
        title_layout = QtWidgets.QHBoxLayout()
        logo_icon = load_icon("logo.svg")
        if not logo_icon.isNull():
            lbl_logo = QtWidgets.QLabel()
            lbl_logo.setPixmap(logo_icon.pixmap(32, 32))
            title_layout.addWidget(lbl_logo)
        title_lbl = QtWidgets.QLabel("AntiVirus")
        title_lbl.setFont(QFont("Segoe UI", 18, QFont.Bold))
        title_layout.addWidget(title_lbl)
        title_layout.addStretch()
        self.sidebar_layout.addLayout(title_layout)

        # Navigation buttons with icons
        self.nav_home_btn = QtWidgets.QPushButton("  Home")
        self.nav_home_btn.setIcon(load_icon("home.svg"))
        self.nav_scan_btn = QtWidgets.QPushButton("  Scan file")
        self.nav_scan_btn.setIcon(load_icon("scan.svg"))
        self.nav_results_btn = QtWidgets.QPushButton("  Results")
        self.nav_results_btn.setIcon(load_icon("results.svg"))
        self.nav_settings_btn = QtWidgets.QPushButton("  Settings")
        self.nav_settings_btn.setIcon(load_icon("settings.svg"))
        for b in (self.nav_home_btn, self.nav_scan_btn, self.nav_results_btn, self.nav_settings_btn):
            b.setMinimumHeight(40)
            b.setCursor(QtCore.Qt.PointingHandCursor)
            b.setStyleSheet("QPushButton{background:transparent; color:#e6eef6; text-align:left; padding-left:8px;} QPushButton::hover{background:#0e2a33;}")

        self.sidebar_layout.addWidget(self.nav_home_btn)
        self.sidebar_layout.addWidget(self.nav_scan_btn)
        self.sidebar_layout.addWidget(self.nav_results_btn)
        self.sidebar_layout.addWidget(self.nav_settings_btn)

        # quick summary
        self.sidebar_layout.addSpacing(6)
        self.sidebar_layout.addWidget(QtWidgets.QLabel("Quick result"))
        self.summary_filename = QtWidgets.QLabel("File: -")
        self.summary_hash = QtWidgets.QLabel("Hash: -")
        self.summary_verdict = QtWidgets.QLabel("Verdict: -")
        self.summary_engines_count = QtWidgets.QLabel("Flagged engines: 0")
        for lbl in (self.summary_filename, self.summary_hash, self.summary_verdict, self.summary_engines_count):
            lbl.setStyleSheet("color:#cfe7ff;")
            self.sidebar_layout.addWidget(lbl)

        self.sidebar_layout.addStretch()

        # quick toggles
        self.sidebar_layout.addWidget(QtWidgets.QLabel("Quick settings"))
        self.quick_vt_checkbox = QtWidgets.QCheckBox("Enable VirusTotal (files <32MB)")
        self.quick_md_checkbox = QtWidgets.QCheckBox("Enable MetaDefender (hash)")
        self.quick_neverupload = QtWidgets.QCheckBox("Never auto-upload to VT")
        for cb in (self.quick_vt_checkbox, self.quick_md_checkbox, self.quick_neverupload):
            cb.setStyleSheet("color:#e6eef6;")
            self.sidebar_layout.addWidget(cb)

        # footer
        self.sidebar_layout.addSpacing(6)
        self.version_label = QtWidgets.QLabel(f"v{VERSION}")
        self.version_label.setStyleSheet("color:#8ea6b6;")
        self.sidebar_layout.addWidget(self.version_label, 0, QtCore.Qt.AlignLeft)

        # ---- RIGHT: PAGES ----
        self.pages = QtWidgets.QStackedWidget()
        self.pages.setStyleSheet("background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #0b2430, stop:1 #08202a); color: #e6eef6;")
        # Home page
        self.page_home = QtWidgets.QWidget()
        self.home_layout = QtWidgets.QVBoxLayout(self.page_home)
        self.home_layout.setContentsMargins(20, 20, 20, 20)
        self.home_title = QtWidgets.QLabel("Welcome")
        self.home_title.setFont(QFont("Segoe UI", 20, QFont.Bold))
        self.home_layout.addWidget(self.home_title)
        self.home_layout.addWidget(QtWidgets.QLabel("Use the Scan page to scan files. Results appear on the Results page."))
        self.home_layout.addStretch()

        # Scan page
        self.page_scan = QtWidgets.QWidget()
        scan_layout = QtWidgets.QVBoxLayout(self.page_scan)
        scan_layout.setContentsMargins(20, 20, 20, 20)
        scan_title = QtWidgets.QLabel("Scan a file")
        scan_title.setFont(QFont("Segoe UI", 16, QFont.Bold))
        scan_layout.addWidget(scan_title)
        self.select_file_btn = QtWidgets.QPushButton("Select a file to scan")
        self.select_file_btn.setMinimumHeight(44)
        scan_layout.addWidget(self.select_file_btn)
        scan_layout.addSpacing(8)
        self.progress_bar = QtWidgets.QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        scan_layout.addWidget(self.progress_bar)
        self.scan_status = QtWidgets.QLabel("Idle")
        scan_layout.addWidget(self.scan_status)
        scan_layout.addStretch()

        # Results page
        self.page_results = QtWidgets.QWidget()
        results_layout = QtWidgets.QVBoxLayout(self.page_results)
        results_layout.setContentsMargins(12, 12, 12, 12)

        # top: file info
        top_frame = QtWidgets.QFrame()
        top_layout = QtWidgets.QGridLayout(top_frame)
        top_layout.addWidget(QtWidgets.QLabel("File:"), 0, 0)
        self.result_file_label = QtWidgets.QLabel("-")
        top_layout.addWidget(self.result_file_label, 0, 1)
        top_layout.addWidget(QtWidgets.QLabel("Hash:"), 1, 0)
        self.result_hash_label = QtWidgets.QLabel("-")
        top_layout.addWidget(self.result_hash_label, 1, 1)
        top_layout.addWidget(QtWidgets.QLabel("Verdict:"), 2, 0)
        self.result_verdict_label = QtWidgets.QLabel("-")
        self.result_verdict_label.setFont(QFont("Segoe UI", 11, QFont.Bold))
        top_layout.addWidget(self.result_verdict_label, 2, 1)
        results_layout.addWidget(top_frame)

        # middle: service boxes + engine list
        mid_frame = QtWidgets.QFrame()
        mid_layout = QtWidgets.QHBoxLayout(mid_frame)
        # services
        service_frame = QtWidgets.QFrame()
        service_layout = QtWidgets.QVBoxLayout(service_frame)
        vt_label = QtWidgets.QLabel("VirusTotal")
        vt_label.setFont(QFont("Segoe UI", 10, QFont.Bold))
        service_layout.addWidget(vt_label)
        self.vt_counts_label = QtWidgets.QLabel("Detections: -")
        self.vt_status_label = QtWidgets.QLabel("Status: -")
        service_layout.addWidget(self.vt_counts_label)
        service_layout.addWidget(self.vt_status_label)
        md_label = QtWidgets.QLabel("MetaDefender")
        md_label.setFont(QFont("Segoe UI", 10, QFont.Bold))
        service_layout.addWidget(md_label)
        self.md_counts_label = QtWidgets.QLabel("Detections: -")
        self.md_status_label = QtWidgets.QLabel("Status: -")
        service_layout.addWidget(self.md_counts_label)
        service_layout.addWidget(self.md_status_label)
        service_layout.addStretch()
        mid_layout.addWidget(service_frame, 0)

        # engine list
        engines_frame = QtWidgets.QFrame()
        engines_layout = QtWidgets.QVBoxLayout(engines_frame)
        engines_layout.addWidget(QtWidgets.QLabel("Flagged engines (double-click to search / export):"))
        self.engines_list = QtWidgets.QListWidget()
        self.engines_list.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
        engines_layout.addWidget(self.engines_list)
        self.export_engines_btn = QtWidgets.QPushButton("Export flagged engines")
        engines_layout.addWidget(self.export_engines_btn)
        engines_layout.addStretch()
        mid_layout.addWidget(engines_frame, 1)

        results_layout.addWidget(mid_frame)
        results_layout.addStretch()

        # bottom actions
        bottom_frame = QtWidgets.QFrame()
        bottom_layout = QtWidgets.QHBoxLayout(bottom_frame)
        self.quarantine_btn = QtWidgets.QPushButton("Quarantine file")
        self.view_quarantine_btn = QtWidgets.QPushButton("View quarantine")
        bottom_layout.addWidget(self.quarantine_btn)
        bottom_layout.addWidget(self.view_quarantine_btn)
        bottom_layout.addStretch()
        results_layout.addWidget(bottom_frame)

        # Settings page
        self.page_settings = QtWidgets.QWidget()
        settings_layout = QtWidgets.QFormLayout(self.page_settings)
        self.UseVirusTotalApiCheckBox = QtWidgets.QCheckBox("Use VirusTotal API (files < 32MB)")
        self.VirusTotalApiKey = QtWidgets.QLineEdit()
        self.VirusTotalApiKey.setEchoMode(QtWidgets.QLineEdit.Password)
        self.UseMetaDefenderApiCheckBox = QtWidgets.QCheckBox("Use MetaDefender API (hash checks)")
        self.MetaDefenderApiKey = QtWidgets.QLineEdit()
        self.MetaDefenderApiKey.setEchoMode(QtWidgets.QLineEdit.Password)
        self.NeverUploadVTCheckBox = QtWidgets.QCheckBox("Never auto-upload to VirusTotal (hash only)")
        self.LightModeButton = QtWidgets.QPushButton("Light Mode")
        self.SaveSettingsButton = QtWidgets.QPushButton("Save settings")
        settings_layout.addRow(self.UseVirusTotalApiCheckBox)
        settings_layout.addRow("VirusTotal API Key:", self.VirusTotalApiKey)
        settings_layout.addRow(self.UseMetaDefenderApiCheckBox)
        settings_layout.addRow("MetaDefender API Key:", self.MetaDefenderApiKey)
        settings_layout.addRow(self.NeverUploadVTCheckBox)
        settings_layout.addRow(self.LightModeButton, self.SaveSettingsButton)

        # Add pages to stacked widget
        self.pages.addWidget(self.page_home)
        self.pages.addWidget(self.page_scan)
        self.pages.addWidget(self.page_results)
        self.pages.addWidget(self.page_settings)

        # Compose main layout
        self.hlayout.addWidget(self.sidebar)
        self.hlayout.addWidget(self.pages)
        MainWindow.setCentralWidget(self.central)

        # Wire navigation
        self.nav_home_btn.clicked.connect(lambda: self.pages.setCurrentWidget(self.page_home))
        self.nav_scan_btn.clicked.connect(lambda: self.pages.setCurrentWidget(self.page_scan))
        self.nav_results_btn.clicked.connect(lambda: self.pages.setCurrentWidget(self.page_results))
        self.nav_settings_btn.clicked.connect(lambda: self.pages.setCurrentWidget(self.page_settings))

        # Buttons
        self.select_file_btn.clicked.connect(lambda: browseFiles(MainWindow, self))
        self.export_engines_btn.clicked.connect(lambda: self.export_engines_to_file())
        self.engines_list.itemDoubleClicked.connect(lambda item: self.open_engine_search(item.text()))
        self.quarantine_btn.clicked.connect(lambda: removeFile_or_quarantine(self, getattr(self, "_last_scanned_path", "")))
        self.view_quarantine_btn.clicked.connect(lambda: show_quarantine_dialog(MainWindow))
        self.SaveSettingsButton.clicked.connect(lambda: SaveSettings(self))
        self.LightModeButton.clicked.connect(lambda: self.toggle_light_mode())

        # quick sidebar toggles mirror settings
        self.quick_vt_checkbox.stateChanged.connect(lambda s: self.UseVirusTotalApiCheckBox.setChecked(bool(s)))
        self.quick_md_checkbox.stateChanged.connect(lambda s: self.UseMetaDefenderApiCheckBox.setChecked(bool(s)))
        self.quick_neverupload.stateChanged.connect(lambda s: self.NeverUploadVTCheckBox.setChecked(bool(s)))

        # Load persisted settings into UI
        VirustotalScan = config.get('-settings-', 'VirusTotalScan', fallback='True')
        api_key = config.get('-settings-', 'VirusTotalApiKey', fallback='')
        MetaDefenderScan = config.get('-settings-', 'MetaDefenderScan', fallback='True')
        MetaDefenderApiKey = config.get('-settings-', 'MetaDefenderApiKey', fallback='')
        style = config.get('-settings-', 'Style', fallback='Dark')
        never_upload = config.get('-settings-', 'NeverUploadVT', fallback='False')
        self.UseVirusTotalApiCheckBox.setChecked(True if VirustotalScan == 'True' else False)
        self.VirusTotalApiKey.setText(api_key)
        self.UseMetaDefenderApiCheckBox.setChecked(True if MetaDefenderScan == 'True' else False)
        self.MetaDefenderApiKey.setText(MetaDefenderApiKey)
        self.NeverUploadVTCheckBox.setChecked(True if never_upload == 'True' else False)
        self.quick_vt_checkbox.setChecked(self.UseVirusTotalApiCheckBox.isChecked())
        self.quick_md_checkbox.setChecked(self.UseMetaDefenderApiCheckBox.isChecked())
        self.quick_neverupload.setChecked(self.NeverUploadVTCheckBox.isChecked())

        # Threading members
        self._scan_thread = None
        self._scan_worker = None

    # UI helpers
    def update_sidebar_summary(self, result):
        fname = result.get("file", "-")
        h = result.get("hash", "-")
        verdict = result.get("final_verdict", "-")
        engines_count = len(result.get("flagged_engines", []) or [])
        self.summary_filename.setText(f"File: {fname}")
        self.summary_hash.setText(f"Hash: {h[:14]}...")
        self.summary_verdict.setText(f"Verdict: {verdict}")
        self.summary_engines_count.setText(f"Flagged engines: {engines_count}")

    def update_results_ui(self, result):
        self._last_scanned_path = result.get("path", "")
        self.result_file_label.setText(result.get("file", "-"))
        self.result_hash_label.setText(result.get("hash", "-"))
        verdict = result.get("final_verdict", "-")
        color = {"Malicious":"#ff6b6b","Suspicious":"#ffb86b","Clean":"#8be78b"}.get(verdict, "#cfe7ff")
        self.result_verdict_label.setText(verdict)
        self.result_verdict_label.setStyleSheet(f"color:{color}; font-weight:bold;")
        vt = result.get("vt", {})
        md = result.get("md", {})
        self.vt_counts_label.setText(f"Detections: {vt.get('detections','-')} / {vt.get('total','-')}")
        self.vt_status_label.setText(f"Status: {vt.get('status','-')}")
        self.md_counts_label.setText(f"Detections: {md.get('detections','-')} / {md.get('total','-')}")
        self.md_status_label.setText(f"Status: {md.get('status','-')}")
        self.engines_list.clear()
        engines = result.get("flagged_engines", []) or []
        if engines:
            for e in engines:
                self.engines_list.addItem(e)
        else:
            self.engines_list.addItem("No engines flagged this file.")
        self.update_sidebar_summary(result)

    def open_engine_search(self, text):
        q = requests.utils.requote_uri(text)
        url = f"https://www.google.com/search?q={q}"
        webbrowser.open_new(url)

    def export_engines_to_file(self):
        if self.engines_list.count() == 0:
            QtWidgets.QMessageBox.information(None, "Export", "No engines to export.")
            return
        fname, _ = QtWidgets.QFileDialog.getSaveFileName(None, "Export engines", os.path.expanduser("~"), "Text Files (*.txt)")
        if not fname:
            return
        try:
            with open(fname, 'w', encoding='utf-8') as f:
                for i in range(self.engines_list.count()):
                    f.write(self.engines_list.item(i).text() + "\n")
            QtWidgets.QMessageBox.information(None, "Export", f"Exported to {fname}")
        except Exception as e:
            QtWidgets.QMessageBox.critical(None, "Export", f"Failed to export: {e}")

    def toggle_light_mode(self):
        if self.LightModeButton.text() == "Light Mode":
            QtWidgets.QApplication.instance().setStyleSheet("")
            self.LightModeButton.setText("Dark Mode")
        else:
            app_style = """
            QWidget { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #0b2430, stop:1 #08202a); color: #e6eef6; font-family: Segoe UI; }
            QPushButton { background: #1f6f8b; border-radius: 6px; padding: 6px 8px; }
            QLineEdit { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.04); padding:6px; border-radius:6px; color:#e6eef6; }
            """
            QtWidgets.QApplication.instance().setStyleSheet(app_style)
            self.LightModeButton.setText("Light Mode")

# ------------------------------------------------------------------------
# Browse file & start scan (creates thread+worker)
def browseFiles(MainWindow, ui):
    file_tuple = QtWidgets.QFileDialog.getOpenFileName(MainWindow, "Select File", os.path.expanduser("~"))
    if not file_tuple:
        return
    full_path = file_tuple[0]
    if not full_path:
        return
    ui.scan_status.setText("Starting scan...")
    ui.progress_bar.setValue(0)
    settings = {
        "vt_enabled": ui.UseVirusTotalApiCheckBox.isChecked(),
        "vt_api": ui.VirusTotalApiKey.text().strip(),
        "never_upload": ui.NeverUploadVTCheckBox.isChecked(),
        "md_enabled": ui.UseMetaDefenderApiCheckBox.isChecked(),
        "md_api": ui.MetaDefenderApiKey.text().strip()
    }
    worker = ScanWorker(full_path, settings)
    thread = QtCore.QThread()
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    worker.progress.connect(lambda val: ui.progress_bar.setValue(val))
    worker.status.connect(lambda txt: ui.scan_status.setText(txt))
    worker.result.connect(lambda res: on_scan_result(ui, res))
    worker.finished.connect(thread.quit)
    worker.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)

    ui.select_file_btn.setEnabled(False)
    ui.quarantine_btn.setEnabled(False)
    ui.view_quarantine_btn.setEnabled(False)

    def on_thread_finished():
        ui.select_file_btn.setEnabled(True)
        ui.quarantine_btn.setEnabled(True)
        ui.view_quarantine_btn.setEnabled(True)
        ui.scan_status.setText("Idle")
        ui.pages.setCurrentWidget(ui.page_results)

    thread.finished.connect(on_thread_finished)
    thread.start()
    ui._scan_thread = thread
    ui._scan_worker = worker

def on_scan_result(ui, res):
    if "error" in res:
        QtWidgets.QMessageBox.critical(None, "Scan error", f"Scan failed: {res['error']}")
        return
    ui.update_results_ui(res)
    ui.quick_vt_checkbox.setChecked(ui.UseVirusTotalApiCheckBox.isChecked())
    ui.quick_md_checkbox.setChecked(ui.UseMetaDefenderApiCheckBox.isChecked())
    ui.quick_neverupload.setChecked(ui.NeverUploadVTCheckBox.isChecked())

# ------------------------------------------------------------------------
# Quarantine dialog
def show_quarantine_dialog(parent=None):
    md = _load_quarantine_metadata()
    dlg = QtWidgets.QDialog(parent)
    dlg.setWindowTitle("Quarantine Manager")
    dlg.resize(780, 420)
    layout = QtWidgets.QVBoxLayout(dlg)
    table = QtWidgets.QTableWidget(dlg)
    table.setColumnCount(3)
    table.setHorizontalHeaderLabels(["Quarantined Name", "Original Path", "Moved At"])
    table.setRowCount(len(md))
    table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
    table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
    for r, (qname, info) in enumerate(md.items()):
        table.setItem(r, 0, QtWidgets.QTableWidgetItem(qname))
        table.setItem(r, 1, QtWidgets.QTableWidgetItem(info.get("original_path", "")))
        moved_at = info.get("moved_at", "")
        table.setItem(r, 2, QtWidgets.QTableWidgetItem(moved_at))
    layout.addWidget(table)
    btn_layout = QtWidgets.QHBoxLayout()
    restore_btn = QtWidgets.QPushButton("Restore Selected")
    delete_btn = QtWidgets.QPushButton("Delete Selected Permanently")
    close_btn = QtWidgets.QPushButton("Close")
    btn_layout.addWidget(restore_btn)
    btn_layout.addWidget(delete_btn)
    btn_layout.addStretch()
    btn_layout.addWidget(close_btn)
    layout.addLayout(btn_layout)

    def restore_selected():
        sel = table.selectionModel().selectedRows()
        if not sel:
            return
        for idx in sel:
            qname = table.item(idx.row(), 0).text()
            restore_from_quarantine(qname)
        QtWidgets.QMessageBox.information(dlg, "Restore", "Selected files restored (where possible).")
        dlg.accept()
        show_quarantine_dialog(parent)

    def delete_selected():
        sel = table.selectionModel().selectedRows()
        if not sel:
            return
        for idx in sel:
            qname = table.item(idx.row(), 0).text()
            delete_from_quarantine(qname)
        QtWidgets.QMessageBox.information(dlg, "Delete", "Selected files deleted from quarantine.")
        dlg.accept()
        show_quarantine_dialog(parent)

    restore_btn.clicked.connect(restore_selected)
    delete_btn.clicked.connect(delete_selected)
    close_btn.clicked.connect(dlg.accept)
    dlg.exec_()

# ------------------------------------------------------------------------
# Quarantine helper (UI message)
def removeFile_or_quarantine(ui, file):
    if not file:
        QtWidgets.QMessageBox.warning(None, "Quarantine", "No file selected or file path missing.")
        return
    dest = move_to_quarantine(file)
    if dest:
        QtWidgets.QMessageBox.information(None, "Quarantined", f"File moved to quarantine:\n{dest}\nManage from Results -> View quarantine.")
    else:
        try:
            os.remove(file)
            QtWidgets.QMessageBox.information(None, "Deleted", "File was deleted.")
        except Exception:
            QtWidgets.QMessageBox.critical(None, "Error", f"Could not quarantine or delete file:\n{file}")

# ------------------------------------------------------------------------
# Launch application
if __name__ == "__main__":
    app = QtWidgets.QApplication(sys.argv)
    # global dark style for polished look
    app_style = """
    QWidget { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #071018, stop:1 #08202a); color: #e6eef6; font-family: Segoe UI, Arial; }
    QPushButton { background: #1f6f8b; border-radius: 6px; padding: 6px 10px; color: #e6eef6; }
    QPushButton:pressed { background: #165d6f; }
    QLineEdit { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.04); padding:6px; border-radius:6px; color:#e6eef6; }
    QCheckBox { color:#e6eef6; }
    QProgressBar { background: rgba(255,255,255,0.03); border-radius: 6px; height: 14px; }
    QListWidget { background: rgba(255,255,255,0.02); }
    """
    app.setStyleSheet(app_style)
    MainWindow = QtWidgets.QMainWindow()
    ui = Ui_MainWindow()
    ui.setupUi(MainWindow)
    MainWindow.show()
    sys.exit(app.exec_())
