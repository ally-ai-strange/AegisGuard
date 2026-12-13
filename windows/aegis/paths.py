"""File locations for AegisGuard (works from source and from a PyInstaller EXE)."""
import glob
import json
import os
import sys


def app_dir() -> str:
    if getattr(sys, "frozen", False):
        return getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def data_dir() -> str:
    base = os.environ.get("PROGRAMDATA") if os.name == "nt" else None
    base = base or os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share")
    d = os.environ.get("AEGIS_DATA") or os.path.join(base, "AegisGuard")
    try:
        os.makedirs(d, exist_ok=True)
        test = os.path.join(d, ".w")
        open(test, "w").close(); os.remove(test)
    except OSError:  # not elevated -> fall back to the per-user folder
        d = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~/.local/share"), "AegisGuard")
        os.makedirs(d, exist_ok=True)
    return d


def bundled_definitions() -> str:
    for cand in (os.path.join(app_dir(), "definitions", "signatures.json"),
                 os.path.join(app_dir(), "..", "definitions", "signatures.json")):
        if os.path.isfile(cand):
            return cand
    return ""


def defs_dir() -> str:
    d = os.path.join(data_dir(), "definitions")
    os.makedirs(d, exist_ok=True)
    return d


def user_definitions() -> str:
    return os.path.join(defs_dir(), "signatures.json")


def hash_list_files():
    return glob.glob(os.path.join(defs_dir(), "*.txt"))


def quarantine_dir() -> str:
    d = os.path.join(data_dir(), "quarantine")
    os.makedirs(d, exist_ok=True)
    return d


def log_file() -> str:
    return os.path.join(data_dir(), "events.log")


DEFAULT_SOURCES = [
    "defs:https://raw.githubusercontent.com/ally-ai-strange/AegisGuard/main/definitions/signatures.json",
    # abuse.ch now requires a free Auth-Key (auth.abuse.ch) - {ABUSE_KEY} is replaced with the key from Settings
    "hashes:https://mb-api.abuse.ch/v2/files/exports/{ABUSE_KEY}/recent.csv",
    "domains-malware:https://urlhaus-api.abuse.ch/v2/files/exports/{ABUSE_KEY}/recent.csv",
    "domains-phishing:https://phishing.army/download/phishing_army_blocklist.txt",
    "domains-adult:https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
]

SETTINGS_DEFAULTS = {
    "realtime": True,
    "auto_quarantine": True,
    "heuristics": True,
    "watch_folders": [],          # empty = Downloads, Desktop, Documents, Temp, Startup
    "exclusions": [],
    "scheduled_scan_time": "",    # "HH:MM" for a daily quick scan, empty = off
    "last_scheduled": "",
    "update_urls": DEFAULT_SOURCES,
    "start_with_windows": False,
    "deep_scan": True,
    "process_guard": True,
    "ransomware_shield": True,
    "ransomware_folders": [],
    "backup_vault": True,
    "backup_cap_gb": 20,
    "web_shield": True,
    "web_categories": ["malware", "phishing"],
    "protected_dns": "",          # "", "security", "family", "quad9"
    "email_protection": True,
    "cloud_lookup": False,
    "vt_api_key": "",
    "vt_threshold": 3,
    "hibp_api_key": "",
    "abuse_ch_key": "",
    "settings_pin_hash": "",
    "watchdog": True,
    "auto_update_hours": 6,
    "last_update": 0,
    "sources_version": 5,
}


def settings_file() -> str:
    return os.path.join(data_dir(), "settings.json")


def load_settings() -> dict:
    s = dict(SETTINGS_DEFAULTS)
    try:
        with open(settings_file(), "r", encoding="utf-8") as fh:
            stored = json.load(fh)
        s.update(stored)
        if stored.get("sources_version", 1) < 4:   # migrate older source lists
            s["update_urls"] = DEFAULT_SOURCES[:]
        if stored.get("sources_version", 1) < 5:
            if s.get("backup_cap_gb", 5) == 5:
                s["backup_cap_gb"] = 20               # old default was too small
            s["sources_version"] = 5
    except Exception:
        pass
    return s


def save_settings(s: dict) -> None:
    with open(settings_file(), "w", encoding="utf-8") as fh:
        json.dump(s, fh, indent=2)
