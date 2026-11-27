"""Cloud reputation: VirusTotal (70+ engines), Have I Been Pwned, abuse.ch URLhaus.

VirusTotal free API: 4 lookups/minute, 500/day. Get a free key at https://www.virustotal.com/gui/my-apikey
"""
import base64
import hashlib
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import paths

VT = "https://www.virustotal.com/api/v3"
_lock = threading.Lock()
_last_call = [0.0]
_cache = None


def _cache_path():
    return os.path.join(paths.data_dir(), "cloud_cache.json")


def _load_cache():
    global _cache
    if _cache is None:
        try:
            with open(_cache_path(), "r", encoding="utf-8") as fh:
                _cache = json.load(fh)
        except Exception:
            _cache = {}
    return _cache


def _save_cache():
    try:
        with open(_cache_path(), "w", encoding="utf-8") as fh:
            json.dump(_cache, fh)
    except OSError:
        pass


def _request(url, headers=None, data=None, method=None, timeout=30):
    req = urllib.request.Request(url, data=data, headers=dict({"User-Agent": "AegisGuard/2.0"}, **(headers or {})), method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return r.read()


def _vt_wait(settings):
    """Respects the free-tier rate limit (default 15 s between calls)."""
    gap = float(settings.get("vt_interval", 15.5))
    with _lock:
        delta = time.time() - _last_call[0]
        if delta < gap:
            time.sleep(gap - delta)
        _last_call[0] = time.time()


def vt_file_report(sha256: str, settings: dict, max_age_days=7):
    """Returns dict {malicious, suspicious, harmless, undetected, label, link} or None if unknown / no key."""
    key = settings.get("vt_api_key", "").strip()
    if not key:
        return None
    cache = _load_cache()
    c = cache.get(sha256)
    if c and time.time() - c.get("t", 0) < max_age_days * 86400:
        return c.get("r")
    _vt_wait(settings)
    try:
        data = json.loads(_request(f"{VT}/files/{sha256}", {"x-apikey": key}))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {"unknown": True}
            cache[sha256] = {"t": time.time(), "r": res}; _save_cache()
            return res
        raise
    attr = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    label = (attr.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
    res = {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
           "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0),
           "label": label, "link": f"https://www.virustotal.com/gui/file/{sha256}"}
    cache[sha256] = {"t": time.time(), "r": res}; _save_cache()
    return res


def vt_verdict(report, threshold=3):
    """Maps a VT report to ('malicious'|'suspicious'|None, name)."""
    if not report or report.get("unknown"):
        return None, ""
    m = report.get("malicious", 0)
    name = "Cloud." + (report.get("label") or "Malware").replace("/", ".").replace(" ", "_")
    if m >= threshold:
        return "malicious", name
    if m >= 1 or report.get("suspicious", 0) >= 2:
        return "suspicious", name
    return None, ""


def vt_upload(path: str, settings: dict):
    """Submits a file (<=32 MB) for analysis. Returns the analysis link."""
    key = settings.get("vt_api_key", "").strip()
    if not key:
        raise RuntimeError("Add your free VirusTotal API key in Settings first.")
    if os.path.getsize(path) > 32 * 1024 * 1024:
        raise RuntimeError("VirusTotal free uploads are limited to 32 MB.")
    boundary = uuid.uuid4().hex
    with open(path, "rb") as fh:
        content = fh.read()
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{os.path.basename(path)}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{boundary}--\r\n".encode()
    _vt_wait(settings)
    _request(f"{VT}/files", {"x-apikey": key, "Content-Type": f"multipart/form-data; boundary={boundary}"}, body, "POST", 120)
    return f"https://www.virustotal.com/gui/file/{hashlib.sha256(content).hexdigest()}"


def vt_url_report(url: str, settings: dict):
    key = settings.get("vt_api_key", "").strip()
    if not key:
        return None
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    _vt_wait(settings)
    try:
        data = json.loads(_request(f"{VT}/urls/{uid}", {"x-apikey": key}))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            # submit for scanning so the next check has a result
            try:
                _request(f"{VT}/urls", {"x-apikey": key, "Content-Type": "application/x-www-form-urlencoded"},
                         urllib.parse.urlencode({"url": url}).encode(), "POST")
            except Exception:
                pass
            return {"unknown": True}
        raise
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0), "link": f"https://www.virustotal.com/gui/url/{uid}"}


# ---------------------------------------------------------------- identity
def pwned_password_count(password: str) -> int:
    """How many times a password appears in known breaches (k-anonymity: only 5 hash chars leave the PC)."""
    h = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    body = _request(f"https://api.pwnedpasswords.com/range/{h[:5]}", {"Add-Padding": "true"}).decode()
    for line in body.splitlines():
        suffix, _, count = line.partition(":")
        if suffix.strip() == h[5:]:
            return int(count.strip() or 0)
    return 0


def breached_account(email_addr: str, settings: dict):
    """Lists breaches containing an email address (needs a Have I Been Pwned API key)."""
    key = settings.get("hibp_api_key", "").strip()
    if not key:
        raise RuntimeError("Email breach monitoring needs a Have I Been Pwned API key (haveibeenpwned.com/API/Key). "
                           "Password checks work without a key.")
    try:
        data = json.loads(_request(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email_addr)}?truncateResponse=false",
            {"hibp-api-key": key}))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []
        raise
    return [{"name": b.get("Title") or b.get("Name"), "date": b.get("BreachDate"),
             "data": ", ".join(b.get("DataClasses", [])[:6])} for b in data]
