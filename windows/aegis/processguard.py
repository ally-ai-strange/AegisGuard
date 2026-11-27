"""Process Guard: catches programs as they start, freezes unknown ones, scans them, and kills malware.

Every new process is detected within ~250 ms. Unknown executables (not previously verified, not validly
signed, outside Windows) are suspended immediately, scanned locally (+ VirusTotal if enabled), then either
resumed or terminated and quarantined.

Limitation: this is user-mode. A kernel minifilter driver (which needs a Microsoft-signed driver) is the only
way to stop a program before its first instruction runs.
"""
import os
import threading
import time

from . import winapi, cloud
from .engine import MALICIOUS, SUSPICIOUS, Detection

WINDIR = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows"))


class ProcessGuard:
    def __init__(self, scanner, settings, on_event, log=print):
        self.scanner = scanner
        self.settings = settings
        self.on_event = on_event          # callback(kind, data): kind in {"blocked", "warn"}
        self.log = log
        self.stop_evt = threading.Event()
        self.known = {}                   # (path, mtime) -> verdict
        self.thread = None

    def start(self):
        self.stop_evt.clear()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.log("Process Guard ON")

    def stop(self):
        self.stop_evt.set()
        self.log("Process Guard OFF")

    def _trusted_location(self, path):
        p = os.path.normcase(path)
        return p.startswith(WINDIR + os.sep) and "\\temp\\" not in p

    def check(self, pid, path, suspend=True):
        """Scans one process image. Returns Detection or None."""
        try:
            key = (os.path.normcase(path), os.path.getmtime(path))
        except OSError:
            return None
        if key in self.known:
            return self.known[key]
        if self._trusted_location(path) or self.scanner.is_excluded(path):
            self.known[key] = None
            return None
        frozen = suspend and winapi.suspend(pid)
        det = None
        try:
            det = self.scanner.scan_file(path)
            if det is None and not winapi.is_signed_trusted(path) and self.settings.get("cloud_lookup") and self.settings.get("vt_api_key"):
                try:
                    import hashlib
                    with open(path, "rb") as fh:
                        sha = hashlib.sha256(fh.read()).hexdigest()
                    v, name = cloud.vt_verdict(cloud.vt_file_report(sha, self.settings), int(self.settings.get("vt_threshold", 3)))
                    if v:
                        det = Detection(path, v, name, "cloud", 100 if v == MALICIOUS else 60, sha, ["flagged by VirusTotal engines"])
                except Exception as e:
                    self.log(f"Cloud lookup failed: {e}")
        except OSError:
            pass
        finally:
            if det and det.verdict == MALICIOUS:
                winapi.terminate(pid)
                self.on_event("blocked", det)
            elif frozen:
                winapi.resume(pid)
            if det and det.verdict == SUSPICIOUS:
                self.on_event("warn", det)
        self.known[key] = det
        return det

    def scan_running(self, on_detect):
        """One-off scan of every running process image ("memory scan")."""
        seen = set()
        for pid in list(winapi.list_processes()):
            path = winapi.process_path(pid)
            if not path or path in seen:
                continue
            seen.add(path)
            try:
                det = self.scanner.scan_file(path)
            except OSError:
                continue
            if det:
                det.details.append(f"running as PID {pid}")
                on_detect(det, pid)
        return len(seen)

    def _loop(self):
        prev = set(winapi.list_processes())
        while not self.stop_evt.wait(0.25):
            cur = winapi.list_processes()
            new = [p for p in cur if p not in prev]
            prev = set(cur)
            for pid in new:
                path = winapi.process_path(pid)
                if path:
                    threading.Thread(target=self.check, args=(pid, path), daemon=True).start()
