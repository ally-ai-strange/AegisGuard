"""Real-time protection: watches folders and scans new/changed files the moment they appear.

Windows uses the native ReadDirectoryChangesW API (via ctypes). Other platforms fall back to polling.
"""
import os
import queue
import threading
import time

from .engine import quick_scan_targets

FILE_LIST_DIRECTORY = 0x0001
FILE_SHARE_ALL = 0x07
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
NOTIFY = 0x01 | 0x02 | 0x08 | 0x10  # file name, dir name, size, last write


class RealtimeMonitor:
    def __init__(self, scanner, on_detect, folders=None, log=None):
        self.scanner = scanner
        self.on_detect = on_detect
        self.folders = [f for f in (folders or quick_scan_targets()) if os.path.isdir(f)]
        self.log = log or (lambda m: None)
        self.stop_evt = threading.Event()
        self.q = queue.Queue()
        self.pending = {}
        self.retries = {}
        self.threads = []

    def start(self):
        self.stop_evt.clear()
        for f in self.folders:
            target = self._watch_win if os.name == "nt" else self._watch_poll
            t = threading.Thread(target=target, args=(f,), daemon=True)
            t.start(); self.threads.append(t)
        t = threading.Thread(target=self._worker, daemon=True)
        t.start(); self.threads.append(t)
        self.log(f"Real-time protection ON ({len(self.folders)} folders)")

    def stop(self):
        self.stop_evt.set()
        if os.name == "nt":
            import ctypes
            for h in getattr(self, "_handles", []):
                try:
                    ctypes.windll.kernel32.CancelIoEx(h, None)
                    ctypes.windll.kernel32.CloseHandle(h)
                except Exception:
                    pass
        self.threads.clear()
        self.log("Real-time protection OFF")

    # --- native Windows watcher ---
    def _watch_win(self, folder):
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        h = k32.CreateFileW(folder, FILE_LIST_DIRECTORY, FILE_SHARE_ALL, None, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, None)
        if h in (None, wintypes.HANDLE(-1).value):
            return self._watch_poll(folder)
        self._handles = getattr(self, "_handles", []) + [h]
        buf = ctypes.create_string_buffer(64 * 1024)
        returned = wintypes.DWORD()
        while not self.stop_evt.is_set():
            ok = k32.ReadDirectoryChangesW(h, buf, len(buf), True, NOTIFY, ctypes.byref(returned), None, None)
            if not ok or self.stop_evt.is_set():
                break
            off = 0
            raw = buf.raw[: returned.value]
            while raw:
                nxt, action, nlen = int.from_bytes(raw[off:off+4], "little"), int.from_bytes(raw[off+4:off+8], "little"), int.from_bytes(raw[off+8:off+12], "little")
                name = raw[off+12: off+12+nlen].decode("utf-16-le", errors="ignore")
                if action in (1, 3, 5):  # added, modified, renamed-new-name
                    self.q.put(os.path.join(folder, name))
                if nxt == 0:
                    break
                off += nxt

    # --- portable polling watcher ---
    def _watch_poll(self, folder):
        def snapshot():
            snap = {}
            for dp, dn, fn in os.walk(folder):
                if dp.count(os.sep) - folder.count(os.sep) > 3:
                    dn[:] = []
                for f in fn:
                    p = os.path.join(dp, f)
                    try:
                        st = os.stat(p); snap[p] = (st.st_size, st.st_mtime)
                    except OSError:
                        pass
            return snap
        prev = snapshot()
        while not self.stop_evt.wait(2.0):
            cur = snapshot()
            for p, sig in cur.items():
                if prev.get(p) != sig:
                    self.q.put(p)
            prev = cur

    # --- debounce + scan ---
    def _worker(self):
        while not self.stop_evt.is_set():
            try:
                p = self.q.get(timeout=0.5)
                self.pending[p] = time.time()
            except queue.Empty:
                pass
            now = time.time()
            ready = [p for p, t in self.pending.items() if now - t > 1.0]  # wait for writes to settle
            for p in ready:
                self.pending.pop(p, None)
                if not os.path.isfile(p) or self.scanner.is_excluded(p):
                    continue
                try:
                    det = self.scanner.scan_file(p)
                except OSError:
                    n = self.retries.get(p, 0) + 1
                    self.retries[p] = n
                    if n <= 10:
                        self.pending[p] = time.time()  # still locked by the writer; retry
                    continue
                self.retries.pop(p, None)
                if det:
                    self.on_detect(det)
