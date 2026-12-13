"""Ransomware Shield: bait files, mass-encryption detection, automatic process freeze, and file rollback.

How it works
  * Bait ("canary") files are planted in protected folders. Nothing legitimate touches them.
  * Every change in protected folders is watched. A canary being modified/renamed/deleted, or a burst of
    documents being rewritten with encrypted-looking (high-entropy) content, triggers the shield.
  * On trigger, processes that hold the changed files open (Restart Manager) plus recently-started unsigned
    programs are suspended at once, and the user decides: kill & quarantine, or resume.
  * Backup vault: documents in protected folders are versioned as they are saved, so files can be rolled
    back to the state before the attack.
"""
import hashlib
import json
import os
import shutil
import threading
import time

from . import paths, winapi

DOC_EXT = {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods", ".csv", ".jpg", ".jpeg",
           ".png", ".gif", ".bmp", ".heic", ".psd", ".ai", ".dwg", ".zip", ".mp3", ".mp4", ".mov", ".sql", ".db", ".accdb", ".md", ".json", ".xml"}
CANARY_NAMES = ["!AegisGuard_bait_do_not_open.docx", "zz_AegisGuard_bait_do_not_open.xlsx", "~AegisGuard_bait.pdf"]
WINDIR = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows"))


def protected_folders(settings):
    home = os.path.expanduser("~")
    default = [os.path.join(home, d) for d in ("Documents", "Desktop", "Pictures", "Videos", "Music")]
    return [f for f in (settings.get("ransomware_folders") or default) if os.path.isdir(f)]


def vault_dir():
    d = os.path.join(paths.data_dir(), "backups")
    os.makedirs(d, exist_ok=True)
    return d


class RansomwareShield:
    def __init__(self, settings, on_trigger, log=print):
        self.settings = settings
        self.on_trigger = on_trigger      # callback(incident: dict)
        self.log = log
        self.folders = protected_folders(settings)
        self.stop_evt = threading.Event()
        self.events = []                  # (time, path, action)
        self.canaries = {}
        self.ignore_until = 0.0
        self.last_trigger = 0.0
        self.handles = []
        self.backup_q = {}
        self.no_backup_until = 0.0
        self.lock = threading.Lock()

    # ---------------- canaries
    def plant_canaries(self):
        for folder in self.folders:
            for name in CANARY_NAMES:
                p = os.path.join(folder, name)
                try:
                    if not os.path.exists(p):
                        with open(p, "wb") as fh:
                            fh.write(b"AegisGuard ransomware protection bait file. Please do not open, move or delete.\n" * 64)
                        if os.name == "nt":
                            import ctypes
                            ctypes.windll.kernel32.SetFileAttributesW(p, 0x2 | 0x4)  # hidden + system
                    with open(p, "rb") as fh:
                        self.canaries[os.path.normcase(p)] = hashlib.sha256(fh.read()).hexdigest()
                except OSError:
                    pass

    def remove_canaries(self):
        for p in list(self.canaries):
            try:
                if os.name == "nt":
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(p, 0x80)
                os.remove(p)
            except OSError:
                pass
        self.canaries.clear()

    # ---------------- lifecycle
    def start(self):
        self.stop_evt.clear()
        self.plant_canaries()
        for f in self.folders:
            threading.Thread(target=self._watch, args=(f,), daemon=True).start()
        threading.Thread(target=self._analyzer, daemon=True).start()
        if self.settings.get("backup_vault", True):
            threading.Thread(target=self.baseline_backup, daemon=True).start()
        self.log(f"Ransomware Shield ON ({len(self.folders)} protected folders, {len(self.canaries)} bait files)")

    def stop(self):
        self.stop_evt.set()
        if os.name == "nt":
            import ctypes
            for h in self.handles:
                try:
                    ctypes.windll.kernel32.CancelIoEx(h, None); ctypes.windll.kernel32.CloseHandle(h)
                except Exception:
                    pass
        self.handles.clear()
        self.log("Ransomware Shield OFF")

    def _watch(self, folder):
        if os.name != "nt":
            return self._watch_poll(folder)
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        h = k32.CreateFileW(folder, 0x1, 0x7, None, 3, 0x02000000, None)
        if h in (None, wintypes.HANDLE(-1).value):
            return
        self.handles.append(h)
        buf = ctypes.create_string_buffer(64 * 1024)
        ret = wintypes.DWORD()
        while not self.stop_evt.is_set():
            if not k32.ReadDirectoryChangesW(h, buf, len(buf), True, 0x1 | 0x2 | 0x8 | 0x10, ctypes.byref(ret), None, None):
                break
            raw, off = buf.raw[:ret.value], 0
            now = time.time()
            while raw:
                nxt = int.from_bytes(raw[off:off + 4], "little")
                action = int.from_bytes(raw[off + 4:off + 8], "little")
                nlen = int.from_bytes(raw[off + 8:off + 12], "little")
                name = raw[off + 12:off + 12 + nlen].decode("utf-16-le", "ignore")
                self._record(now, os.path.join(folder, name), action)
                if nxt == 0:
                    break
                off += nxt

    def _watch_poll(self, folder):
        def snap():
            s = {}
            for dp, _, fns in os.walk(folder):
                for f in fns:
                    p = os.path.join(dp, f)
                    try:
                        st = os.stat(p); s[p] = (st.st_size, st.st_mtime)
                    except OSError:
                        pass
            return s
        prev = snap()
        while not self.stop_evt.wait(1.0):
            cur = snap()
            now = time.time()
            for p in cur:
                if p not in prev:
                    self._record(now, p, 1)
                elif cur[p] != prev[p]:
                    self._record(now, p, 3)
            for p in prev:
                if p not in cur:
                    self._record(now, p, 2)
            prev = cur

    def _record(self, now, path, action):
        """action: 1 added, 2 removed, 3 modified, 4 renamed-old, 5 renamed-new."""
        if now < self.ignore_until or os.path.normcase(path).startswith(os.path.normcase(paths.data_dir())):
            return
        with self.lock:
            self.events.append((now, path, action))
            if os.path.normcase(path) in self.canaries:
                self.events.append((now, path, "canary"))
            if action in (1, 3, 5) and os.path.splitext(path)[1].lower() in DOC_EXT:
                self.backup_q[path] = now

    # ---------------- detection
    def _analyzer(self):
        while not self.stop_evt.wait(1.0):
            now = time.time()
            with self.lock:
                self.events = [e for e in self.events if now - e[0] < 15]
                evs = list(self.events)
                due = [p for p, t in self.backup_q.items() if now - t > 3]
                for p in due:
                    self.backup_q.pop(p, None)
            canary_hit = [e[1] for e in evs if e[2] == "canary"]
            changed = [e[1] for e in evs if e[2] in (3, 4, 5, 1) and e[2] != "canary"]
            reason = None
            if canary_hit:
                reason = "bait file was modified, renamed or deleted"
            elif len(changed) >= int(self.settings.get("ransomware_burst", 30)):
                sample = [p for p in set(changed) if os.path.isfile(p)][:12]
                high = [p for p in sample if winapi.file_entropy_sample(p) > 7.6
                        and os.path.splitext(p)[1].lower() not in (".zip", ".jpg", ".jpeg", ".png", ".mp4", ".mp3", ".mov", ".docx", ".xlsx", ".pptx", ".gif", ".heic", ".pdf")]
                new_ext = {os.path.splitext(p)[1].lower() for p in set(changed)} - DOC_EXT
                if len(high) >= 3 or (len(new_ext) == 1 and len(changed) >= 40 and list(new_ext)[0] not in ("", ".tmp", ".crdownload", ".part")):
                    reason = f"{len(changed)} files rewritten in 15 s with encrypted-looking content"
            if reason and now - self.last_trigger > 60:
                self.last_trigger = now
                self.no_backup_until = now + 600
                self._respond(reason, (canary_hit or changed)[:50], now)
            elif self.settings.get("backup_vault", True):
                for p in due:
                    self.backup(p)

    def suspects(self, files):
        """PIDs likely responsible: holders of the files + programs started in the last 30 min that aren't signed/Windows."""
        out = {}
        if not winapi.IS_WIN:
            return out
        for pid in winapi.processes_using([f for f in files if os.path.exists(f)][:20]):
            out[pid] = "has the attacked files open"
        now = time.time()
        for pid, (name, _) in winapi.list_processes().items():
            if pid in out or pid in winapi.protected_pids():
                continue
            st = winapi.process_start_time(pid)
            if not st or now - st > 1800:
                continue
            path = winapi.process_path(pid)
            if not path or os.path.normcase(path).startswith(WINDIR + os.sep):
                continue
            if winapi.is_signed_trusted(path):
                continue
            out[pid] = "unsigned program started recently"
        return out

    def _respond(self, reason, files, when):
        sus = self.suspects(files)
        frozen = []
        for pid, why in sus.items():
            if winapi.suspend(pid):
                frozen.append({"pid": pid, "path": winapi.process_path(pid) or str(pid), "why": why})
        incident = {"time": when, "reason": reason, "files": files[:20], "frozen": frozen}
        self.log(f"RANSOMWARE SHIELD TRIGGERED: {reason}. Suspended {len(frozen)} process(es).")
        self.on_trigger(incident)

    def pause(self, seconds=30):
        """Call before AegisGuard itself writes in protected folders (restores)."""
        self.ignore_until = time.time() + seconds

    # ---------------- backup vault
    def _vpath(self, path):
        return os.path.join(vault_dir(), hashlib.sha1(os.path.normcase(path).encode("utf-8")).hexdigest())

    def backup(self, path):
        try:
            if not os.path.isfile(path) or os.path.normcase(path) in self.canaries:
                return
            size = os.path.getsize(path)
            if size == 0 or size > int(self.settings.get("backup_max_file_mb", 50)) * 1024 * 1024:
                return
            d = self._vpath(path)
            os.makedirs(d, exist_ok=True)
            meta_p = os.path.join(d, "meta.json")
            meta = {"path": path, "versions": []}
            if os.path.isfile(meta_p):
                with open(meta_p, "r", encoding="utf-8") as fh:
                    meta = json.load(fh)
            with open(path, "rb") as fh:
                data = fh.read()
            h = hashlib.sha256(data).hexdigest()
            if meta["versions"] and meta["versions"][-1]["sha256"] == h:
                return
            ent = winapi.file_entropy_sample(path)
            if meta["versions"] and meta["versions"][-1].get("entropy", 0) < 6.5 and ent > 7.5:
                return  # looks freshly encrypted: never let it push good versions out of the vault
            if time.time() < self.no_backup_until:
                return
            ts = time.time()
            vname = f"{int(ts * 1000)}.bak"
            with open(os.path.join(d, vname), "wb") as fh:
                fh.write(data)
            meta["versions"].append({"file": vname, "time": ts, "sha256": h, "size": size,
                                     "entropy": round(ent, 2)})
            keep = int(self.settings.get("backup_versions", 5))
            for old in meta["versions"][:-keep]:
                try:
                    os.remove(os.path.join(d, old["file"]))
                except OSError:
                    pass
            meta["versions"] = meta["versions"][-keep:]
            with open(meta_p, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
        except OSError:
            pass

    def baseline_backup(self):
        cap = int(self.settings.get("backup_cap_gb", 20)) * 1024 ** 3
        used = vault_usage()
        for folder in self.folders:
            for dp, _, fns in os.walk(folder):
                if self.stop_evt.is_set():
                    return
                for f in fns:
                    p = os.path.join(dp, f)
                    if os.path.splitext(f)[1].lower() not in DOC_EXT or os.path.isdir(self._vpath(p)):
                        continue
                    try:
                        sz = os.path.getsize(p)
                    except OSError:
                        continue
                    if used + sz > cap:
                        self.log(f"Backup vault reached its {cap // 1024 ** 3} GB limit - raise it in Settings → General")
                        return
                    self.backup(p)
                    used += sz


def vault_usage():
    total = 0
    for dp, _, fns in os.walk(vault_dir()):
        for f in fns:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total


def restore_since(since_ts, shield=None, log=print):
    """Rolls every backed-up file back to its newest version saved before `since_ts`. Returns count restored."""
    if shield:
        shield.pause(120)
    n = 0
    for d in os.listdir(vault_dir()):
        meta_p = os.path.join(vault_dir(), d, "meta.json")
        try:
            with open(meta_p, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        good = [v for v in meta["versions"] if v["time"] < since_ts]
        base = meta["versions"][0].get("entropy", 0) if meta["versions"] else 0
        clean = [v for v in good if v.get("entropy", 0) < 7.5 or v.get("entropy", 0) - base < 0.5]
        if not clean:
            continue
        v = clean[-1]
        target = meta["path"]
        try:
            cur_ok = os.path.isfile(target) and hashlib.sha256(open(target, "rb").read()).hexdigest() == v["sha256"]
        except OSError:
            cur_ok = False
        if cur_ok:
            continue
        try:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(os.path.join(vault_dir(), d, v["file"]), target)
            n += 1
        except OSError as e:
            log(f"Could not restore {target}: {e}")
    log(f"Ransomware rollback: restored {n} file(s) to their state before {time.strftime('%H:%M:%S', time.localtime(since_ts))}")
    return n
