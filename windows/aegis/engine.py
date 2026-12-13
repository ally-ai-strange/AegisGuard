"""AegisGuard scan engine: hash signatures, byte patterns, content rules and heuristics."""
from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, Iterable, Optional

from . import paths, deep, winapi
from .hashdb import HashDB

CLEAN, SUSPICIOUS, MALICIOUS = "clean", "suspicious", "malicious"

EXECUTABLE_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".sys", ".cpl", ".msi", ".ocx"}
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".sh"}
DOC_EXT = {".doc", ".xls", ".docm", ".xlsm", ".pptm", ".dotm", ".pdf", ".txt", ".jpg", ".png", ".mp4", ".mp3", ".zip"}
PACKER_SECTIONS = {b"UPX0", b"UPX1", b".aspack", b".adata", b"MPRESS1", b".petite", b".nsp0", b"PEC2", b".themida", b".vmp0", b".vmp1"}

MAX_HASH_BYTES = 256 * 1024 * 1024      # files bigger than this are skipped
MAX_CONTENT_BYTES = 8 * 1024 * 1024      # bytes read for pattern / rule matching


@dataclass
class Detection:
    path: str
    verdict: str
    threat: str
    method: str
    score: int = 0
    sha256: str = ""
    details: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


@dataclass
class ScanStats:
    files: int = 0
    skipped: int = 0
    threats: int = 0
    started: float = field(default_factory=time.time)
    finished: float = 0.0


class Definitions:
    def __init__(self):
        self.version = "0"
        self.sha256: dict[str, str] = {}
        self.patterns: list[tuple[str, bytes]] = []
        self.rules: list[dict] = []
        self.lock = threading.Lock()
        self.hashdb = HashDB()

    def load(self) -> "Definitions":
        files = [paths.bundled_definitions(), paths.user_definitions()]
        sha, pats, rules, version = {}, {}, {}, "0"
        for f in files:
            if not f or not os.path.isfile(f):
                continue
            try:
                with open(f, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                continue
            version = max(version, str(data.get("version", "0")))
            sha.update({k.lower(): v for k, v in data.get("sha256", {}).items()})
            for p in data.get("patterns", []):
                try:
                    pats[p["name"]] = bytes.fromhex(p["hex"])
                except Exception:
                    pass
            for r in data.get("rules", []):
                r = dict(r)
                for k in ("any", "all", "also_any", "with_any"):
                    if k in r:
                        r[k] = [_dec(x) for x in r[k]]
                rules[r["name"]] = r
        # Plain hash lists downloaded by the updater (one sha256 per line)
        for txt in paths.hash_list_files():
            try:
                with open(txt, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        line = line.strip().lower()
                        if len(line) == 64 and not line.startswith("#"):
                            sha.setdefault(line, "Malware.Generic (" + os.path.basename(txt) + ")")
            except Exception:
                pass
        with self.lock:
            self.version, self.sha256 = version, sha
            self.patterns = list(pats.items())
            self.rules = list(rules.values())
        from .hashdb import apply_pending
        apply_pending()
        self.hashdb.open()
        return self

    @property
    def count(self) -> int:
        return len(self.sha256) + len(self.patterns) + len(self.rules) + self.hashdb.count


def _dec(x: str) -> str:
    """Rule keywords may be hex-encoded as 'h:<hex>' so the definitions file carries no plaintext attack strings."""
    if x.startswith("h:"):
        try:
            return bytes.fromhex(x[2:]).decode("utf-8")
        except ValueError:
            return x
    return x


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def pe_info(head: bytes) -> Optional[dict]:
    """Minimal PE parser: returns section names and flags, or None if not a PE file."""
    if len(head) < 64 or head[:2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if head[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return {"valid": False, "sections": []}
        num_sections = struct.unpack_from("<H", head, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", head, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_size
        sections = []
        for i in range(min(num_sections, 40)):
            off = sec_off + i * 40
            name = head[off:off + 8].rstrip(b"\0")
            raw_size = struct.unpack_from("<I", head, off + 16)[0]
            sections.append((name, raw_size))
        return {"valid": True, "sections": sections}
    except Exception:
        return {"valid": False, "sections": []}


class Scanner:
    def __init__(self, definitions: Definitions, settings: Optional[dict] = None):
        self.defs = definitions
        self.settings = settings or {}
        self.cancel = threading.Event()
        self.exclusions = [os.path.normcase(os.path.abspath(p)) for p in self.settings.get("exclusions", [])]
        self.exclusions.append(os.path.normcase(paths.data_dir()))
        self.exclusions.append(os.path.normcase(os.path.abspath(paths.app_dir())))   # AegisGuard itself
        self.deep = self.settings.get("deep_scan", True)

    # ---------- file level ----------
    def is_excluded(self, path: str) -> bool:
        p = os.path.normcase(os.path.abspath(path))
        return any(p == e or p.startswith(e + os.sep) for e in self.exclusions)

    def scan_file(self, path: str) -> Optional[Detection]:
        """Returns a Detection if the file is suspicious/malicious, else None. Raises OSError if unreadable."""
        size = os.path.getsize(path)
        if size == 0 or size > MAX_HASH_BYTES:
            return None
        ext = os.path.splitext(path)[1].lower()
        h256, h1, h5 = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        head = bytearray()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                if len(head) < MAX_CONTENT_BYTES:
                    head += chunk[: MAX_CONTENT_BYTES - len(head)]
                h256.update(chunk); h1.update(chunk); h5.update(chunk)
        digests = {"sha256": h256.digest(), "sha1": h1.digest(), "md5": h5.digest()}
        det = self._analyze(path, os.path.basename(path), ext, bytes(head), digests, size, 0, real_file=True)
        if det:
            det.path = path
        return det

    def scan_bytes(self, name: str, data: bytes, depth: int = 0) -> Optional[Detection]:
        digests = {"sha256": hashlib.sha256(data).digest(), "sha1": hashlib.sha1(data).digest(), "md5": hashlib.md5(data).digest()}
        ext = os.path.splitext(name)[1].lower()
        return self._analyze(None, name, ext, data[:MAX_CONTENT_BYTES], digests, len(data), depth, real_file=False)

    def _signature_lookup(self, digests, size):
        hexd = digests["sha256"].hex()
        name = self.defs.sha256.get(hexd)
        if name:
            return name, "signature"
        db = self.defs.hashdb
        for algo in ("sha256", "md5", "sha1"):
            name = db.lookup(algo, digests[algo], size)
            if name:
                return name, "signature-db"
        return None

    def _rules(self, text_lower: str, ext: str, path: str = None):
        best = None
        for rule in self.defs.rules:
            targets = rule.get("targets", ["*"])
            if "*" not in targets and ext not in targets:
                continue
            if rule.get("root_only") and not (path and is_drive_root_file(path)):
                continue
            if not all(s in text_lower for s in rule.get("all", [])):
                continue
            hits = [s for s in rule.get("any", []) if s in text_lower]
            ok = len(hits) >= int(rule.get("min_any", 1))
            for key in ("also_any", "with_any"):
                if ok and rule.get(key):
                    extra = [s for s in rule[key] if s in text_lower]
                    ok = len(extra) >= int(rule.get(key + "_min", 1))
                    hits += extra
            if ok:
                sev = rule.get("severity", SUSPICIOUS)
                r = (sev, rule["name"], 100 if sev == MALICIOUS else 60, hits[:5])
                if sev == MALICIOUS:
                    return r
                best = best or r
        return best

    def _analyze(self, path, name, ext, head, digests, size, depth, real_file) -> Optional[Detection]:
        sha_hex = digests["sha256"].hex()
        where = [] if depth == 0 else ["inside archive/email: " + name]

        def D(verdict, threat, method, score, details=None):
            return Detection(path or name, verdict, threat, method, score, sha_hex, (details or []) + where)

        # 1. Hash signatures (JSON definitions + compiled database: feeds, ClamAV)
        sig = self._signature_lookup(digests, size)
        if sig:
            return D(MALICIOUS, sig[0], sig[1], 100)

        # 2. Byte patterns
        for pname, pat in self.defs.patterns:
            if pat in head:
                return D(MALICIOUS, pname, "pattern", 100)

        # Files that belong to Windows itself, or carry a valid Microsoft/vendor signature, only get
        # hash-signature checks: behavioural rules and heuristics produce false positives on them.
        trusted = real_file and depth == 0 and (in_windows_dir(path) or signed_script(path, ext, head))
        if trusted:
            return None

        # 3. Content rules
        lowered = head.decode("latin-1").lower()
        best = None
        r = self._rules(lowered, ext, path if real_file else None)
        if r:
            if r[0] == MALICIOUS:
                return D(r[0], r[1], "rule", r[2], r[3])
            best = D(r[0], r[1], "rule", r[2], r[3])

        # 4. Deep analysis
        if self.deep and depth < deep.MAX_DEPTH:
            sub = self._deep(path, name, ext, head, size, depth, real_file)
            if sub:
                if sub.verdict == MALICIOUS:
                    sub.sha256 = sub.sha256 or sha_hex
                    return sub
                best = best or sub

        # 5. Heuristics
        if self.settings.get("heuristics", True):
            score, reasons = self.heuristics(path or name, ext, head, size)
            if score and real_file and head[:2] == b"MZ" and winapi.is_signed_trusted(path):
                score //= 4
                reasons.append("validly signed (score reduced)")
            if ext in (".dll", ".sys", ".ocx", ".cpl"):
                score = int(score * 0.6)   # libraries legitimately import powerful APIs
            if score >= 80:
                return D(MALICIOUS, "Heur.Malware.Generic", "heuristic", score, reasons)
            if score >= 55 and best is None:
                return D(SUSPICIOUS, "Heur.Suspicious.Generic", "heuristic", score, reasons)
        return best

    def _deep(self, path, name, ext, head, size, depth, real_file) -> Optional[Detection]:
        best = None

        def consider(d):
            nonlocal best
            if d and (best is None or (d.verdict == MALICIOUS and best.verdict != MALICIOUS)):
                best = d
            return d is not None and d.verdict == MALICIOUS

        # Archives (zip family: zip, jar, apk, Office OOXML) - scan every member recursively
        if head[:4] == b"PK\x03\x04":
            src = path if (real_file and size > len(head)) else head
            for mname, data, encrypted in deep.iter_zip(src):
                if self.cancel.is_set():
                    break
                mext = os.path.splitext(mname)[1].lower()
                if encrypted:
                    if mext in EXECUTABLE_EXT | SCRIPT_EXT:
                        consider(Detection(path or name, SUSPICIOUS, "Archive.EncryptedExecutable", "deep", 55, "",
                                           [f"password-protected archive hides {mname} (common malware delivery trick)"]))
                    continue
                if mname.lower().endswith("vbaproject.bin"):
                    if path and in_office_dir(path):
                        continue  # Microsoft's own add-ins (Solver, Euro Tool, ...)
                    m = deep.analyze_macros(deep.extract_vba(data))
                    if m and consider(Detection(path or name, m[0], m[1], "macro", m[2], "", m[3])):
                        return best
                    continue
                d = self.scan_bytes(mname, data, depth + 1)
                if d:
                    d.path = path or name
                    if consider(d):
                        return best
        elif real_file and ext in deep.SEVENZIP_EXT and size <= 512 * 1024 * 1024:
            for mname, data in deep.iter_7z(path):
                d = self.scan_bytes(mname, data, depth + 1)
                if d:
                    d.path = path
                    if consider(d):
                        return best

        # Legacy Office (OLE) macros
        if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and not (path and in_office_dir(path)):
            m = deep.analyze_macros(deep.extract_vba(head))
            if m and consider(Detection(path or name, m[0], m[1], "macro", m[2], "", m[3])):
                return best

        # Encoded PowerShell inside scripts / shortcuts
        if ext in SCRIPT_EXT or ext in (".txt", ".lnk", ".inf", ".reg", ".url", ".xml"):
            text = head.decode("utf-16-le", "ignore") if head[1:2] == b"\x00" else head.decode("latin-1")
            for payload in deep.decode_powershell(text):
                r = self._rules(payload.lower(), ".ps1")
                if r:
                    # download-and-run hidden inside base64 is malicious even without other stealth flags
                    v = MALICIOUS if r[0] == MALICIOUS or r[1].startswith("Script.Downloader") else SUSPICIOUS
                    if consider(Detection(path or name, v, "Decoded." + r[1], "deobfuscation", r[2], "",
                                          ["hidden in base64-encoded PowerShell"] + r[3])):
                        return best
                else:
                    consider(Detection(path or name, SUSPICIOUS, "Script.Obfuscated.Base64", "deobfuscation", 50, "",
                                       ["contains base64-encoded PowerShell: " + payload[:80].replace("\n", " ")]))

        # Email messages: scan attachments and links
        if ext in (".eml", ".mht", ".mhtml"):
            raw = head
            if real_file:
                with open(path, "rb") as fh:
                    raw = fh.read(MAX_HASH_BYTES)
            consider(self.scan_email(raw, path or name, depth))
        return best

    def scan_email(self, raw: bytes, label: str, depth: int = 0) -> Optional[Detection]:
        from . import webshield
        try:
            atts, urls, subject = deep.email_parts(raw)
        except Exception:
            return None
        best = None
        for fname, data in atts:
            d = self.scan_bytes(fname, data, depth + 1) if data else None
            if d:
                d.path = label
                d.details.append("email attachment: " + fname)
                if d.verdict == MALICIOUS:
                    return d
                best = best or d
            elif os.path.splitext(fname)[1].lower() in deep.DANGEROUS_ATTACH:
                best = best or Detection(label, SUSPICIOUS, "Email.DangerousAttachment", "email", 50, "",
                                         [f"risky attachment type: {fname}", "subject: " + subject[:80]])
        for u in urls:
            hit = webshield.check_url_local(u)
            if hit:
                return Detection(label, MALICIOUS if hit[0] == MALICIOUS else SUSPICIOUS, "Email.Phishing." + hit[1],
                                 "email", 90, "", ["link: " + u[:120], "subject: " + subject[:80]])
        return best

    def heuristics(self, path: str, ext: str, head: bytes, size: int):
        score, reasons = 0, []
        base = os.path.basename(path).lower()
        parts = base.split(".")
        is_pe = head[:2] == b"MZ"

        # Double extension: invoice.pdf.exe
        if len(parts) >= 3 and "." + parts[-1] in EXECUTABLE_EXT | SCRIPT_EXT and "." + parts[-2] in DOC_EXT:
            score += 50; reasons.append("double extension (." + parts[-2] + "." + parts[-1] + ")")
        # Right-to-left override character used to fake extensions
        if "\u202e" in base:
            score += 60; reasons.append("RTL-override character in file name")
        # Executable disguised with a non-executable extension
        if is_pe and ext in DOC_EXT:
            score += 55; reasons.append("executable disguised as " + ext)

        if is_pe:
            info = pe_info(head[:65536]) or {}
            names = {n for n, _ in info.get("sections", [])}
            packers = names & PACKER_SECTIONS
            if packers:
                score += 25; reasons.append("packed with " + b",".join(sorted(packers)).decode(errors="ignore"))
            if info and not info.get("valid", True):
                score += 20; reasons.append("malformed PE header")
            ent = shannon_entropy(head[: 2 * 1024 * 1024])
            if ent > 7.4:
                score += 20; reasons.append(f"very high entropy ({ent:.2f})")
            low = os.path.normcase(path)
            risky_dirs = ["\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\$recycle.bin\\", "\\users\\public\\", "\\programdata\\"]
            if any(d in low for d in risky_dirs):
                score += 15; reasons.append("executable in high-risk folder")
            if size < 30 * 1024 and ent > 7.0:
                score += 10; reasons.append("tiny high-entropy executable")
            cs, cr = deep.pe_capabilities(head)
            score += cs; reasons += cr
        return score, reasons

    # ---------- folder level ----------
    def iter_files(self, roots: Iterable[str]):
        for root in roots:
            if self.cancel.is_set():
                return
            if os.path.isfile(root):
                yield root
                continue
            for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
                if self.cancel.is_set():
                    return
                if self.is_excluded(dirpath):
                    dirnames[:] = []
                    continue
                for f in filenames:
                    yield os.path.join(dirpath, f)

    def scan_paths(self, roots: Iterable[str], on_progress: Callable[[str, ScanStats], None] = None,
                   on_detect: Callable[[Detection], None] = None, extensions: Optional[set] = None) -> ScanStats:
        self.cancel.clear()
        stats = ScanStats()
        for path in self.iter_files(roots):
            if self.cancel.is_set():
                break
            if extensions and os.path.splitext(path)[1].lower() not in extensions:
                continue
            if self.is_excluded(path):
                continue
            try:
                det = self.scan_file(path)
                stats.files += 1
            except (OSError, PermissionError):
                stats.skipped += 1
                continue
            if det:
                stats.threats += 1
                if on_detect:
                    on_detect(det)
            if on_progress and stats.files % 25 == 0:
                on_progress(path, stats)
        stats.finished = time.time()
        if on_progress:
            on_progress("", stats)
        return stats


_WINDIR = os.path.normcase(os.environ.get("WINDIR", r"C:\Windows"))
_TRUSTED_WIN = [os.path.join(_WINDIR, d) for d in ("system32", "syswow64", "winsxs", "systemapps", "servicing",
                                                  "microsoft.net", "assembly", "immersivecontrolpanel", "bitlockerdiscoveryvolumecontents")]
_OFFICE = [os.path.normcase(os.path.join(os.environ.get(v, ""), "Microsoft Office"))
           for v in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(v)]


def in_windows_dir(path):
    p = os.path.normcase(path or "")
    return os.name == "nt" and any(p.startswith(d + os.sep) for d in _TRUSTED_WIN)


def in_office_dir(path):
    p = os.path.normcase(path or "")
    return any(p.startswith(d + os.sep) for d in _OFFICE)


def is_drive_root_file(path):
    d = os.path.dirname(os.path.abspath(path))
    return os.path.dirname(d) == d   # e.g. E:\autorun.inf


SIG_MARKERS = (b"# sig # begin signature block", b"'' sig '' begin signature block", b"// sig // begin signature block",
               b"rem sig # begin signature block")


def signed_script(path, ext, head):
    """Scripts with an embedded Authenticode block that validates (e.g. Microsoft's OSPP.VBS)."""
    if ext not in SCRIPT_EXT and ext not in (".js",):
        return False
    tail = head[-200000:].lower()
    if not any(m in tail for m in SIG_MARKERS):
        return False
    return bool(winapi.is_signed_trusted(path))


def quick_scan_targets() -> list[str]:
    home = os.path.expanduser("~")
    env = os.environ
    candidates = [
        os.path.join(home, "Downloads"), os.path.join(home, "Desktop"), os.path.join(home, "Documents"),
        env.get("TEMP", ""), os.path.join(env.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
        os.path.join(env.get("PROGRAMDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"),
        os.path.join(env.get("LOCALAPPDATA", ""), "Temp"), os.path.join(env.get("WINDIR", "C:\\Windows"), "Temp"),
    ]
    out, seen = [], set()
    for c in candidates:
        if c and os.path.isdir(c) and os.path.normcase(c) not in seen:
            seen.add(os.path.normcase(c)); out.append(c)
    return out


def full_scan_targets() -> list[str]:
    if os.name == "nt":
        import string
        return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/"]
