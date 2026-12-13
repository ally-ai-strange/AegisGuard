"""Deep analysis: archives, Office macros, encoded PowerShell, PE capabilities, email, and Windows Sandbox."""
import base64
import email
import email.policy
import io
import mailbox
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_DEPTH = 3
ARCHIVE_EXT = {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".odt", ".xpi", ".nupkg", ".appx", ".msix", ".vsix"}
SEVENZIP_EXT = {".7z", ".rar", ".iso", ".img", ".cab", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".vhd", ".vhdx", ".arj", ".lzh", ".msi"}
DANGEROUS_ATTACH = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1",
                    ".lnk", ".iso", ".img", ".vhd", ".one", ".msi", ".jar", ".cpl", ".reg", ".chm", ".xll", ".appx"}


# ------------------------------------------------------------------ archives
def iter_zip(data_or_path):
    """Yields (name, bytes, encrypted) for members of a zip, with zip-bomb limits."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data_or_path) if isinstance(data_or_path, (bytes, bytearray)) else data_or_path)
    except (zipfile.BadZipFile, OSError, ValueError):
        return
    total = 0
    with zf:
        for info in zf.infolist()[:5000]:
            if info.is_dir():
                continue
            enc = bool(info.flag_bits & 0x1)
            if enc:
                yield info.filename, b"", True
                continue
            if info.file_size > MAX_MEMBER or (info.compress_size and info.file_size / max(info.compress_size, 1) > 500):
                continue
            total += info.file_size
            if total > MAX_TOTAL:
                return
            try:
                yield info.filename, zf.read(info), False
            except Exception:
                continue


def sevenzip_exe():
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        p = os.path.join(base, "7-Zip", "7z.exe")
        if os.path.isfile(p):
            return p
    return shutil.which("7z")


def iter_7z(path):
    """Extracts .7z/.rar/.iso/... with a local 7-Zip install (if present) and yields (name, bytes)."""
    exe = sevenzip_exe()
    if not exe:
        return
    tmp = tempfile.mkdtemp(prefix="aegis7z_")
    try:
        subprocess.run([exe, "x", "-y", "-pAEGISGUARD", f"-o{tmp}", path], capture_output=True, timeout=120,
                       creationflags=0x08000000 if os.name == "nt" else 0)
        total = 0
        for dp, _, fns in os.walk(tmp):
            for f in fns:
                p = os.path.join(dp, f)
                try:
                    sz = os.path.getsize(p)
                    if sz > MAX_MEMBER:
                        continue
                    total += sz
                    if total > MAX_TOTAL:
                        return
                    with open(p, "rb") as fh:
                        yield os.path.relpath(p, tmp), fh.read()
                except OSError:
                    continue
    except Exception:
        return
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ Office macros (MS-OVBA)
def _ovba_decompress(data, start):
    if data[start] != 1:
        return b""
    pos, out = start + 1, bytearray()
    while pos + 2 <= len(data):
        header = int.from_bytes(data[pos:pos + 2], "little")
        if (header >> 12) & 0x7 != 0b011:
            break
        chunk_end = min(len(data), pos + (header & 0x0FFF) + 3)
        pos += 2
        dstart = len(out)
        if not (header >> 15) & 1:
            out += data[pos:pos + 4096]; pos += 4096
            continue
        while pos < chunk_end:
            flags = data[pos]; pos += 1
            for bit in range(8):
                if pos >= chunk_end:
                    break
                if not (flags >> bit) & 1:
                    out.append(data[pos]); pos += 1
                else:
                    if pos + 2 > len(data):
                        return bytes(out)
                    token = int.from_bytes(data[pos:pos + 2], "little"); pos += 2
                    diff = len(out) - dstart
                    bits = max((diff - 1).bit_length(), 4)
                    offset = (token >> (16 - bits)) + 1
                    length = (token & (0xFFFF >> bits)) + 3
                    if offset > len(out):
                        return bytes(out)
                    for _ in range(length):
                        out.append(out[-offset])
        if len(out) > 8 * 1024 * 1024:
            break
    return bytes(out)


def extract_vba(data: bytes) -> str:
    """Returns decompressed VBA source found in an OLE document or vbaProject.bin."""
    sources, seen = [], 0
    idx = data.find(b"\x00Attribut")
    while idx != -1 and seen < 200:
        seen += 1
        if idx >= 3 and data[idx - 3] == 1:
            try:
                src = _ovba_decompress(data, idx - 3)
                if b"Attribute VB_" in src:
                    sources.append(src.decode("latin-1"))
            except Exception:
                pass
        idx = data.find(b"\x00Attribut", idx + 1)
    return "\n".join(sources)


MACRO_AUTO = ("autoopen", "auto_open", "document_open", "workbook_open", "autoexec", "auto_close", "document_close", "workbook_activate", "presentation_open")
MACRO_BAD = ("shell(", "wscript.shell", "shell.application", "urldownloadtofile", "powershell", "cmd.exe", "cmd /c", "msxml2.xmlhttp",
             "winhttp.winhttprequest", "adodb.stream", "callbyname", "shellexecute", "createobject(\"scripting.filesystemobject", "certutil",
             "bitsadmin", "regsvr32", "mshta", "rundll32", "environ(\"temp", "chr(", "strreverse")
MACRO_SHELLCODE = ("virtualalloc", "rtlmovememory", "createthread", "enumsystemcodepages", "callwindowproc")


def analyze_macros(vba: str):
    """Returns (verdict, name, score, reasons) or None."""
    if not vba:
        return None
    low = vba.lower()
    auto = [a for a in MACRO_AUTO if a in low]
    bad = [b for b in MACRO_BAD if b in low]
    sc = [s for s in MACRO_SHELLCODE if s in low]
    reasons = []
    if auto:
        reasons.append("runs automatically on open (" + ", ".join(auto[:3]) + ")")
    if bad:
        reasons.append("uses: " + ", ".join(bad[:6]))
    if len(sc) >= 2:
        return "malicious", "Macro.ShellcodeLoader", 100, reasons + ["loads shellcode into memory (" + ", ".join(sc) + ")"]
    net = [b for b in bad if b in ("urldownloadtofile", "msxml2.xmlhttp", "winhttp.winhttprequest", "adodb.stream", "powershell",
                                   "certutil", "bitsadmin", "mshta")]
    run = [b for b in bad if b in ("shell(", "wscript.shell", "shell.application", "shellexecute", "cmd.exe", "cmd /c", "regsvr32", "rundll32")]
    if auto and net and run:
        return "malicious", "Macro.Downloader", 90, reasons
    if auto and len(bad) >= 3 and (net or run):
        return "suspicious", "Macro.Suspicious", 60, reasons
    return None


# ------------------------------------------------------------------ encoded PowerShell
_ENC = re.compile(r"-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+([A-Za-z0-9+/=]{24,})", re.I)
_B64 = re.compile(r"frombase64string\(\s*['\"]([A-Za-z0-9+/=]{40,})['\"]", re.I)


def decode_powershell(text: str):
    """Returns decoded payload strings hidden in -EncodedCommand / FromBase64String."""
    out = []
    for m in _ENC.finditer(text):
        try:
            out.append(base64.b64decode(m.group(1) + "===")[:200000].decode("utf-16-le", "ignore"))
        except Exception:
            pass
    for m in _B64.finditer(text):
        try:
            raw = base64.b64decode(m.group(1) + "===")[:200000]
            s = raw.decode("utf-16-le", "ignore") if raw[1:2] == b"\x00" else raw.decode("utf-8", "ignore")
            out.append(s)
        except Exception:
            pass
    return out


# ------------------------------------------------------------------ PE import analysis
def pe_imports(data: bytes):
    """Returns (set_of_lowercase_api_names, dll_names, has_signature_dir) or None."""
    try:
        if data[:2] != b"MZ":
            return None
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e:e + 4] != b"PE\0\0":
            return None
        nsec = struct.unpack_from("<H", data, e + 6)[0]
        optsz = struct.unpack_from("<H", data, e + 20)[0]
        opt = e + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        pe64 = magic == 0x20B
        ddoff = opt + (112 if pe64 else 96)
        imp_rva = struct.unpack_from("<I", data, ddoff + 8)[0]
        sec_rva, sec_size = struct.unpack_from("<II", data, ddoff + 4 * 8)
        sections = []
        so = opt + optsz
        for i in range(min(nsec, 96)):
            o = so + i * 40
            vsize, va, rawsz, rawptr = struct.unpack_from("<IIII", data, o + 8)
            sections.append((va, max(vsize, rawsz), rawptr))

        def off(rva):
            for va, sz, raw in sections:
                if va <= rva < va + sz:
                    return rva - va + raw
            return None

        apis, dlls = set(), set()
        o = off(imp_rva) if imp_rva else None
        count = 0
        while o is not None and o + 20 <= len(data) and count < 256:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, o)
            if not (oft or name_rva or ft):
                break
            no = off(name_rva)
            if no is not None:
                dlls.add(data[no:data.find(b"\0", no, no + 256)].decode("latin-1").lower())
            to = off(oft or ft)
            step = 8 if pe64 else 4
            n = 0
            while to is not None and to + step <= len(data) and n < 4096:
                val = struct.unpack_from("<Q" if pe64 else "<I", data, to)[0]
                if not val:
                    break
                if not (val >> (63 if pe64 else 31)) & 1:
                    ho = off(val & 0x7FFFFFFF)
                    if ho is not None:
                        nm = data[ho + 2:data.find(b"\0", ho + 2, ho + 258)]
                        apis.add(nm.decode("latin-1").lower())
                to += step; n += 1
            o += 20; count += 1
        return apis, dlls, sec_size > 0
    except (struct.error, IndexError):
        return None


def pe_capabilities(data: bytes):
    """Scores dangerous capability combinations from the import table. Returns (score, reasons)."""
    r = pe_imports(data)
    if not r:
        return 0, []
    apis, dlls, _ = r

    def has(*names):
        return any(n in apis for n in names)
    score, reasons = 0, []
    if has("virtualallocex") and has("writeprocessmemory") and has("createremotethread", "ntcreatethreadex", "queueuserapc", "rtlcreateuserthread", "setthreadcontext"):
        score += 35; reasons.append("process-injection API combination")
    if has("ntunmapviewofsection", "zwunmapviewofsection") and has("setthreadcontext") and has("resumethread"):
        score += 35; reasons.append("process-hollowing API combination")
    if has("setwindowshookexa", "setwindowshookexw") and has("getasynckeystate", "getkeystate", "getkeyboardstate"):
        score += 25; reasons.append("keyboard-hook (keylogger) API combination")
    if has("urldownloadtofilea", "urldownloadtofilew") and has("winexec", "shellexecutea", "shellexecutew", "createprocessa", "createprocessw"):
        score += 20; reasons.append("downloads and executes files")
    if has("cryptunprotectdata") and has("credenumeratea", "credenumeratew", "credreada", "credreadw"):
        score += 20; reasons.append("reads saved Windows credentials")
    if has("cryptencrypt", "bcryptencrypt") and has("findfirstfilew", "findfirstfileexw") and has("movefileexw", "setfileattributesw"):
        score += 15; reasons.append("file-encryption + directory traversal (ransomware-like)")
    if len(apis) <= 6 and has("getprocaddress") and has("loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw"):
        score += 20; reasons.append("hides its imports (resolves APIs at runtime)")
    if has("isdebuggerpresent", "checkremotedebuggerpresent") and score:
        score += 5; reasons.append("anti-debugging checks")
    return score, reasons


# ------------------------------------------------------------------ email
_URL = re.compile(r"https?://[^\s\"'<>()]+", re.I)


def email_parts(raw: bytes):
    """Returns (attachments[(name, bytes)], urls[], subject) for a raw RFC-822 message."""
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    atts, urls = [], set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        fn = part.get_filename()
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        ctype = part.get_content_type()
        if fn or ctype.startswith(("application/", "image/svg")):
            atts.append((fn or "attachment.bin", payload[:MAX_MEMBER]))
        if ctype in ("text/plain", "text/html"):
            urls.update(_URL.findall(payload.decode("utf-8", "ignore"))[:500])
    return atts, sorted(urls), str(msg.get("subject", ""))


def iter_mailbox(path):
    """Yields raw messages from an mbox file (Thunderbird etc.)."""
    try:
        for m in mailbox.mbox(path, create=False):
            yield m.as_bytes()
    except Exception:
        return


# ------------------------------------------------------------------ Windows Sandbox (dynamic analysis)
def sandbox_available():
    return os.path.isfile(os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "WindowsSandbox.exe"))


def run_in_sandbox(path, autorun=False, network=False):
    """Opens the file inside a disposable Windows Sandbox VM (read-only copy, no network by default)."""
    if not sandbox_available():
        raise RuntimeError("Windows Sandbox is not enabled. Run in an admin PowerShell:\n"
                           "Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM\n"
                           "(Windows 10/11 Pro, Enterprise or Education) then restart.")
    tmp = tempfile.mkdtemp(prefix="aegis_sbx_")
    shutil.copy2(path, tmp)
    inside = r"C:\Users\WDAGUtilityAccount\Desktop\Sample"
    target = inside + "\\" + os.path.basename(path)
    cmd = f'cmd.exe /c start "" "{target}"' if autorun else f"explorer.exe {inside}"
    wsb = os.path.join(tmp, "AegisSandbox.wsb")
    with open(wsb, "w", encoding="utf-8") as fh:
        fh.write(f"""<Configuration>
  <Networking>{'Default' if network else 'Disable'}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder><HostFolder>{tmp}</HostFolder><SandboxFolder>{inside}</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>{cmd}</Command></LogonCommand>
</Configuration>""")
    os.startfile(wsb)  # noqa: only on Windows
    return wsb
