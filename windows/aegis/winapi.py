"""Thin ctypes wrappers around the Windows APIs AegisGuard needs. Every function degrades gracefully off Windows."""
import ctypes
import os
import time

IS_WIN = os.name == "nt"

if IS_WIN:
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    wintrust = ctypes.WinDLL("wintrust")

    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]

PROCESS_TERMINATE = 0x0001
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x2


if IS_WIN:
    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]


def list_processes():
    """Returns {pid: (exe_name, parent_pid)}."""
    out = {}
    if not IS_WIN:
        for pid in os.listdir("/proc") if os.path.isdir("/proc") else []:
            if pid.isdigit():
                try:
                    with open(f"/proc/{pid}/comm") as fh:
                        out[int(pid)] = (fh.read().strip(), 0)
                except OSError:
                    pass
        return out
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (None, wintypes.HANDLE(-1).value):
        return out
    try:
        e = PROCESSENTRY32W()
        e.dwSize = ctypes.sizeof(e)
        ok = k32.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            out[e.th32ProcessID] = (e.szExeFile, e.th32ParentProcessID)
            ok = k32.Process32NextW(snap, ctypes.byref(e))
    finally:
        k32.CloseHandle(snap)
    return out


def process_path(pid):
    if not IS_WIN:
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = wintypes.DWORD(len(buf))
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
    finally:
        k32.CloseHandle(h)
    return None


def process_start_time(pid):
    """Unix timestamp of process creation, or None."""
    if not IS_WIN:
        try:
            return os.stat(f"/proc/{pid}").st_ctime
        except OSError:
            return None
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        c, e, k, u = (wintypes.FILETIME() for _ in range(4))
        if k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(k), ctypes.byref(u)):
            ft = (c.dwHighDateTime << 32) | c.dwLowDateTime
            return ft / 1e7 - 11644473600
    finally:
        k32.CloseHandle(h)
    return None


_protected = set()


def protected_pids():
    """AegisGuard's own process, its watchdog and every parent up the chain (never suspended or killed)."""
    if not _protected:
        procs = list_processes()
        pid = os.getpid()
        while pid and pid not in _protected:
            _protected.add(pid)
            pid = procs.get(pid, ("", 0))[1]
        _protected.update({0, 4})
    return _protected


def protect_pid(pid):
    protected_pids().add(pid)


def _with_process(pid, access, fn):
    if not IS_WIN:
        return False
    h = k32.OpenProcess(access, False, pid)
    if not h:
        return False
    try:
        return fn(h)
    finally:
        k32.CloseHandle(h)


def suspend(pid):
    if not IS_WIN or pid in protected_pids():
        return False  # process control is Windows-only; never touch our own process tree
    return _with_process(pid, PROCESS_SUSPEND_RESUME, lambda h: ntdll.NtSuspendProcess(h) == 0)


def resume(pid):
    if not IS_WIN or pid in protected_pids():
        return False  # process control is Windows-only; never touch our own process tree
    return _with_process(pid, PROCESS_SUSPEND_RESUME, lambda h: ntdll.NtResumeProcess(h) == 0)


def terminate(pid):
    if not IS_WIN or pid in protected_pids():
        return False  # process control is Windows-only; never touch our own process tree
    return _with_process(pid, PROCESS_TERMINATE, lambda h: bool(k32.TerminateProcess(h, 1)))


# ------------------------------------------------------------ Authenticode
if IS_WIN:
    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p), ("pSIPClientData", ctypes.c_void_p),
                    ("dwUIChoice", wintypes.DWORD), ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", ctypes.c_void_p)]

    _VERIFY_V2 = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wintrust.WinVerifyTrust.restype = ctypes.c_long

_sig_cache = {}


def is_signed_trusted(path):
    """True if the file carries a valid Authenticode signature chaining to a trusted root.
    Returns None when it can't be determined (non-Windows)."""
    if not IS_WIN:
        return None
    try:
        key = (os.path.normcase(path), os.path.getmtime(path))
    except OSError:
        return False
    if key in _sig_cache:
        return _sig_cache[key]
    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None)
    wd = WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wd.dwUIChoice = 2            # WTD_UI_NONE
    wd.fdwRevocationChecks = 0   # WTD_REVOKE_NONE
    wd.dwUnionChoice = 1         # WTD_CHOICE_FILE
    wd.pFile = ctypes.pointer(fi)
    wd.dwStateAction = 1         # WTD_STATEACTION_VERIFY
    wd.dwProvFlags = 0x1000      # WTD_CACHE_ONLY_URL_RETRIEVAL (no network)
    res = wintrust.WinVerifyTrust(None, ctypes.byref(_VERIFY_V2), ctypes.byref(wd))
    wd.dwStateAction = 2         # WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(None, ctypes.byref(_VERIFY_V2), ctypes.byref(wd))
    ok = res == 0
    if len(_sig_cache) > 20000:
        _sig_cache.clear()
    _sig_cache[key] = ok
    return ok


# ------------------------------------------------------------ DPAPI
if IS_WIN:
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(b: bytes):
    buf = ctypes.create_string_buffer(b, len(b))
    return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def dpapi_protect(data: bytes, entropy: bytes) -> bytes:
    src, _k1 = _blob(data)
    ent, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(src), "AegisGuard", ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k32.LocalFree(out.pbData)


def dpapi_unprotect(data: bytes, entropy: bytes) -> bytes:
    src, _k1 = _blob(data)
    ent, _k2 = _blob(entropy)
    out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):
        raise ValueError("Wrong master password or vault belongs to another Windows account")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k32.LocalFree(out.pbData)


# ------------------------------------------------------------ Restart Manager: who has these files open?
def processes_using(files):
    """Returns PIDs that currently hold any of the files open (best effort)."""
    if not IS_WIN or not files:
        return []
    try:
        rm = ctypes.WinDLL("rstrtmgr")

        class RM_UNIQUE_PROCESS(ctypes.Structure):
            _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

        class RM_PROCESS_INFO(ctypes.Structure):
            _fields_ = [("Process", RM_UNIQUE_PROCESS), ("strAppName", wintypes.WCHAR * 256),
                        ("strServiceShortName", wintypes.WCHAR * 64), ("ApplicationType", ctypes.c_int),
                        ("AppStatus", wintypes.ULONG), ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]

        session = wintypes.DWORD()
        key = ctypes.create_unicode_buffer(64)
        if rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
            return []
        try:
            arr = (wintypes.LPCWSTR * len(files))(*files)
            if rm.RmRegisterResources(session, len(files), arr, 0, None, 0, None) != 0:
                return []
            needed, count, reasons = wintypes.UINT(0), wintypes.UINT(64), wintypes.DWORD(0)
            infos = (RM_PROCESS_INFO * 64)()
            if rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), infos, ctypes.byref(reasons)) != 0:
                return []
            return [infos[i].Process.dwProcessId for i in range(count.value)]
        finally:
            rm.RmEndSession(session)
    except Exception:
        return []


# ------------------------------------------------------------ self-protection
def harden_own_process():
    """Removes PROCESS_TERMINATE for non-admin users from AegisGuard's own process DACL,
    so ordinary (non-elevated) malware cannot kill it."""
    if not IS_WIN:
        return False
    try:
        sd = ctypes.c_void_p()
        sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;AU)"
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
            return False
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        advapi.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted))
        advapi.SetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        res = advapi.SetSecurityInfo(k32.GetCurrentProcess(), 6, 4, None, None, dacl, None)  # SE_KERNEL_OBJECT, DACL
        k32.LocalFree(sd)
        return res == 0
    except Exception:
        return False


def file_entropy_sample(path, n=65536):
    import math
    try:
        with open(path, "rb") as fh:
            data = fh.read(n)
    except OSError:
        return 0.0
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    L = len(data)
    return -sum(c / L * math.log2(c / L) for c in counts if c)


def now():
    return time.time()
