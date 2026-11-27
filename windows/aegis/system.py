"""Windows system integration: startup-item audit, Microsoft Defender engine, autostart, hosts file check."""
import os
import subprocess
import sys

IS_WIN = os.name == "nt"
NO_WINDOW = 0x08000000 if IS_WIN else 0

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def _hive(name):
    import winreg
    return winreg.HKEY_CURRENT_USER if name == "HKCU" else winreg.HKEY_LOCAL_MACHINE


def extract_exe(command: str) -> str:
    """Pull the executable path out of a Run-key command line."""
    c = os.path.expandvars(command.strip())
    if c.startswith('"'):
        return c[1:].split('"', 1)[0]
    low = c.lower()
    for ext in (".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".com", ".scr"):
        i = low.find(ext)
        if i != -1:
            return c[: i + len(ext)]
    return c.split(" ")[0]


def startup_items():
    """Returns list of dicts: location, name, command, path."""
    items = []
    if IS_WIN:
        import winreg
        for hive, key in RUN_KEYS:
            try:
                with winreg.OpenKey(_hive(hive), key) as k:
                    i = 0
                    while True:
                        try:
                            name, val, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        items.append({"location": f"{hive}\\{key}", "name": name, "command": str(val),
                                      "path": extract_exe(str(val))})
                        i += 1
            except OSError:
                pass
    for folder in (os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup"),
                   os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        if os.path.isdir(folder):
            for f in os.listdir(folder):
                if f.lower() != "desktop.ini":
                    p = os.path.join(folder, f)
                    items.append({"location": folder, "name": f, "command": p, "path": p})
    return items


def remove_startup_item(item) -> bool:
    try:
        if item["location"].startswith(("HKCU", "HKLM")) and IS_WIN:
            import winreg
            hive, key = item["location"].split("\\", 1)
            with winreg.OpenKey(_hive(hive), key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, item["name"])
        else:
            os.remove(item["path"])
        return True
    except OSError:
        return False


def defender_path():
    for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),):
        p = os.path.join(base, "Windows Defender", "MpCmdRun.exe")
        if os.path.isfile(p):
            return p
    plat = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform")
    if os.path.isdir(plat):
        vers = sorted(os.listdir(plat), reverse=True)
        for v in vers:
            p = os.path.join(plat, v, "MpCmdRun.exe")
            if os.path.isfile(p):
                return p
    return None


def defender_scan(target: str, log=print) -> int:
    """Second-opinion scan with the Microsoft Defender engine. Returns exit code (2 = threats found)."""
    exe = defender_path()
    if not exe:
        log("Microsoft Defender engine not found on this PC.")
        return -1
    cmd = [exe, "-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation"]
    log("Running Microsoft Defender engine on " + target + " ...")
    p = subprocess.run(cmd, capture_output=True, text=True, creationflags=NO_WINDOW)
    for line in (p.stdout or "").splitlines():
        if line.strip():
            log("  [Defender] " + line.strip())
    log("Defender result: " + ("threats found" if p.returncode == 2 else "no threats" if p.returncode == 0 else f"code {p.returncode}"))
    return p.returncode


def set_autostart(enabled: bool) -> None:
    if not IS_WIN:
        return
    import winreg
    key = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            if getattr(sys, "frozen", False):
                cmd = f'"{sys.executable}" --minimized'
            else:
                cmd = f'"{sys.executable}" "{os.path.abspath(sys.argv[0])}" --minimized'
            winreg.SetValueEx(k, "AegisGuard", 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(k, "AegisGuard")
            except OSError:
                pass


def hosts_file_check():
    """Flags hosts-file entries that redirect well-known domains (a common hijack technique)."""
    path = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    watched = ("google.", "microsoft.", "windowsupdate", "facebook.", "paypal.", "bank", "apple.", "amazon.",
               "kaspersky", "avast", "eset", "malwarebytes", "virustotal", "bitdefender", "norton")
    bad = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.split("#", 1)[0].strip()
                if not s:
                    continue
                parts = s.split()
                if len(parts) >= 2 and parts[0] not in ("127.0.0.1", "0.0.0.0", "::1"):
                    if any(w in h.lower() for h in parts[1:] for w in watched):
                        bad.append(s)
    except OSError:
        pass
    return bad


def is_admin() -> bool:
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin():
    import ctypes
    params = " ".join(f'"{a}"' for a in sys.argv[1:]) if getattr(sys, "frozen", False) else " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
