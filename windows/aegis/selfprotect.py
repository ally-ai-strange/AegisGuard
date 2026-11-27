"""Self-protection: watchdog that restarts AegisGuard if killed, elevated autostart, locked-down data folder,
process-kill protection, and a settings PIN."""
import hashlib
import os
import subprocess
import sys
import time

from . import paths, winapi

NO_WINDOW = 0x08000000 if os.name == "nt" else 0
TASK = "AegisGuard Protection"


def _exe_cmd(extra):
    if getattr(sys, "frozen", False):
        return [sys.executable] + extra
    return [sys.executable, os.path.abspath(sys.argv[0])] + extra


def flag_file():
    return os.path.join(paths.data_dir(), "clean_exit.flag")


def mark_clean_exit():
    try:
        open(flag_file(), "w").close()
    except OSError:
        pass


def clear_clean_exit():
    try:
        os.remove(flag_file())
    except OSError:
        pass


def start_watchdog():
    """Launches the watchdog process that revives AegisGuard if it is terminated."""
    try:
        return subprocess.Popen(_exe_cmd(["--watchdog", str(os.getpid())]),
                                creationflags=0x00000008 if os.name == "nt" else 0, close_fds=True)
    except OSError:
        return None


def watchdog_main(pid: int):
    """Runs in the watchdog process."""
    winapi.harden_own_process()
    revivals = []
    while True:
        time.sleep(2)
        if pid in winapi.list_processes():
            continue
        if os.path.exists(flag_file()):
            return  # user exited normally
        revivals = [t for t in revivals if time.time() - t < 600] + [time.time()]
        if len(revivals) > 5:
            return  # crashing repeatedly: stop instead of looping
        time.sleep(1)
        p = subprocess.Popen(_exe_cmd(["--minimized", "--revived"]))
        pid = p.pid


def install_elevated_autostart():
    """Creates a logon task that starts AegisGuard with admin rights and no UAC prompt (needs admin once)."""
    cmd = " ".join(f'"{c}"' for c in _exe_cmd(["--minimized"]))
    p = subprocess.run(["schtasks", "/Create", "/TN", TASK, "/TR", cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"],
                       capture_output=True, text=True, creationflags=NO_WINDOW)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout).strip() or "schtasks failed (run as administrator)")


def remove_elevated_autostart():
    subprocess.run(["schtasks", "/Delete", "/TN", TASK, "/F"], capture_output=True, creationflags=NO_WINDOW)


def lock_data_folder():
    """Only SYSTEM and Administrators may change AegisGuard's definitions, quarantine and settings."""
    if os.name != "nt" or not winapi_is_admin():
        return False
    d = paths.data_dir()
    p = subprocess.run(["icacls", d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
                        "*S-1-5-32-545:(OI)(CI)RX", "/T", "/C", "/Q"], capture_output=True, creationflags=NO_WINDOW)
    return p.returncode == 0


def winapi_is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def hash_pin(pin: str) -> str:
    salt = b"AegisGuard-settings-pin"
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 200_000).hex()


def check_pin(settings, pin: str) -> bool:
    h = settings.get("settings_pin_hash", "")
    return not h or hash_pin(pin or "") == h


def integrity_report():
    """Verifies AegisGuard's own executable is intact relative to the hash recorded at first run."""
    exe = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])
    rec = os.path.join(paths.data_dir(), "integrity.txt")
    try:
        with open(exe, "rb") as fh:
            cur = hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return "unknown"
    try:
        with open(rec, "r") as fh:
            saved_exe, saved = fh.read().split("|", 1)
        changed = saved_exe == exe and saved != cur
    except (OSError, ValueError):
        changed = False
    try:
        with open(rec, "w") as fh:
            fh.write(exe + "|" + cur)
    except OSError:
        pass
    return "CHANGED" if changed else "ok"
