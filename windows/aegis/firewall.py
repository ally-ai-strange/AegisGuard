"""Firewall control (on top of Windows Defender Firewall) and live connection monitor."""
import os
import re
import subprocess

from . import winapi

NO_WINDOW = 0x08000000 if os.name == "nt" else 0
PREFIX = "AegisGuard Block - "


def _netsh(*args):
    p = subprocess.run(["netsh", "advfirewall", *args], capture_output=True, text=True, creationflags=NO_WINDOW)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def status():
    """Returns {profile: 'ON'/'OFF'}."""
    if os.name != "nt":
        return {}
    _, out = _netsh("show", "allprofiles", "state")
    res, prof = {}, None
    for line in out.splitlines():
        m = re.match(r"^(Domain|Private|Public) Profile", line.strip())
        if m:
            prof = m.group(1)
        elif prof and line.strip().lower().startswith("state"):
            res[prof] = line.split()[-1].upper()
    return res


def enable_all():
    return _netsh("set", "allprofiles", "state", "on")


def stealth_mode(on: bool):
    """Blocks all unsolicited inbound connections (even ones other apps allowed)."""
    policy = "blockinboundalways,allowoutbound" if on else "blockinbound,allowoutbound"
    return _netsh("set", "allprofiles", "firewallpolicy", policy)


def block_program(path):
    name = PREFIX + os.path.basename(path)
    for d in ("out", "in"):
        code, out = _netsh("firewall", "add", "rule", f"name={name}", f"dir={d}", "action=block", f"program={path}", "enable=yes")
        if code != 0:
            raise RuntimeError(out.strip() or "netsh failed (run AegisGuard as administrator)")
    return name


def unblock_program(path):
    return _netsh("firewall", "delete", "rule", f"name={PREFIX + os.path.basename(path)}", f"program={path}")


def blocked_programs():
    if os.name != "nt":
        return []
    _, out = _netsh("firewall", "show", "rule", "name=all", "verbose")
    progs, cur = [], None
    for line in out.splitlines():
        if line.startswith("Rule Name:"):
            cur = line.split(":", 1)[1].strip()
        elif cur and cur.startswith(PREFIX) and line.strip().startswith("Program:"):
            p = line.split(":", 1)[1].strip()
            if p not in progs:
                progs.append(p)
    return progs


def connections():
    """Live TCP/UDP connections with owning program: list of dicts."""
    if os.name != "nt":
        return []
    p = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, creationflags=NO_WINDOW)
    rows, cache = [], {}
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] in ("TCP", "UDP"):
            proto, local, remote = parts[0], parts[1], parts[2]
            state = parts[3] if proto == "TCP" and len(parts) >= 5 else ""
            pid = int(parts[-1]) if parts[-1].isdigit() else 0
            if proto == "TCP" and state not in ("ESTABLISHED", "LISTENING", "SYN_SENT"):
                continue
            if pid not in cache:
                cache[pid] = winapi.process_path(pid) or ("System" if pid == 4 else str(pid))
            rows.append({"proto": proto, "local": local, "remote": remote, "state": state, "pid": pid, "program": cache[pid]})
    return rows
