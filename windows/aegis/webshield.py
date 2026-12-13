"""Web Shield: blocks malware, phishing (and optionally adult) domains system-wide and checks links.

Two layers, both work for every browser and app:
  1. Protected DNS  - switches Windows to a filtering DNS resolver (Cloudflare 1.1.1.2 / family 1.1.1.3 or Quad9),
                      with DNS-over-HTTPS on Windows 11. Blocks new threats in real time from a global feed.
  2. Local blocklist - writes the downloaded malware/phishing/adult domain lists into the hosts file.
"""
import ipaddress
import os
import re
import subprocess
import threading
import urllib.parse

from . import paths

MALICIOUS, SUSPICIOUS = "malicious", "suspicious"
CATEGORIES = ("malware", "phishing", "adult")
NO_WINDOW = 0x08000000 if os.name == "nt" else 0
BEGIN, END = "# >>> AegisGuard Web Shield (do not edit)", "# <<< AegisGuard Web Shield"
MAX_HOSTS_ENTRIES = 20_000   # larger hosts files make the Windows DNS Client service freeze
HOSTS_CATEGORIES = ("malware",)  # big lists (phishing, adult) are enforced by Protected DNS instead

DNS_PROFILES = {
    "security": ("Cloudflare Security (malware + phishing)", "1.1.1.2", "1.0.0.2", "https://security.cloudflare-dns.com/dns-query"),
    "family": ("Cloudflare Family (malware + phishing + adult)", "1.1.1.3", "1.0.0.3", "https://family.cloudflare-dns.com/dns-query"),
    "quad9": ("Quad9 (malware + phishing)", "9.9.9.9", "149.112.112.112", "https://dns.quad9.net/dns-query"),
}

_sets = {}
_lock = threading.Lock()
_ip_re = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def domains_dir():
    d = os.path.join(paths.defs_dir(), "domains")
    os.makedirs(d, exist_ok=True)
    return d


_URL_HOST = re.compile(r"https?://([a-z0-9.-]+)", re.I)


def _parse(text):
    out = set()
    for line in text.splitlines():
        if "http://" in line or "https://" in line:          # CSV / URL lists (URLhaus exports)
            for h in _URL_HOST.findall(line):
                h = h.lower().strip(".")
                if "." in h and not _ip_re.match(h):
                    out.add(h)
            continue
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        parts = line.split()
        dom = parts[1] if len(parts) >= 2 and (_ip_re.match(parts[0]) or parts[0] in ("::", "::1")) else parts[0]
        dom = dom.strip(".")
        if "." in dom and dom not in ("localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0"):
            out.add(dom)
    return out


def save_domain_list(category, text) -> int:
    doms = _parse(text)
    with open(os.path.join(domains_dir(), category + ".txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(doms)))
    with _lock:
        _sets.pop(category, None)
    return len(doms)


def custom_blocklist():
    return os.path.join(domains_dir(), "custom.txt")


def load(category):
    with _lock:
        if category not in _sets:
            p = os.path.join(domains_dir(), category + ".txt")
            try:
                with open(p, "r", encoding="utf-8") as fh:
                    _sets[category] = {l.strip() for l in fh if l.strip()}
            except OSError:
                _sets[category] = set()
        return _sets[category]


def counts():
    return {c: len(load(c)) for c in CATEGORIES + ("custom",)}


def domain_category(domain):
    """Returns the blocklist category of a domain or any parent domain."""
    domain = domain.lower().strip(".")
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        d = ".".join(parts[i:])
        for c in ("custom",) + CATEGORIES:
            if d in load(c):
                return c
    return None


BRANDS = ("paypal", "apple", "microsoft", "office365", "outlook", "google", "facebook", "instagram", "whatsapp", "amazon",
          "netflix", "binance", "coinbase", "metamask", "bankofamerica", "chase", "wellsfargo", "dhl", "fedex", "usps",
          "alrajhi", "stcpay", "absher", "gcash", "bdo", "bpi", "metrobank", "maya", "lazada", "shopee")
OFFICIAL = ("google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "microsoft.com", "microsoftonline.com",
            "live.com", "office.com", "office365.com", "outlook.com", "windows.net", "azure.com", "apple.com", "icloud.com", "amazon.com",
            "amazonaws.com", "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net", "netflix.com", "nflxvideo.net",
            "paypal.com", "paypalobjects.com", "binance.com", "coinbase.com", "metamask.io", "dhl.com", "fedex.com", "usps.com",
            "alrajhibank.com.sa", "stcpay.com.sa", "absher.sa", "gcash.com", "bdo.com.ph", "bpi.com.ph", "metrobank.com.ph", "maya.ph",
            "lazada.com.ph", "shopee.ph", "chase.com", "wellsfargo.com", "bankofamerica.com")
SUSPICIOUS_TLDS = (".zip", ".mov", ".top", ".xyz", ".icu", ".cfd", ".sbs", ".rest", ".click", ".country", ".gq", ".tk", ".ml", ".cf", ".ga")


def check_url_local(url):
    """Offline check. Returns (verdict, reason) or None."""
    try:
        u = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    if not host:
        return None
    cat = domain_category(host)
    if cat in ("malware", "custom"):
        return MALICIOUS, "Malware"
    if cat == "phishing":
        return MALICIOUS, "Phishing"
    return None


def analyze_url(url):
    """Offline check + heuristics. Returns (verdict or None, list_of_reasons)."""
    reasons = []
    hit = check_url_local(url)
    if hit:
        return hit[0], [f"listed as {hit[1].lower()} site"]
    u = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    host = (u.hostname or "").lower()
    score = 0
    try:
        ipaddress.ip_address(host)
        score += 30; reasons.append("uses a raw IP address instead of a domain")
    except ValueError:
        pass
    if "xn--" in host:
        score += 35; reasons.append("internationalised (look-alike) domain")
    if "@" in u.netloc:
        score += 40; reasons.append("'@' trick hides the real destination")
    if host.count(".") >= 4:
        score += 15; reasons.append("many sub-domains")
    if host.endswith(SUSPICIOUS_TLDS):
        score += 15; reasons.append("high-abuse top-level domain")
    official = any(host == o or host.endswith("." + o) for o in OFFICIAL)
    for b in BRANDS if not official else ():
        if b in host:
            score += 35; reasons.append(f"mentions '{b}' but is not {b}'s official domain")
            break
    if re.search(r"(login|verify|secure|account|update|wallet|signin|unlock)", host + u.path) and score:
        score += 10; reasons.append("credential-harvesting keywords")
    if domain_category(host) == "adult":
        reasons.append("adult content")
    if score >= 60:
        return MALICIOUS, reasons
    if score >= 30:
        return SUSPICIOUS, reasons
    return None, reasons


# ------------------------------------------------------------------ hosts-file blocking
def hosts_path():
    return os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def _strip_section(text):
    out, skip = [], False
    for line in text.splitlines():
        if line.strip() == BEGIN:
            skip = True; continue
        if line.strip() == END:
            skip = False; continue
        if not skip:
            out.append(line)
    return "\n".join(out).rstrip() + "\n"


def apply_hosts(categories, log=print) -> int:
    """Writes enabled categories into the hosts file. Needs administrator rights."""
    doms = set(load("custom"))
    for c in categories:
        if c in HOSTS_CATEGORIES:
            doms |= load(c)
    doms = sorted(doms)[:MAX_HOSTS_ENTRIES]
    with open(hosts_path(), "r", encoding="utf-8", errors="ignore") as fh:
        text = _strip_section(fh.read())
    if doms:
        text += BEGIN + "\n" + "\n".join("0.0.0.0 " + d for d in doms) + "\n" + END + "\n"
    with open(hosts_path(), "w", encoding="utf-8") as fh:
        fh.write(text)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)
    log(f"Web Shield hosts blocklist: {len(doms):,} domains blocked")
    return len(doms)


def remove_hosts(log=print):
    if os.path.isfile(hosts_path()):
        with open(hosts_path(), "r", encoding="utf-8", errors="ignore") as fh:
            text = _strip_section(fh.read())
        with open(hosts_path(), "w", encoding="utf-8") as fh:
            fh.write(text)
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)
        log("Web Shield hosts blocklist removed")


# ------------------------------------------------------------------ Protected DNS
def _adapters():
    if os.name != "nt":
        return []
    p = subprocess.run(["netsh", "interface", "show", "interface"], capture_output=True, text=True, creationflags=NO_WINDOW)
    names = []
    for line in p.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[1].lower() == "connected":
            names.append(parts[3].strip())
    return names


def set_protected_dns(profile, log=print):
    """profile: 'security' | 'family' | 'quad9' | None (restore automatic DNS)."""
    if os.name != "nt":
        raise RuntimeError("Protected DNS is Windows-only")
    for name in _adapters():
        if profile:
            _, p1, p2, doh = DNS_PROFILES[profile]
            cmds = [["netsh", "interface", "ipv4", "set", "dnsservers", f"name={name}", "static", p1, "primary", "validate=no"],
                    ["netsh", "interface", "ipv4", "add", "dnsservers", f"name={name}", p2, "index=2", "validate=no"]]
        else:
            cmds = [["netsh", "interface", "ipv4", "set", "dnsservers", f"name={name}", "dhcp"]]
        for c in cmds:
            subprocess.run(c, capture_output=True, creationflags=NO_WINDOW)
        log(f"DNS for '{name}': {DNS_PROFILES[profile][0] if profile else 'automatic (DHCP)'}")
    if profile:
        _, p1, p2, doh = DNS_PROFILES[profile]
        for ip in (p1, p2):   # Windows 11: encrypt DNS (DNS-over-HTTPS)
            subprocess.run(["netsh", "dns", "add", "encryption", f"server={ip}", f"dohtemplate={doh}",
                            "autoupgrade=yes", "udpfallback=yes"], capture_output=True, creationflags=NO_WINDOW)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True, creationflags=NO_WINDOW)


def outlook_attachment_folders():
    """Folders where Outlook/Windows Mail store opened attachments - added to real-time protection."""
    la = os.environ.get("LOCALAPPDATA", "")
    cands = [os.path.join(la, r"Microsoft\Windows\INetCache\Content.Outlook"),
             os.path.join(la, r"Microsoft\Olk\Attachments"),
             os.path.join(la, r"Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\Files")]
    return [c for c in cands if os.path.isdir(c)]


def thunderbird_mailboxes():
    base = os.path.join(os.environ.get("APPDATA", ""), "Thunderbird", "Profiles")
    out = []
    for dp, _, fns in os.walk(base) if os.path.isdir(base) else []:
        for f in fns:
            if f in ("Inbox", "Junk") or (not os.path.splitext(f)[1] and "Mail" in dp and os.path.getsize(os.path.join(dp, f)) > 0):
                out.append(os.path.join(dp, f))
    return out[:200]
