"""Definition updates from many sources.

Each source line may start with a type prefix; without one the type is detected automatically:
  defs:<url>              AegisGuard JSON definitions
  hashes:<url>            SHA-256 / MD5 / SHA-1 list (plain text or zip), e.g. abuse.ch MalwareBazaar
  clamav:<url-or-path>    ClamAV main.cvd / daily.cvd / .hdb / .hsb (hash signatures are imported)
  domains-malware:<url>   hosts-file or domain list for Web Shield (also domains-phishing:, domains-adult:)
"""
import hashlib
import io
import re
import json
import os
import shutil
import ssl
import urllib.parse
import urllib.request
import zipfile

from . import paths, hashdb

DEFAULT_SOURCES = paths.DEFAULT_SOURCES


def _fetch(url: str, settings=None, timeout=60) -> bytes:
    headers = {"User-Agent": "AegisGuard/2.0"}
    host = urllib.parse.urlparse(url).hostname or ""
    if settings and host.endswith("abuse.ch") and settings.get("abuse_ch_key"):
        headers["Auth-Key"] = settings["abuse_ch_key"]
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
        return r.read(1024 * 1024 * 1024)


def _unzip_text(data: bytes) -> bytes:
    if data[:2] != b"PK":
        return data
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for n in z.namelist():
            if not n.endswith("/"):
                out.append(z.read(n))
    return b"\n".join(out)


def _split(source):
    for p in ("defs", "hashes", "clamav", "domains-malware", "domains-phishing", "domains-adult"):
        if source.startswith(p + ":"):
            return p, source[len(p) + 1:].strip()
    return None, source.strip()


def merge_json(incoming: dict):
    target = paths.user_definitions()
    existing = {}
    if os.path.isfile(target):
        with open(target, "r", encoding="utf-8") as fh:
            existing = json.load(fh)
    merged = existing or {"version": "0", "sha256": {}, "patterns": [], "rules": []}
    merged["version"] = max(str(merged.get("version", "0")), str(incoming.get("version", "0")))
    merged.setdefault("sha256", {}).update(incoming.get("sha256", {}))
    for key in ("patterns", "rules"):
        by_name = {x["name"]: x for x in merged.get(key, [])}
        by_name.update({x["name"]: x for x in incoming.get(key, [])})
        merged[key] = list(by_name.values())
    with open(target, "w", encoding="utf-8") as fh:
        json.dump(merged, fh, indent=1)
    return merged["version"]


def import_clamav(path_or_folder, log=print) -> int:
    """Copies ClamAV databases (file or folder) into AegisGuard. Returns files imported."""
    files = []
    if os.path.isdir(path_or_folder):
        for f in os.listdir(path_or_folder):
            if f.lower().endswith((".cvd", ".cld", ".hdb", ".hsb", ".hdu", ".hsu")):
                files.append(os.path.join(path_or_folder, f))
    elif os.path.isfile(path_or_folder):
        files.append(path_or_folder)
    for f in files:
        shutil.copy2(f, os.path.join(hashdb.clam_dir(), os.path.basename(f)))
        log(f"Imported ClamAV database {os.path.basename(f)}")
    return len(files)


def update(sources, log=print, settings=None, defs=None) -> int:
    """Downloads every source. Returns the number that succeeded. Rebuilds the hash database if needed."""
    from . import webshield
    ok, rebuild = 0, False
    for raw in sources:
        kind, url = _split(raw)
        if not url or "YOUR_GITHUB_USER" in url:
            continue
        if "{ABUSE_KEY}" in url:
            key = (settings or {}).get("abuse_ch_key", "").strip()
            if not key:
                log(f"Skipped {url.split('/v2')[0]}: add your free abuse.ch Auth-Key in Settings → Cloud & identity")
                continue
            url = url.replace("{ABUSE_KEY}", key)
        try:
            data = open(url, "rb").read() if os.path.isfile(url) else _fetch(url, settings)
        except Exception as e:
            shown = re.sub(r"/exports/[^/]+/", "/exports/<key>/", url)
            hint = " (check your abuse.ch Auth-Key)" if "abuse.ch" in url and ("401" in str(e) or "403" in str(e)) else ""
            log(f"Update failed for {shown}: {e}{hint}")
            continue
        try:
            if kind == "clamav" or (kind is None and data[:10] == b"ClamAV-VDB"):
                name = os.path.basename(urllib.parse.urlparse(url).path) or "clamav.cvd"
                if data[:10] != b"ClamAV-VDB" and not name.endswith((".hdb", ".hsb")):
                    raise ValueError("not a ClamAV database (the ClamAV mirror may have refused the download)")
                with open(os.path.join(hashdb.clam_dir(), name), "wb") as fh:
                    fh.write(data)
                rebuild = True
                log(f"Downloaded ClamAV database {name} ({len(data) // 1024:,} KB)")
            elif kind and kind.startswith("domains-"):
                n = webshield.save_domain_list(kind.split("-", 1)[1], _unzip_text(data).decode("utf-8", "ignore"))
                log(f"Web Shield {kind.split('-', 1)[1]} list: {n:,} domains")
            else:
                text = _unzip_text(data).decode("utf-8", "ignore").lstrip()
                if kind == "defs" or (kind is None and text.startswith("{")):
                    v = merge_json(json.loads(text))
                    log(f"Updated definitions from {url} (version {v})")
                else:
                    hashes = {h.lower() for h in re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", text)}
                    if not hashes:   # MD5 / SHA-1 / ClamAV-style lists
                        hashes = {l.strip().split(":")[0].lower() for l in text.splitlines()
                                  if len(l.strip().split(":")[0]) in (32, 40) and not l.startswith("#")}
                    if not hashes:
                        raise ValueError("no hashes found")
                    fn = os.path.join(hashdb.feeds_dir(), "feed_" + hashlib.md5(url.encode()).hexdigest()[:8] + ".txt")
                    old = set()
                    if os.path.isfile(fn):
                        with open(fn, "r", encoding="utf-8") as fh:
                            old = {l.strip() for l in fh}
                    allh = old | hashes
                    with open(fn, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(sorted(allh)))
                    rebuild = rebuild or len(allh) != len(old)
                    log(f"Hash feed {url}: +{len(allh) - len(old):,} new ({len(allh):,} total)")
            ok += 1
        except Exception as e:
            log(f"Could not use {re.sub(r'/exports/[^/]+/', '/exports/<key>/', url)}: {e}")
    if rebuild:
        rebuild_db(log, defs)
    return ok


def rebuild_db(log=print, defs=None):
    if defs is not None:
        defs.hashdb.close()
    try:
        hashdb.build(log)
    finally:
        if defs is not None:
            defs.load()
