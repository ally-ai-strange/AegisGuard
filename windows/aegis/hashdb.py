"""Large on-disk hash signature database (millions of entries, low memory).

Records are fixed-size and sorted, so lookups are a binary search over a memory-mapped file.
  md5.db     : md5(16)    + size(4) + name_id(4)
  sha1.db    : sha1(20)   + size(4) + name_id(4)
  sha256.db  : sha256(32) + size(4) + name_id(4)
size 0xFFFFFFFF = any size. Names live in names.dat with a 4-byte offset index in names.idx.

Sources compiled into the database:
  - plain SHA-256/MD5/SHA-1 lists (one per line; abuse.ch MalwareBazaar exports etc.)
  - ClamAV hash databases (.hdb / .hsb / .hdu / .hsu), raw or inside main.cvd / daily.cvd / *.cld
"""
import glob
import gzip
import io
import mmap
import os
import struct
import tarfile
import tempfile
import threading

from . import paths

ANY = 0xFFFFFFFF
ALGOS = {"md5": 16, "sha1": 20, "sha256": 32}


def db_dir():
    d = os.path.join(paths.defs_dir(), "hashdb")
    os.makedirs(d, exist_ok=True)
    return d


def feeds_dir():
    d = os.path.join(paths.defs_dir(), "feeds")
    os.makedirs(d, exist_ok=True)
    return d


def clam_dir():
    d = os.path.join(paths.defs_dir(), "clamav")
    os.makedirs(d, exist_ok=True)
    return d


# ---------------------------------------------------------------- reading
class HashDB:
    def __init__(self):
        self.lock = threading.Lock()
        self.maps = {}
        self.files = []
        self.names_idx = None
        self.names_dat = None
        self.counts = {a: 0 for a in ALGOS}

    def close(self):
        with self.lock:
            for m in list(self.maps.values()) + [self.names_idx, self.names_dat]:
                try:
                    m and m.close()
                except Exception:
                    pass
            for f in self.files:
                try:
                    f.close()
                except Exception:
                    pass
            self.maps, self.files, self.names_idx, self.names_dat = {}, [], None, None
            self.counts = {a: 0 for a in ALGOS}

    def _map(self, path):
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            return None
        f = open(path, "rb")
        self.files.append(f)
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

    def open(self):
        self.close()
        d = db_dir()
        with self.lock:
            for algo, n in ALGOS.items():
                m = self._map(os.path.join(d, algo + ".db"))
                if m:
                    self.maps[algo] = m
                    self.counts[algo] = len(m) // (n + 8)
            self.names_idx = self._map(os.path.join(d, "names.idx"))
            self.names_dat = self._map(os.path.join(d, "names.dat"))
        return self

    @property
    def count(self):
        return sum(self.counts.values())

    def _name(self, nid):
        try:
            start = struct.unpack_from("<I", self.names_idx, nid * 4)[0]
            end = struct.unpack_from("<I", self.names_idx, nid * 4 + 4)[0] if (nid + 1) * 4 < len(self.names_idx) else len(self.names_dat)
            return self.names_dat[start:end].decode("utf-8", "replace")
        except Exception:
            return "Malware.Generic"

    def lookup(self, algo, digest: bytes, size: int):
        try:
            return self._lookup(algo, digest, size)
        except (ValueError, IndexError, struct.error):
            return None  # database being swapped

    def _lookup(self, algo, digest, size):
        m = self.maps.get(algo)
        if not m:
            return None
        n = ALGOS[algo]
        rec = n + 8
        lo, hi = 0, len(m) // rec
        while lo < hi:
            mid = (lo + hi) // 2
            k = m[mid * rec: mid * rec + n]
            if k < digest:
                lo = mid + 1
            else:
                hi = mid
        # several records may share a digest (different sizes)
        i = lo
        while i < len(m) // rec and m[i * rec: i * rec + n] == digest:
            s, nid = struct.unpack_from("<II", m, i * rec + n)
            if s == ANY or s == size:
                return self._name(nid)
            i += 1
        return None


# ---------------------------------------------------------------- building
def _iter_text_hashes(lines, default_name):
    """Yields (algo, digest, size, name) from plain hash lists or ClamAV hdb/hsb lines (hash:size:name)."""
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        h = parts[0].strip().lower()
        algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h))
        if not algo:
            continue
        try:
            digest = bytes.fromhex(h)
        except ValueError:
            continue
        size, name = ANY, default_name
        if len(parts) >= 3:
            size = ANY if parts[1] in ("*", "") else int(parts[1]) if parts[1].isdigit() else ANY
            name = parts[2] or default_name
        yield algo, digest, size, name


def _clam_members(path):
    """Yields (member_name, text) for hash databases inside a ClamAV .cvd/.cld or raw .hdb/.hsb file."""
    low = path.lower()
    if low.endswith((".hdb", ".hsb", ".hdu", ".hsu")):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            yield os.path.basename(path), fh
        return
    with open(path, "rb") as fh:
        header = fh.read(512)
        if not header.startswith(b"ClamAV-VDB"):
            return
        body = fh.read()
    try:
        data = gzip.decompress(body)
    except OSError:
        data = body  # .cld files are an uncompressed tar
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        for m in tf.getmembers():
            if m.name.lower().endswith((".hdb", ".hsb", ".hdu", ".hsu")):
                f = tf.extractfile(m)
                if f:
                    yield m.name, io.TextIOWrapper(f, encoding="utf-8", errors="ignore")


def build(log=print) -> int:
    """Recompiles the whole database from feeds_dir() and clam_dir(). Returns the number of records."""
    d = db_dir()
    tmp = tempfile.mkdtemp(dir=d)
    names, name_ids = [], {}
    buckets = {a: [open(os.path.join(tmp, f"{a}_{i:02x}"), "wb") for i in range(256)] for a in ALGOS}
    total = 0

    def add(algo, digest, size, name):
        nonlocal total
        nid = name_ids.get(name)
        if nid is None:
            nid = name_ids[name] = len(names)
            names.append(name)
        buckets[algo][digest[0]].write(digest + struct.pack("<II", size, nid))
        total += 1

    for f in sorted(glob.glob(os.path.join(feeds_dir(), "*.txt"))):
        label = "Malware.Feed." + os.path.splitext(os.path.basename(f))[0]
        with open(f, "r", encoding="utf-8", errors="ignore") as fh:
            for rec in _iter_text_hashes(fh, label):
                add(*rec)
    for f in sorted(glob.glob(os.path.join(clam_dir(), "*"))):
        try:
            for member, text in _clam_members(f):
                before = total
                for rec in _iter_text_hashes(text, "ClamAV.Unknown"):
                    add(rec[0], rec[1], rec[2], "ClamAV." + rec[3])
                log(f"ClamAV {os.path.basename(f)}:{member} -> {total - before:,} signatures")
        except Exception as e:
            log(f"Could not read ClamAV database {f}: {e}")

    for a in ALGOS:
        for b in buckets[a]:
            b.close()
    # sort each bucket and concatenate
    for algo, n in ALGOS.items():
        rec = n + 8
        out_path = os.path.join(tmp, algo + ".db")
        with open(out_path, "wb") as out:
            for i in range(256):
                bp = os.path.join(tmp, f"{algo}_{i:02x}")
                with open(bp, "rb") as fh:
                    data = fh.read()
                os.remove(bp)
                recs = sorted(data[j:j + rec] for j in range(0, len(data), rec))
                out.write(b"".join(recs))
    with open(os.path.join(tmp, "names.dat"), "wb") as dat, open(os.path.join(tmp, "names.idx"), "wb") as idx:
        off = 0
        for nm in names:
            b = nm.encode("utf-8")
            idx.write(struct.pack("<I", off))
            dat.write(b)
            off += len(b)
    for fn in ("md5.db", "sha1.db", "sha256.db", "names.dat", "names.idx"):
        dst = os.path.join(d, fn)
        try:
            os.replace(os.path.join(tmp, fn), dst)
        except PermissionError:   # file mapped on Windows: write next to it and swap on next start
            os.replace(os.path.join(tmp, fn), dst + ".new")
    try:
        os.rmdir(tmp)
    except OSError:
        pass
    log(f"Threat database compiled: {total:,} hash signatures")
    return total


def apply_pending():
    """Swaps in databases that could not be replaced while mapped (Windows)."""
    d = db_dir()
    for f in glob.glob(os.path.join(d, "*.new")):
        try:
            os.replace(f, f[:-4])
        except OSError:
            pass


def find_clamav_install():
    """Locates a local ClamAV database folder (ClamAV for Windows keeps freshclam downloads here)."""
    cands = [os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClamAV", "database"),
             os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "ClamAV"),
             os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ClamAV"),
             "/var/lib/clamav"]
    for c in cands:
        if glob.glob(os.path.join(c, "*.cvd")) + glob.glob(os.path.join(c, "*.cld")):
            return c
    return None
