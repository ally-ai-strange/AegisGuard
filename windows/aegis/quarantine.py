"""Quarantine vault: threats are XOR-encoded (so they can't run) and moved out of reach; restorable."""
import json
import os
import threading
import time
import uuid

from . import paths

KEY = 0xA7
_lock = threading.Lock()


def _index_path():
    return os.path.join(paths.quarantine_dir(), "index.json")


def _load():
    try:
        with open(_index_path(), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return []


def _save(items):
    with open(_index_path(), "w", encoding="utf-8") as fh:
        json.dump(items, fh, indent=2)


def _xor_copy(src, dst):
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while True:
            chunk = fi.read(1024 * 1024)
            if not chunk:
                break
            fo.write(bytes(b ^ KEY for b in chunk))


def _unlock(path):
    """Clear read-only / hidden / system attributes so the file can be removed."""
    try:
        os.chmod(path, 0o666)
        if os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)  # FILE_ATTRIBUTE_NORMAL
    except Exception:
        pass


def quarantine(path: str, threat: str, sha256: str = "") -> dict:
    with _lock:
        qid = uuid.uuid4().hex
        dst = os.path.join(paths.quarantine_dir(), qid + ".qtn")
        _unlock(path)
        _xor_copy(path, dst)
        try:
            os.remove(path)
        except OSError:
            # File is in use: schedule deletion on next reboot (Windows)
            if os.name == "nt":
                import ctypes
                ctypes.windll.kernel32.MoveFileExW(str(path), None, 0x4)  # MOVEFILE_DELAY_UNTIL_REBOOT
            else:
                raise
        item = {"id": qid, "original": path, "threat": threat, "sha256": sha256,
                "date": time.strftime("%Y-%m-%d %H:%M:%S"), "size": os.path.getsize(dst)}
        items = _load(); items.append(item); _save(items)
        return item


def list_items():
    return _load()


def restore(qid: str, target: str = None) -> str:
    with _lock:
        items = _load()
        item = next((i for i in items if i["id"] == qid), None)
        if not item:
            raise KeyError(qid)
        src = os.path.join(paths.quarantine_dir(), qid + ".qtn")
        dst = target or item["original"]
        os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
        if os.path.exists(dst):
            root, ext = os.path.splitext(dst)
            dst = f"{root}.restored{ext}"
        _xor_copy(src, dst)
        os.remove(src)
        _save([i for i in items if i["id"] != qid])
        return dst


def delete(qid: str) -> None:
    with _lock:
        items = _load()
        try:
            os.remove(os.path.join(paths.quarantine_dir(), qid + ".qtn"))
        except FileNotFoundError:
            pass
        _save([i for i in items if i["id"] != qid])
