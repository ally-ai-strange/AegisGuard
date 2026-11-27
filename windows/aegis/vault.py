"""Password manager. The vault is encrypted with Windows DPAPI bound to your Windows account AND your master
password (PBKDF2-SHA256, 310,000 iterations, used as DPAPI entropy). Without both, it cannot be opened."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import string

from . import paths, winapi

ITERATIONS = 310_000


def vault_file():
    return os.path.join(paths.data_dir(), "vault.aegis")


def exists():
    return os.path.isfile(vault_file())


def _key(master: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", master.encode("utf-8"), salt, ITERATIONS)


def _encrypt(plain: bytes, key: bytes) -> bytes:
    if winapi.IS_WIN:
        return winapi.dpapi_protect(plain, key)
    # Portable fallback (non-Windows dev/test): SHA-256 counter-mode stream + HMAC-SHA256
    nonce = secrets.token_bytes(16)
    stream = b"".join(hashlib.sha256(key + nonce + i.to_bytes(8, "big")).digest() for i in range(len(plain) // 32 + 1))
    ct = bytes(a ^ b for a, b in zip(plain, stream))
    return nonce + ct + hmac.new(key, nonce + ct, "sha256").digest()


def _decrypt(blob: bytes, key: bytes) -> bytes:
    if winapi.IS_WIN:
        return winapi.dpapi_unprotect(blob, key)
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    if not hmac.compare_digest(tag, hmac.new(key, nonce + ct, "sha256").digest()):
        raise ValueError("Wrong master password")
    stream = b"".join(hashlib.sha256(key + nonce + i.to_bytes(8, "big")).digest() for i in range(len(ct) // 32 + 1))
    return bytes(a ^ b for a, b in zip(ct, stream))


class Vault:
    def __init__(self, master: str):
        self.master = master
        self.entries = []
        self.salt = secrets.token_bytes(16)

    @classmethod
    def create(cls, master: str):
        if len(master) < 8:
            raise ValueError("Master password must be at least 8 characters")
        v = cls(master)
        v.save()
        return v

    @classmethod
    def open(cls, master: str):
        with open(vault_file(), "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        v = cls(master)
        v.salt = base64.b64decode(doc["salt"])
        v.entries = json.loads(_decrypt(base64.b64decode(doc["data"]), _key(master, v.salt)).decode("utf-8"))
        return v

    def save(self):
        blob = _encrypt(json.dumps(self.entries).encode("utf-8"), _key(self.master, self.salt))
        tmp = vault_file() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"v": 1, "salt": base64.b64encode(self.salt).decode(), "data": base64.b64encode(blob).decode()}, fh)
        os.replace(tmp, vault_file())

    def add(self, site, username, password, notes=""):
        self.entries.append({"site": site, "username": username, "password": password, "notes": notes})
        self.save()

    def update(self, idx, **fields):
        self.entries[idx].update(fields)
        self.save()

    def delete(self, idx):
        del self.entries[idx]
        self.save()

    def change_master(self, new_master):
        if len(new_master) < 8:
            raise ValueError("Master password must be at least 8 characters")
        self.master = new_master
        self.salt = secrets.token_bytes(16)
        self.save()

    def weak_or_reused(self):
        """Returns {index: reason} for weak or duplicate passwords."""
        res, seen = {}, {}
        for i, e in enumerate(self.entries):
            p = e["password"]
            if p in seen:
                res[i] = f"reused (same as {self.entries[seen[p]]['site']})"
            seen.setdefault(p, i)
            if strength(p) < 3:
                res.setdefault(i, "weak")
        return res


def generate(length=20, symbols=True):
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{};:,.?" if symbols else "")
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def strength(pw: str) -> int:
    """0 (very weak) .. 4 (strong)."""
    score = 0
    if len(pw) >= 8: score += 1
    if len(pw) >= 12: score += 1
    if sum([any(c.islower() for c in pw), any(c.isupper() for c in pw), any(c.isdigit() for c in pw),
            any(not c.isalnum() for c in pw)]) >= 3: score += 1
    if len(pw) >= 16: score += 1
    if pw.lower() in ("password", "12345678", "qwerty123", "iloveyou", "admin123", "password1"):
        score = 0
    return min(score, 4)
