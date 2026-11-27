"""Key management for the file key provider. Run ON THE SERVER as the app's service user.

    python scripts/vault_keys.py generate <keyring_dir> <key_id>   # new random 256-bit key, mode 600
    python scripts/vault_keys.py check                              # verify the configured keyring loads
    python scripts/vault_keys.py rewrap                             # re-wrap all DEKs under ACTIVE_KEY_ID

Rotation: generate k2 -> set ACTIVE_KEY_ID=k2 -> restart -> run `rewrap` -> keep k1 until a
backup restore test shows nothing needs it, then retire it. NEVER commit or paste key files.
Keep an offline, encrypted copy of every key: without it the stored secrets are unrecoverable.
"""
import base64
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


def generate(directory: str, key_id: str) -> int:
    from app.vault.keys import _KEY_ID
    if not _KEY_ID.match(key_id):
        print("key id must be 1-32 chars of letters, digits, _ or -")
        return 2
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        d.chmod(0o700)
    path = d / f"{key_id}.key"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL  # refuse to overwrite an existing key
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        print(f"Refusing to overwrite existing key {path}")
        return 1
    with os.fdopen(fd, "w") as f:
        f.write(base64.b64encode(os.urandom(32)).decode())
    print(f"Created {path} (mode {stat.S_IMODE(path.stat().st_mode):o}). Back it up offline, encrypted.")
    return 0


def check() -> int:
    from app.vault.keys import KeyUnavailable, get_key_provider
    try:
        wrapped, key_id = get_key_provider().wrap(b"\0" * 32, b"check")
        get_key_provider().unwrap(wrapped, key_id, b"check")
    except KeyUnavailable:
        print("FAILED: key provider is not usable (check paths, permissions, active key id)")
        return 1
    print(f"OK: key provider works (active key: {key_id})")
    return 0


def rewrap() -> int:
    from app.db.session import make_engine, make_session_factory
    from app.vault.keys import get_key_provider
    from app.vault.service import rewrap_all
    with make_session_factory(make_engine())() as db:
        n = rewrap_all(db, get_key_provider())
        db.commit()
    print(f"Re-wrapped {n} secret version(s)")
    return 0


if __name__ == "__main__":
    a = sys.argv[1:]
    sys.exit(generate(a[1], a[2]) if len(a) == 3 and a[0] == "generate"
             else check() if a == ["check"] else rewrap() if a == ["rewrap"]
             else print(__doc__) or 2)
