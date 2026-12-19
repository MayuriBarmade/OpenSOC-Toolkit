"""Compare SHA-256 snapshots of an explicitly chosen directory."""
import hashlib
import os
import stat
from pathlib import Path


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _raise_error(error):
    raise error


def snapshot(directory):
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Expected a directory")
    files = {}
    for location, dirs, names in os.walk(root, followlinks=False, onerror=_raise_error):
        base = Path(location)
        dirs[:] = sorted(d for d in dirs if not (base / d).is_symlink())
        for name in sorted(names):
            path = base / name
            # Do not read symbolic links or non-regular files.
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode):
                continue
            digest = sha256_file(path)
            after = path.lstat()
            if (before.st_mtime_ns, before.st_size, before.st_ino) != (
                after.st_mtime_ns, after.st_size, after.st_ino
            ):
                raise ValueError(f"File changed while hashing: {path.relative_to(root)}")
            files[path.relative_to(root).as_posix()] = digest
    return {"schema": 1, "algorithm": "sha256", "files": files}


def compare(previous, current):
    for baseline in (previous, current):
        if (
            not isinstance(baseline, dict)
            or baseline.get("schema") != 1
            or baseline.get("algorithm") != "sha256"
            or not isinstance(baseline.get("files"), dict)
        ):
            raise ValueError("Invalid SHA-256 snapshot format")
    old, new = previous["files"], current["files"]
    return [
        {"kind": kind, "path": path, "before": old.get(path), "after": new.get(path)}
        for path in sorted(old.keys() | new.keys())
        if (kind := "created" if path not in old else "deleted" if path not in new
            else "modified" if old[path] != new[path] else None)
    ]
