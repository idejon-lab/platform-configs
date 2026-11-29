#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Extract a previously SHA-256-verified public bootstrap release, never credentials."""
from pathlib import Path, PurePosixPath
import hashlib
import os
import stat
import sys
import tarfile


def extract(source: Path, dest: Path) -> None:
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    initial = dest.lstat()
    if dest.is_symlink() or initial.st_uid != os.geteuid() or initial.st_mode & 0o7022:
        raise ValueError("Bootstrap destination must be a safe owned real directory")
    with tarfile.open(source, "r:gz") as archive:
        members = archive.getmembers()
        seen = set()
        total = 0
        if len(members) > 10000:
            raise ValueError("Archive exceeds member limit")
        for member in members:
            path = PurePosixPath(member.name)
            normalized = str(path)
            if path.is_absolute() or ".." in path.parts or not path.parts or normalized in seen:
                raise ValueError("Unsafe or duplicate archive path")
            if not (member.isfile() or member.isdir()) or member.mode & 0o7022:
                raise ValueError("Unsafe archive member type or permissions")
            member.uid = member.gid = 0
            member.uname = member.gname = "root"
            seen.add(normalized)
            total += member.size
            if total > 134217728:
                raise ValueError("Archive exceeds byte limit")
        required = {"bin/bootstrap-runner.sh", "bin/helm", "src/enrollment.py", "src/bundle.py", "charts/controller.tgz", "charts/runners.tgz", "manifest.json"}
        files = {str(PurePosixPath(member.name)) for member in members if member.isfile()}
        directories = {str(PurePosixPath(member.name)) for member in members if member.isdir()}
        if files != required or not directories.issubset({"bin", "src", "charts"}):
            raise ValueError("Bundle file set must match the reviewed release exactly")
        if any(dest.iterdir()):
            # A previous zero-capacity attempt may have extracted successfully
            # before vault permissions were ready. Never overwrite/clean it:
            # retry only when its complete contents equal this verified archive.
            disk_files = set()
            for path in [dest, *dest.rglob("*")]:
                info = path.lstat()
                if info.st_uid != os.geteuid() or info.st_mode & 0o7022:
                    raise ValueError("Existing bundle ownership or permissions are unsafe")
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise ValueError("Existing bundle contains a link or special file")
                if path == dest:
                    continue
                relative = path.relative_to(dest).as_posix()
                if path.is_dir():
                    if relative not in {"bin", "src", "charts"}:
                        raise ValueError("Unexpected bundle directory")
                else:
                    if info.st_nlink != 1:
                        raise ValueError("Existing bundle contains a hard link")
                    disk_files.add(relative)
            if disk_files != required:
                raise ValueError("Existing bundle file set differs")
            for member in members:
                if not member.isfile():
                    continue
                relative = str(PurePosixPath(member.name))
                existing = dest / relative
                expected_mode = 0o755 if relative in {"bin/helm", "bin/bootstrap-runner.sh"} else member.mode & 0o777
                if stat.S_IMODE(existing.stat().st_mode) != expected_mode:
                    raise ValueError("Existing bundle permissions differ")
                if existing.stat().st_size != member.size:
                    raise ValueError("Existing bundle bytes differ")
                with archive.extractfile(member) as approved, existing.open("rb") as current:
                    first, second = hashlib.sha256(), hashlib.sha256()
                    for stream, digest in ((approved, first), (current, second)):
                        for chunk in iter(lambda: stream.read(65536), b""):
                            digest.update(chunk)
                    if first.digest() != second.digest():
                        raise ValueError("Existing bundle bytes differ")
            return
        # No archive-provided links exist and no old destination component exists.
        archive.extractall(dest, members=members)
    for relative in ("bin/bootstrap-runner.sh", "bin/helm"):
        (dest / relative).chmod(0o755)


if __name__ == "__main__":
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
