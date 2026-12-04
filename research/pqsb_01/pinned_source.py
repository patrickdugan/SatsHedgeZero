"""Materialize the reviewed upstream tree; never import its worktree caches."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

PIN = "944bc932151ea61bfd4774b6855a36a2b96b62bb"
URL = "https://github.com/EspressoSystems/PQSB"
APP = "pqai-btc-everything/implementation-app"


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def verify_source(source: Path) -> dict:
    source = source.resolve()
    head = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(source), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != PIN:
        raise ValueError(f"upstream must be checked out at {PIN}; found {head}")
    return {"url": URL, "commit": head, "execution_source": "git archive",
            "worktree_python_executed": False, "upstream_bytecode_executed": False}


def verify_extraction(source: Path, root: Path, paths=None) -> dict:
    """Check the archive against Git objects, including locally set export rules."""
    paths = (APP,) if paths is None else paths
    tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(source),
                                    "ls-tree", "-rz", PIN, "--", *paths])
    expected = {}
    for record in tree.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        path = name.decode()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"unsupported Git object: {path}")
        expected[path] = oid
    actual = {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}
    if actual.keys() != expected.keys():
        raise ValueError("source archive file set differs from pinned Git tree (export attributes)")
    for name, oid in expected.items():
        data = actual[name].read_bytes()
        digest = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if digest != oid:
            raise ValueError(f"source archive bytes differ from pinned Git blob: {name}")
    manifest = "".join(f"{name}\0{oid}\n" for name, oid in sorted(expected.items())).encode()
    return {"git_blob_files_verified": len(expected),
            "git_blob_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
            "local_export_attributes_checked": True}


@contextmanager
def snapshot(source: Path, import_modules: bool = True, extra_paths=()):
    provenance = verify_source(source)
    paths = (APP, *extra_paths)
    archive = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(source), "archive", PIN, *paths], timeout=60
    )
    provenance["archive_sha256"] = hashlib.sha256(archive).hexdigest()
    with tempfile.TemporaryDirectory(prefix="shz-pqsb-source-") as tmp:
        root = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar.getmembers():
                path = Path(member.name)
                if (path.is_absolute() or ".." in path.parts or member.issym() or member.islnk()
                        or not (member.isfile() or member.isdir())
                        or "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo")):
                    raise ValueError(f"unsupported archive entry: {member.name}")
            tar.extractall(root, filter="data")
        provenance.update(verify_extraction(source, root, paths))
        app = root / APP
        old_path, old_bytecode = list(sys.path), sys.dont_write_bytecode
        if import_modules:
            if any(n == "qsb2" or n.startswith("qsb2.") for n in sys.modules):
                raise RuntimeError("qsb2 was imported before the pinned source context")
            sys.path.insert(0, str(app))
            sys.dont_write_bytecode = True
        try:
            yield app, provenance
        finally:
            if import_modules:
                for name in list(sys.modules):
                    if name == "qsb2" or name.startswith("qsb2."):
                        del sys.modules[name]
                sys.path[:] = old_path
                sys.dont_write_bytecode = old_bytecode

