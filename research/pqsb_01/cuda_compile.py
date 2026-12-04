#!/usr/bin/env python3
"""Compile the sm_120 kernel with isolated, hash-verified NVIDIA redistributables.

Downloads official compiler/runtime/header components into a caller-chosen
scratch prefix. It installs no driver and never runs the resulting GPU program.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import time
import urllib.request

from pinned_source import sha256, snapshot

BASE = "https://developer.download.nvidia.com/compute/cuda/redist/"
EXPECTED = {
  "12.9.1": {
    "cuda_nvcc": "7a1a5b652e5ef85c82b721d10672fc9a2dbaab44e9bd3c65a69517bf53998c35",
    "cuda_cudart": "1f6ad42d4f530b24bfa35894ccf6b7209d2354f59101fd62ec4a6192a184ce99",
    "cuda_cccl": "8b1a5095669e94f2f9afd7715533314d418179e9452be61e2fde4c82a3e542aa",
  },
  "13.1.0": {
    "cuda_nvcc": "5ed3b7cfe7f12557199773e7769445357ee048958ff51e623e15f36d3393ca8b",
    "cuda_cudart": "b626f4790f46bc9324a1047f2fbcc9a42bc4a722b053056e61cc00da54ad6f32",
    "cuda_cccl": "e23c8847aa429431d7eb4ccb87ded5eecaa6ba92f7b4bbab90c75c6141e635a2",
    "cuda_crt": "0e7c365d3301a1b486dbee600b833f6bc771b1a7cc660abca0923269023355ed",
    "libnvvm": "1a102f6658b6ecaa7a3aae1aa85a61a9aa6ba197be9f6b185d906deb2a6c5afd",
  },
}


def download(package: str, entry: dict, directory: Path, expected_hash: str) -> tuple[Path, dict]:
    relative = entry["relative_path"]
    if relative.startswith("/") or ".." in Path(relative).parts:
        raise ValueError("unexpected archive path in NVIDIA metadata")
    if entry["sha256"] != expected_hash:
        raise ValueError(f"published archive hash changed for {package}")
    path = directory / Path(relative).name
    if not path.exists() or sha256(path) != entry["sha256"]:
        temporary = path.with_suffix(path.suffix + ".part")
        with urllib.request.urlopen(BASE + relative, timeout=60) as source, temporary.open("wb") as target:
            shutil.copyfileobj(source, target, 1 << 20)
        if sha256(temporary) != entry["sha256"] or temporary.stat().st_size != int(entry["size"]):
            raise ValueError(f"archive integrity failure: {package}")
        temporary.replace(path)
    return path, {"package": package, "url": BASE + relative,
                  "sha256": sha256(path), "published_sha256": entry["sha256"],
                  "bytes": path.stat().st_size, "integrity_verified": True}


def install(archive: Path, packages: Path, toolkit: Path) -> None:
    with tarfile.open(archive, "r:xz") as tar:
        roots = {Path(member.name).parts[0] for member in tar.getmembers()}
        if len(roots) != 1:
            raise ValueError("CUDA archive has unexpected top-level roots")
        tar.extractall(packages, filter="data")
    root = packages / roots.pop()
    for component in ("bin", "include", "lib", "lib64", "nvvm"):
        source = root / component
        if source.is_dir():
            destination = toolkit / ("lib" if component == "lib64" else component)
            shutil.copytree(source, destination, dirs_exist_ok=True, symlinks=True)
    if not (toolkit / "lib64").exists() and not (toolkit / "lib64").is_symlink():
        (toolkit / "lib64").symlink_to("lib", target_is_directory=True)
    shutil.rmtree(root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--release", choices=tuple(EXPECTED), default="13.1.0")
    parser.add_argument("--receipt", type=Path, default=Path(__file__).parent / "receipts" / "cuda_compile.json")
    args = parser.parse_args()
    args.prefix = args.prefix.resolve()
    if args.prefix in (Path("/"), Path("/usr"), Path("/usr/local"), Path.home()):
        parser.error("choose a task-specific scratch prefix")
    args.prefix.mkdir(parents=True, exist_ok=True)
    metadata_url = BASE + f"redistrib_{args.release}.json"
    expected = EXPECTED[args.release]
    receipt = {"schema": "shz-pqsb-01/cuda-compile/v1", "created_utc": datetime.now(timezone.utc).isoformat(),
               "runner_sha256": sha256(Path(__file__)), "metadata_url": metadata_url,
               "cuda_release": args.release, "architecture": "sm_120", "gpu_executed": False,
               "scope": "compile and link validation; device execution and performance remain unmeasured",
               "system_driver_modified": False, "global_installation": False,
               "archives": [], "passed": False}
    try:
        free = shutil.disk_usage(args.prefix).free
        receipt["free_bytes_before"] = free
        if free < 1_000_000_000:
            raise RuntimeError("less than 1 GB is available for the isolated compiler setup")
        with urllib.request.urlopen(metadata_url, timeout=30) as response:
            metadata = response.read()
        receipt["metadata_sha256"] = hashlib.sha256(metadata).hexdigest()
        parsed = json.loads(metadata)
        if parsed.get("release_label") != args.release:
            raise ValueError("unexpected CUDA release in metadata")
        downloads = args.prefix / "downloads"
        downloads.mkdir(exist_ok=True)
        (downloads / f"redistrib_{args.release}.json").write_bytes(metadata)
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(download, name, parsed[name]["linux-x86_64"], downloads, expected[name]) for name in expected]
            archives = [future.result() for future in futures]
        receipt["archives"] = [record for _, record in archives]
        packages, toolkit = args.prefix / "packages", args.prefix / "toolkit"
        toolkit.mkdir(exist_ok=True)
        for archive, _ in archives:
            install(archive, packages, toolkit)
        compiler = toolkit / "bin" / "nvcc"
        receipt["compiler_version"] = subprocess.check_output([str(compiler), "--version"], text=True)
        receipt["host_compiler_version"] = subprocess.check_output(["g++", "--version"], text=True).splitlines()[0]
        output = args.prefix / "nonce_search_cuda"
        kernel = Path(__file__).with_name("nonce_search.cu")
        receipt["kernel_sha256"] = sha256(kernel)
        flags = ["-O3", "-std=c++17", "-arch=sm_120", "-Xptxas=-v"]
        receipt["compiler_flags"] = flags
        with snapshot(args.source, import_modules=False) as (app, provenance):
            receipt["upstream"] = provenance
            started = time.perf_counter()
            result = subprocess.run([str(compiler), *flags, "-I", str(app / "solver"), "-o", str(output), str(kernel)],
                                    capture_output=True, text=True, timeout=240)
            receipt["compile_seconds"] = time.perf_counter() - started
        receipt["compiler_returncode"] = result.returncode
        receipt["compiler_stdout"] = result.stdout
        receipt["compiler_stderr"] = result.stderr
        if result.returncode:
            raise RuntimeError(f"nvcc exited with status {result.returncode}")
        receipt["binary_sha256"] = sha256(output)
        receipt["binary_bytes"] = output.stat().st_size
        receipt["free_bytes_after"] = shutil.disk_usage(args.prefix).free
        receipt["passed"] = True
    except Exception as error:
        receipt["blocker"] = {"type": type(error).__name__, "message": str(error)}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: receipt.get(key) for key in ("passed", "architecture", "gpu_executed", "compiler_returncode", "binary_bytes", "blocker")}))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
