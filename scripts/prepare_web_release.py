#!/usr/bin/env python3
"""Package already-built Web outputs with a pinned source commit and checksums."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib


def prepare(root: Path, version: str, commit: str, output: Path) -> Path:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("release version must be a stable semantic version")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source commit must be a full SHA")
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if head != commit:
        raise ValueError("checkout does not match the tested source commit")
    tracked_changes = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=no"], cwd=root, text=True
    )
    if tracked_changes.strip():
        raise ValueError("tracked source files have changed since the tested commit")
    cargo = tomllib.loads((root / "Cargo.toml").read_text())
    if cargo["workspace"]["package"]["version"] != version:
        raise ValueError("Rust workspace version does not match the release")
    for path in ("web/package.json", "web/embedded/package.json", "web/redirect/package.json"):
        if json.loads((root / path).read_text())["version"] != version:
            raise ValueError(f"package version mismatch: {path}")
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    for package in lock["package"]:
        if package["name"].startswith("embedded-idp-") and "source" not in package:
            if package["version"] != version:
                raise ValueError(f"Cargo.lock version mismatch: {package['name']}")
    changelog = (root / "CHANGELOG.md").read_text()
    first_heading = re.search(r"^## (.+)$", changelog, re.MULTILINE)
    if not first_heading or not re.fullmatch(
        re.escape(version) + r" — \d{4}-\d{2}-\d{2}", first_heading[1]
    ):
        raise ValueError("latest changelog entry must be dated and match the release")
    notes = root / "docs" / "releases" / f"{version}.md"
    if not notes.is_file() or not notes.read_text().strip():
        raise ValueError("release notes are missing")
    if output.exists():
        raise ValueError("use a fresh output directory")

    sources = {
        "embedded/dist": root / "web/embedded/dist",
        "management": root / "web/dist/management",
        "scan-code": root / "web/dist/scan-code",
    }
    for name, source in sources.items():
        if not source.is_dir() or not any(source.rglob("*")):
            raise ValueError(f"missing build output: {name}")
        if source.is_symlink() or any(path.is_symlink() for path in source.rglob("*")):
            raise ValueError(f"build output contains a symlink: {name}")

    output.mkdir(parents=True)
    archive = output / f"idp-web-{version}-{commit[:7]}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="idp-release-") as temporary:
        payload = Path(temporary)
        for name, source in sources.items():
            shutil.copytree(source, payload / name)
        shutil.copyfile(root / "web/embedded/package.json", payload / "embedded/package.json")
        files = {
            path.relative_to(payload).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(payload.rglob("*"))
            if path.is_file()
        }
        manifest = {"version": version, "source_commit": commit, "files": files}
        (payload / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
        )
        with tarfile.open(archive, "w:gz") as bundle:
            for path in sorted(payload.iterdir()):
                bundle.add(path, arcname=path.name)
        with tarfile.open(archive, "r:gz") as bundle:
            for name, expected in files.items():
                actual = hashlib.sha256(bundle.extractfile(name).read()).hexdigest()
                if actual != expected:
                    raise ValueError(f"packaged payload checksum mismatch: {name}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix(archive.suffix + ".sha256").write_text(f"{digest}  {archive.name}\n")
    (output / "release-notes.md").write_text(notes.read_text().replace("<commit>", commit[:7]))
    print(json.dumps({"archive": str(archive), "sha256": digest, "files": len(files)}))
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    prepare(Path(__file__).resolve().parent.parent, args.version, args.commit, args.output_dir.resolve())
