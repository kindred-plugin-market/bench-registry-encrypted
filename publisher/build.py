#!/usr/bin/env python3
"""Local builder. All plaintext stays in an owner-only work directory."""

from pathlib import Path
import hashlib, json, os, re, shutil, subprocess, sys, zipfile
from datetime import datetime, timezone

os.umask(0o077)
base, host, work = (Path(x).resolve() for x in sys.argv[1:4])
sources = base / "sources"
inputs = json.loads((base / "inputs.json").read_text())
market = sources / inputs["market"]
read = lambda path: json.loads(path.read_text())
digest = lambda data: hashlib.sha256(data).hexdigest()
if work.is_relative_to(host) or work.is_relative_to(
    Path(__file__).resolve().parents[1]
):
    raise ValueError("Build outside public repositories")
work.mkdir(parents=True, exist_ok=False)
stage = work / "build"
stage.mkdir()
for part in (
    "node_modules",
    "src",
    "scripts",
    "tsconfig.json",
    "package.json",
    "public",
    "postcss.config.js",
):
    if (host / part).exists():
        (stage / part).symlink_to(host / part)
(stage / "extensions").mkdir()
packages = work / "packages"
packages.mkdir()
registry = read(market / "registry.json")
entries = []
for entry in registry["extensions"]:
    ident = entry["id"]
    if ident in read(base / "excluded.json"):
        continue
    if not re.fullmatch("[a-z][a-z0-9-]+", ident):
        raise ValueError("Invalid package ID")
    bundled = (market / "extensions" / ident).is_dir()
    root = market if bundled else sources / inputs["plugins"][ident]
    source = root / "extensions" / ident
    manifest = read(source / "manifest.json")
    spec = read(source / "runtime.json")
    if manifest["id"] != ident or spec["id"] != ident:
        raise ValueError("Mismatched package identity")
    if bundled:
        if any(
            p.is_symlink() for p in source.rglob("*") if "node_modules" not in p.parts
        ):
            raise ValueError("Unexpected link in source")
        shutil.copytree(
            source,
            stage / "extensions" / ident,
            ignore=shutil.ignore_patterns("node_modules", "assets", ".DS_Store"),
        )
        cmd = ["node", "scripts/plugins/pack-extension.mjs", ident, "--out", packages]
    else:
        cmd = [
            "node",
            "scripts/pack-extension.mjs",
            ident,
            "--dev-unsigned",
            "--out",
            packages,
        ]
    result = subprocess.run(
        cmd, cwd=stage if bundled else root, capture_output=True, text=True
    )
    if result.returncode:
        raise RuntimeError(ident + " build failed: " + result.stderr[:800])
    if bundled:
        (stage / "extensions" / ident).rename(packages / (ident + ".source"))
    raw = packages / f"bench-ext-{ident}-v{manifest['version']}.zip"
    version = read(base / "versions.json")[ident]
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version):
        raise ValueError("Invalid release version")
    manifest["version"] = version
    check_manifest = packages / (ident + ".review.json")
    check_manifest.write_text(json.dumps(manifest))
    if not raw.exists():
        raise ValueError(f"Missing archive {ident}")
    blob = work / (ident + ".zip")
    with (
        zipfile.ZipFile(raw) as source_zip,
        zipfile.ZipFile(blob, "x", compression=zipfile.ZIP_DEFLATED) as target,
    ):
        for info in sorted(source_zip.infolist(), key=lambda x: x.filename):
            if info.is_dir():
                continue
            if (
                info.filename.endswith((".map", ".pem", ".key", ".p12", ".env"))
                or (info.external_attr >> 16) & 0o170000 == 0o120000
            ):
                raise ValueError("Unexpected source, credential or symlink in bundle")
            data = source_zip.read(info)
            if info.filename == "manifest.json":
                doc = json.loads(data)
                if doc["distribution"] != "market":
                    raise ValueError("Wrong distribution")
                doc["version"] = version
                data = (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode()
            clean = zipfile.ZipInfo(info.filename)
            clean.external_attr = 0o100644 << 16
            target.writestr(clean, data, compress_type=zipfile.ZIP_DEFLATED)
    data = blob.read_bytes()
    new = {
        "version": version,
        "engines": manifest["engines"],
        "sha256": digest(data),
        "size": len(data),
        "publishedAt": datetime.now(timezone.utc).isoformat(),
        "yanked": False,
    }
    subprocess.run(
        [
            "python3",
            market / "scripts/check-release-archive.py",
            json.dumps({"id": ident, **new}),
            check_manifest,
        ],
        input=data,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    entry["versions"] = [new]
    entry["display"] = manifest["display"]
    entry["description"]["runtime"] = {
        "id": ident,
        "version": version,
        **{k: spec[k] for k in ("required", "optional", "zh", "en")},
    }
    entry["description"]["requirements"] = {
        k: entry["description"]["runtime"][k] for k in ("version", "zh", "en")
    }
    if "publisher" in entry and entry["publisher"]:
        entry["publisher"].pop("url", None)
    entries.append(entry)
    print(ident, version, len(data), flush=True)
registry["extensions"] = entries
registry["updatedAt"] = datetime.now(timezone.utc).isoformat()
(work / "market.json").write_text(json.dumps(registry, ensure_ascii=False))
