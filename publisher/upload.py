#!/usr/bin/env python3
"""Upload only opaque artifacts. The signed pointer is committed separately after readback."""

from pathlib import Path
import os, hashlib, json, re, sys, subprocess as sp, concurrent.futures as futures

repo = "kindred-plugin-market/bench-registry-encrypted"
work = Path(sys.argv[1]).resolve()


def read(p):
    return json.loads(p.read_bytes())


def require(condition):
    if not condition:
        raise ValueError("Release policy check failed")


def gh(*args):
    return sp.check_output(["gh", *args], text=True).strip()


require(work.stat().st_uid == os.getuid() and not (work.stat().st_mode & 0o077))
require(not work.is_relative_to(Path(__file__).resolve().parents[1]))
require(not (work / "encrypted").is_symlink())
sp.run(["node", Path(__file__).with_name("check.mjs"), work], check=True)
pointer = read(work / "channel.json")
files = read(work / "checks.json")
catalog = pointer["catalogBlob"]["resourceId"]
tag = "r-" + catalog
opaque = lambda n: bool(re.fullmatch("[0-9a-f]{64}", n))
require(opaque(catalog) and catalog in files)
require(set(files) == {f.name for f in (work / "encrypted").iterdir()})


def sha(data):
    return hashlib.sha256(data).hexdigest()


for name, (digest, size) in files.items():
    require(opaque(name) and opaque(digest) and 16 < size <= 256 * 1024 * 1024 + 16)
    p = work / "encrypted" / name
    require(not p.is_symlink() and p.is_file() and p.stat().st_size == size)
    raw = p.read_bytes()
    require(
        sha(raw) == digest
        and not raw.startswith((b"PK\x03\x04", b"-----BEGIN ", b'{"schemaVersion"'))
    )
require(
    files[catalog] == [pointer["catalogBlob"]["sha256"], pointer["catalogBlob"]["size"]]
)
require(gh("api", "repos/" + repo, "--jq", ".visibility") == "public")


def lookup():
    return next(
        (
            r
            for r in json.loads(gh("api", f"repos/{repo}/releases?per_page=100"))
            if r["tag_name"] == tag
        ),
        None,
    )


rel = lookup()
if not rel:
    gh(
        "release",
        "create",
        tag,
        "-R",
        repo,
        "--draft",
        "--target",
        "main",
        "--title",
        tag,
        "--notes",
        "Signed encrypted objects.",
        "--latest=false",
    )
    rel = lookup()
require(rel and rel["tag_name"] == tag)


def check(r):
    known = set()
    for a in r["assets"]:
        name = a["name"]
        require(
            name in files
            and a["size"] == files[name][1]
            and a["digest"] == "sha256:" + files[name][0]
        )
        known.add(name)
    require(len(known) == len(r["assets"]))
    return known


missing = set(files) - check(rel)
if missing:
    require(rel["draft"])
    gh(
        "release",
        "upload",
        tag,
        "-R",
        repo,
        *[str(work / "encrypted" / name) for name in sorted(missing)],
    )
    rel = lookup()
require(check(rel) == set(files))
if rel["draft"]:
    gh("release", "edit", tag, "-R", repo, "--draft=false", "--latest=false")
require(not lookup()["draft"])


def verify(name):
    url = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    data = sp.check_output(
        [
            "curl",
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--retry",
            "3",
            "--max-time",
            "180",
            "--max-filesize",
            str(files[name][1]),
            url,
        ]
    )
    require([sha(data), len(data)] == files[name])
    return len(data)


with futures.ThreadPoolExecutor(3) as pool:
    total = sum(pool.map(verify, files))
print(f"Anonymous readback verified for {len(files)} objects, {total} bytes.")
