#!/usr/bin/env python3
"""One-machine publisher. No build job, private remote or PAT is required by readers."""

from pathlib import Path
import argparse, fcntl, json, os, subprocess as sp, sys, time, zipfile

os.umask(0o077)
parser = argparse.ArgumentParser()
for arg in ("home", "host", "work"):
    parser.add_argument(arg, type=lambda name: Path(name).resolve())
parser.add_argument("--publish", action="store_true")
parser.add_argument("--resume", action="store_true")
args = parser.parse_args()
here = Path(__file__).resolve().parent
repo = here.parent
home, host, work = args.home, args.host, args.work


def run(*cmd, cwd=repo, **kw):
    return sp.run(cmd, cwd=cwd, check=True, **kw)


def git(*cmd):
    return sp.check_output(["git", *cmd], cwd=repo, text=True).strip()


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


lock = (home / ".publish.lock").open("a")
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
require(
    not any(x.is_relative_to(d) for x in [home, work] for d in [host, repo]),
    "Keep inputs and work outside public repositories",
)
require(
    not git("status", "--porcelain") and git("branch", "--show-current") == "main",
    "Use a clean center checkout on main",
)
remote = "kindred-plugin-market/bench-registry-encrypted"
if args.publish:
    url = git("remote", "get-url", "--push", "origin")
    require(
        url.removesuffix(".git")
        in [
            "ssh://git@github.com/" + remote,
            "https://github.com/" + remote,
            "git@github.com:" + remote,
        ],
        "Unexpected destination",
    )
    require(
        git("ls-remote", "origin", "refs/heads/main").split()[0]
        == git("rev-parse", "HEAD"),
        "Update the center checkout first",
    )
run("node", "--test", here / "publication.test.mjs")
if not args.resume:
    run(sys.executable, here / "build.py", home, host, work)
    native = (
        home / "sources" / json.loads((home / "inputs.json").read_bytes())["native"]
    )
    apps = work / "apps"
    apps.mkdir()
    run(
        native / "Scripts/build-all.sh",
        cwd=native,
        env={
            **os.environ,
            "APP_OUTPUT_DIR": str(apps),
            "CODESIGN_IDENTITY": "-",
            "DISTRIBUTION_SIGNING": "0",
        },
    )
    require(len(list(apps.glob("*.app"))) == 2, "Unexpected native catalog")
    with zipfile.ZipFile(
        work / "local.zip", "x", compression=zipfile.ZIP_DEFLATED
    ) as z:
        for app in sorted(apps.glob("*.app")):
            run("/usr/bin/codesign", "--verify", "--deep", "--strict", app)
            for item in sorted(app.rglob("*")):
                require(
                    not item.is_symlink()
                    and item.suffix.lower() not in {".env", ".key", ".pem", ".p12"},
                    "Unexpected native file",
                )
                if item.is_file():
                    z.write(item, item.relative_to(apps))
    run("node", here / "seal.mjs", home, work, work / "local.zip")
run("node", here / "check.mjs", work)
pointer = work / "channel.json"
published = repo / "channel.json"
rev = lambda p: json.loads(p.read_bytes())["revision"]
require(rev(pointer) == rev(published) + 1, "Rebuild on the latest revision")
result = sp.check_output(
    [
        "cargo",
        "test",
        "--lib",
        "extension_host::center::tests::verify_local_release",
        "--",
        "--exact",
        "--nocapture",
    ],
    text=True,
    cwd=host / "src-tauri",
    env={
        **os.environ,
        "BENCH_VERIFY_LOCAL_RELEASE": str(work),
        "CARGO_BUILD_JOBS": "2",
    },
)
require("1 passed" in result and "Verified " in result, "Host verification did not run")
if not args.publish:
    print(
        "Verified locally. To publish this build use the same arguments with --resume --publish."
    )
    sys.exit(0)
run(sys.executable, here / "upload.py", work)


def put(dest, data):
    tmp = dest.with_suffix(".tmp-" + str(os.getpid()))
    with tmp.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(dest)


put(published, pointer.read_bytes())
git("add", "--", "channel.json")
git("commit", "-m", "chore(registry): advance signed channel", "--", "channel.json")
git("push", "origin", "HEAD:refs/heads/main")
put(home / "published.json", (work / "published.json").read_bytes())
url = "https://raw.githubusercontent.com/" + remote + "/main/channel.json"
for _ in range(35):
    reply = sp.run(
        [
            "curl",
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            "20",
            "--max-filesize",
            "65536",
            url,
        ],
        capture_output=True,
    )
    if reply.returncode == 0 and reply.stdout == pointer.read_bytes():
        print("Verified live channel", rev(pointer))
        break
    time.sleep(10)
else:
    raise RuntimeError("Pushed. Channel readback pending, do not republish.")
