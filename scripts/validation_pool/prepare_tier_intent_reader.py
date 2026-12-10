"""Prepare a disposable RustFS codec checkout for locked Tier reader builds."""

from argparse import ArgumentParser
from pathlib import Path
import re
import shutil
import subprocess

from .expansion_gate import sha256, write_json

EXAMPLE = Path("crates/ecstore/examples/tier-intent-payload.rs")


def git(checkout, *args):
    return subprocess.check_output(["git", "--no-optional-locks", "-C", str(checkout), *args], text=True).strip()


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        source = args.rustfs.resolve(strict=True)
        head = git(source, "rev-parse", "HEAD")
        root = Path(git(source, "rev-parse", "--show-toplevel")).resolve(strict=True)
        dirty = git(source, "status", "--porcelain", "--untracked-files=no")
        if source != root or not re.fullmatch(r"[0-9a-f]{40}", args.commit) or args.commit != head or dirty:
            raise ValueError("Reader dependencies require the clean, exact RustFS codec checkout")
        output = args.output.resolve()
        if output.is_relative_to(source):
            raise ValueError("Choose a new output directory outside the input checkout")
        inputs = {name: sha256(source / name) for name in ("Cargo.toml", "Cargo.lock")}
        output.mkdir(parents=True, exist_ok=False)
        git(output, "init", "--quiet")
        git(output, "fetch", "--quiet", "--depth=1", "--no-tags", str(source), "HEAD")
        if git(output, "rev-parse", "FETCH_HEAD") != head:
            raise ValueError("Source HEAD changed while preparing the codec checkout")
        git(output, "checkout", "--quiet", "--detach", head)
        if inputs != {name: sha256(output / name) for name in inputs}:
            raise ValueError("Disposable checkout differs from the source workspace manifest or lockfile")

        reader = Path(__file__).with_name("tools") / "tier_intent_payload.rs"
        target = output / EXAMPLE
        with reader.open("rb") as original, target.open("xb") as example:
            shutil.copyfileobj(original, example)
        write_json(output / "source.json", {
            "codecCommit": head,
            "codecLockSha256": inputs["Cargo.lock"],
            "workspaceManifestSha256": inputs["Cargo.toml"],
            "readerSourceSha256": sha256(target),
            "readerExample": str(EXAMPLE),
            "buildCommands": [
                ["cargo", "build", "--locked", "--release", "-p", "rustfs-ecstore", "--example", EXAMPLE.stem],
                ["cargo", "build", "--locked", "--release", "-p", "rustfs-filemeta", "--example", "dump_fileinfo"],
            ],
            "built": False,
        })
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
