"""Package a built Cloudflare connector and its examples for GitHub Releases."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": "libvectrune_cloudflare.so",
    "aarch64-apple-darwin": "libvectrune_cloudflare.dylib",
    "x86_64-apple-darwin": "libvectrune_cloudflare.dylib",
    "x86_64-pc-windows-msvc": "vectrune_cloudflare.dll",
}


def package(target: str, library: Path, output: Path, tag: str) -> Path:
    cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    manifest = tomllib.loads((ROOT / "vectrune.toml").read_text(encoding="utf-8"))
    version = cargo["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Expected a stable release version, got {version}")
    if manifest["package"]["version"] != version:
        raise ValueError("Cargo.toml and vectrune.toml package versions must match")
    if tag and tag != f"v{version}":
        raise ValueError(f"Expected tag v{version}, got {tag}")

    name = TARGETS[target]
    if library.name != name or not library.is_file() or not library.stat().st_size:
        raise ValueError(f"Expected a nonempty {name} at {library}")
    output.mkdir(parents=True, exist_ok=True)
    stem = f"vectrune-cloudflare-v{version}-{target}"
    kind = "zip" if target.endswith("windows-msvc") else "gztar"
    with tempfile.TemporaryDirectory() as temporary:
        bundle = Path(temporary, stem)
        bundle.mkdir()
        for source in (ROOT / "README.md", ROOT / "LICENSE", ROOT / "vectrune.toml", library):
            shutil.copy2(source, bundle / source.name)
        shutil.copytree(ROOT / "examples", bundle / "examples")
        with (bundle / name).open("rb") as artifact:
            digest = hashlib.file_digest(artifact, "sha256").hexdigest()
        (bundle / "SHA256SUMS").write_text(f"{digest}  {name}\n", encoding="utf-8")
        return Path(shutil.make_archive(str(output.resolve() / stem), kind, temporary, stem))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tag", default="")
    args = parser.parse_args()
    try:
        print(package(args.target, args.library, args.output, args.tag))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
