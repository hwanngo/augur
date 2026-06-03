"""Fetch real public attack datasets (OTRF / Security-Datasets) for real-Sysmon validation.

Stdlib-only (urllib + zipfile + pathlib). Downloads into gitignored datasets/real/<name>/.
Idempotent: skips a dataset that's already extracted. Nothing large is ever committed.

Usage:
    uv run python scripts/fetch_real_datasets.py                 # fetch all registered datasets
    uv run python scripts/fetch_real_datasets.py empire_mimikatz_logonpasswords
"""
import sys
import urllib.request
import zipfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
DEST_ROOT = _ROOT / "datasets" / "real"

# name -> zip URL (OTRF Security-Datasets, atomic windows credential_access)
REGISTRY: dict[str, str] = {
    "empire_mimikatz_logonpasswords": (
        "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/"
        "windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
    ),
}


def fetch(name: str) -> Path:
    if name not in REGISTRY:
        raise SystemExit(f"unknown dataset {name!r}; known: {sorted(REGISTRY)}")
    dest = DEST_ROOT / name
    if dest.exists() and any(dest.iterdir()):
        print(f"[skip] {name} already present at {dest}")
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    url = REGISTRY[name]
    zip_path = dest / f"{name}.zip"
    print(f"[get ] {url}")
    urllib.request.urlretrieve(url, zip_path)
    print(f"[unzip] {zip_path} -> {dest}")
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest)
    zip_path.unlink()
    print(f"[done] {name} -> {dest}")
    return dest


def main(argv: list[str]) -> int:
    names = argv[1:] or list(REGISTRY)
    for name in names:
        fetch(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
