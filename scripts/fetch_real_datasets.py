"""Fetch real public attack datasets (OTRF / Security-Datasets) for real-Sysmon validation.

Stdlib-only (urllib + zipfile + pathlib). Downloads into gitignored datasets/real/<name>/.
Idempotent: skips a dataset that's already extracted. Nothing large is ever committed.

Usage:
    uv run python scripts/fetch_real_datasets.py                 # fetch all registered datasets
    uv run python scripts/fetch_real_datasets.py empire_mimikatz_logonpasswords
"""
import json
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


TAGGED_SOURCE_TYPE = "windows_sysmon_real"


def tag_jsonl(src: Path, out: Path) -> int:
    """Read a real OTRF jsonl, inject source_type on every record, write tagged.jsonl.

    Deterministic, stdlib-only. Returns the record count. The registry maps
    source_type='windows_sysmon_real' -> windows_sysmon_real.normalize, so the tagged feed routes
    through every existing read-path with no route change.
    """
    src, out = Path(src), Path(out)
    count = 0
    with src.open() as fh, out.open("w") as wh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            rec["source_type"] = TAGGED_SOURCE_TYPE
            wh.write(json.dumps(rec) + "\n")
            count += 1
    print(f"[tag ] {count} records -> {out}")
    return count


def fetch_and_tag(name: str) -> Path:
    """Fetch (if absent) then tag the dataset's first .jsonl into <dest>/tagged.jsonl.

    Idempotent on the fetch step (fetch() skips an extracted dataset). Always rewrites tagged.jsonl.
    """
    dest = fetch(name)
    # OTRF extracts are line-delimited JSON but ship with a .json extension; accept both .json/.jsonl.
    jsonls = sorted(p for p in dest.iterdir()
                    if p.is_file() and p.suffix in (".json", ".jsonl") and p.name != "tagged.jsonl")
    if not jsonls:
        raise SystemExit(f"no .json/.jsonl found in {dest} to tag")
    out = dest / "tagged.jsonl"
    tag_jsonl(jsonls[0], out)
    return out


def main(argv: list[str]) -> int:
    args = argv[1:]
    do_tag = False
    if "--tag" in args:
        do_tag = True
        args = [a for a in args if a != "--tag"]
    names = args or list(REGISTRY)
    for name in names:
        if do_tag:
            fetch_and_tag(name)
        else:
            fetch(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
