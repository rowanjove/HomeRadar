"""Build static files and their deterministic gzip variants, without Node.js."""

import argparse
import gzip
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ("index.html", "app.css", "mark.svg", "js/app.js", "js/api.js", "js/ui.js", "js/devices.js", "js/monitor.js", "js/activity.js", "js/ops.js")
BUDGETS = {".js": 90_000, ".css": 30_000, ".html": 15_000, ".svg": 10_000}


def build(output):
    sizes = dict.fromkeys(BUDGETS, 0)
    raw = 0
    for name in FILES:
        source = ROOT / "web" / name
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        data = source.read_bytes()
        compressed = gzip.compress(data, compresslevel=9, mtime=0)
        target.write_bytes(data)
        target.with_name(target.name + ".gz").write_bytes(compressed)
        raw += len(data)
        sizes[source.suffix] += len(compressed)
        print(f"{name:<21} {len(data):>7,} B raw {len(compressed):>7,} B gzip")
    print(f"TOTAL                 {raw:>7,} B raw {sum(sizes.values()):>7,} B gzip")
    if raw > 500_000 or sum(sizes.values()) > 150_000 or any(sizes[key] > limit for key, limit in BUDGETS.items()):
        raise SystemExit("Static asset budget exceeded")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    build(parser.parse_args().output)
