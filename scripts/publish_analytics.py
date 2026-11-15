# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Local authorized snapshot ingestion for IANUA analytics.

No network access. Only declared filenames under gitignored data/imports/ are
accepted. Validate the complete source before atomically publishing it under
data/analytics/. The caller is responsible for lawful collection and export.
"""

from __future__ import annotations

import argparse
import csv
import io
import os
import stat
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from dashboard.analytics_governance import REQUIRED, quality_report
from dashboard.live_analytics import DATASETS, MAX_ROWS, UnsafeSnapshotError, read_declared

MAX_BYTES = 2_000_000
IMPORT_DIR = Path("data/imports")
OUTPUT_DIR = Path("data/analytics")
_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _regular(path: Path) -> bool:
    """Reject symlinks, special files, and multiply linked files."""
    try:
        meta = path.lstat()
        return stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
    except OSError:
        return False


def publish(root: Path, dataset: str, *, now: datetime | None = None) -> int:
    """Validate a declared local export and atomically publish a bounded snapshot.

    No existing snapshot is modified on validation failure. No arbitrary path
    argument is accepted. The source is read through one descriptor that
    refuses a symlink, a non-regular or multiply linked file and an oversized
    file (``read_declared``). The output directory is refused if it is a
    symlink and is narrowed to owner-only, since ``mkdir(mode=...)`` does
    nothing to a directory that already exists.
    """
    if dataset not in DATASETS:
        raise ValueError("undeclared dataset")
    root = root.resolve(strict=True)
    source_dir = root / IMPORT_DIR
    target_dir = root / OUTPUT_DIR
    source = source_dir / DATASETS[dataset]
    target = target_dir / DATASETS[dataset]
    if source_dir.is_symlink() or target_dir.is_symlink():
        raise ValueError("unsafe declared import or destination: symlinked directory")
    try:
        text = read_declared(source, max_bytes=MAX_BYTES)
    except FileNotFoundError as exc:
        raise ValueError("missing declared import") from exc
    except UnsafeSnapshotError as exc:
        raise ValueError(f"unsafe declared import: {exc}") from exc
    reader = csv.DictReader(io.StringIO(text, newline=""))
    fields = reader.fieldnames
    if not fields or len(fields) > 40 or len(fields) != len(set(fields)):
        raise ValueError("invalid or duplicate header")
    if not REQUIRED[dataset].issubset(fields):
        raise ValueError("missing required columns")
    rows: list[dict[str, str]] = []
    for row in reader:
        if len(rows) >= MAX_ROWS or None in row or any(v is None for v in row.values()):
            raise ValueError("invalid or oversized import")
        rows.append(row)
    errors = quality_report(dataset, rows, now=now or datetime.now(UTC))
    if errors:
        raise ValueError("quality gate rejected import: " + "; ".join(errors[:5]))
    target_dir.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
    if target_dir.is_symlink() or (target.exists() and not _regular(target)):
        raise ValueError("unsafe destination")
    target_dir.chmod(_DIR_MODE)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=target_dir,
            prefix=".analytics-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            temporary.chmod(_FILE_MODE)
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return len(rows)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; no implicit source discovery or network collection.

    Exits 0 on publish and 1 on any refusal, with a one-line reason on stderr
    rather than a traceback. A refusal leaves any earlier snapshot in place.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", choices=sorted(DATASETS))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    try:
        count = publish(args.root, args.dataset)
    except (OSError, ValueError) as exc:
        print(f"publish refused: {exc}", file=sys.stderr)
        return 1
    print(f"Published {count} validated {args.dataset} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
