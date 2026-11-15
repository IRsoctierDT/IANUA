#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Render macOS launchd agents for the collector and the detection cycle.

``docs/PRODUCTION_SOC_PLAN.md`` schedules the scheduled CLIs with cron or a
systemd timer. A Mac has neither a systemd nor a cron worth relying on: cron
there drops every window missed while the lid was closed, which is the failure
``Persistent=true`` exists to prevent on Linux. launchd is the native answer,
and a ``StartInterval`` job that was asleep at its fire time runs once on wake.

This script **writes two property lists and nothing else**. It does not copy
them into ``~/Library/LaunchAgents``, does not call ``launchctl`` and starts
nothing: loading a job that reads logs on a timer is the operator's act, and
the commands to do it are printed, not run. There is no subprocess here.

What it refuses, before writing anything:

* a ``--root`` or ``--python`` that is not an absolute path to an existing
  directory / regular file, because launchd has no working directory worth
  trusting and resolves nothing against ``PATH``;
* any ``--source`` that ``collect.sources.declare_all`` refuses. The collector
  would refuse it too, but once a minute, in a log nobody reads. Declared,
  never discovered: there is no glob here either (AGENTS.md §5);
* no ``--source`` at all, since a collector job with nothing to collect is a
  green light over a blind spot;
* an output directory that is a symlink, or an existing file it would replace
  that is not a regular file.

What the rendered jobs are, deliberately:

* **user agents, not daemons**: they run as the logged-in operator with that
  account's file permissions, never as root;
* **no ``KeepAlive``**: each CLI is one pass per invocation and exits; a
  restart-on-exit job would spin;
* ``Umask`` 077, ``ProcessType`` ``Background`` and a fixed argument vector
  with no shell, so nothing in a path is ever interpreted.

Exit codes: ``0`` rendered · ``2`` refused before writing anything.
"""

from __future__ import annotations

import argparse
import os
import plistlib
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:  # script may run from anywhere
    sys.path.insert(0, str(REPO_ROOT))

from collect.errors import SourceError  # noqa: E402 - after the sys.path fix above
from collect.sources import declare_all  # noqa: E402

COLLECTOR_LABEL = "com.ianua.collector"
PIPELINE_LABEL = "com.ianua.pipeline"
#: Seconds. The same cadences the cron lines in PRODUCTION_SOC_PLAN.md use.
COLLECTOR_INTERVAL = 60
PIPELINE_INTERVAL = 300
MIN_INTERVAL = 30
MAX_INTERVAL = 86_400
MAX_SOURCES = 32


class RenderError(ValueError):
    """An input was refused. Nothing has been written."""


def _absolute(raw: str, what: str) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        raise RenderError(f"{what} {raw!r} is not an absolute path; launchd resolves nothing")
    return path


def _interval(value: int, what: str) -> int:
    if not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise RenderError(f"{what} must be between {MIN_INTERVAL} and {MAX_INTERVAL} seconds")
    return value


def _job(label: str, argv: list[str], *, root: Path, interval: int, log: Path) -> dict[str, object]:
    """One launchd job as a property-list dictionary."""
    return {
        "Label": label,
        "ProgramArguments": argv,
        "WorkingDirectory": str(root),
        "StartInterval": interval,
        "RunAtLoad": False,
        "ProcessType": "Background",
        "Umask": 0o077,
        "StandardOutPath": str(log),
        "StandardErrorPath": str(log),
    }


def render(
    *,
    root: str,
    python: str,
    sources: list[str],
    collector_interval: int = COLLECTOR_INTERVAL,
    pipeline_interval: int = PIPELINE_INTERVAL,
) -> dict[str, dict[str, object]]:
    """Return ``{file name: job}`` for the two agents, or raise :class:`RenderError`.

    Pure apart from examining the declared paths: nothing is written.
    """
    root_path = _absolute(root, "--root")
    if root_path.is_symlink() or not root_path.is_dir():
        raise RenderError(f"--root {root} is not an existing directory")
    python_path = _absolute(python, "--python")
    if not python_path.is_file() or not os.access(python_path, os.X_OK):
        raise RenderError(f"--python {python} is not an executable file")
    if not sources:
        raise RenderError("no --source declared; a collector with nothing to collect is refused")
    if len(sources) > MAX_SOURCES:
        raise RenderError(f"more than {MAX_SOURCES} sources; split the job")
    try:
        declared = declare_all(tuple(sources))
    except (SourceError, OSError) as exc:
        raise RenderError(str(exc)) from exc
    collector_argv = [
        str(python_path),
        str(root_path / "scripts" / "run_collector.py"),
        "--root",
        str(root_path),
        "--caller",
        "launchd-collector",
    ]
    for source in declared:
        collector_argv += ["--source", str(source.path)]
    pipeline_argv = [
        str(python_path),
        str(root_path / "scripts" / "run_pipeline.py"),
        "--root",
        str(root_path),
        "--caller",
        "launchd-pipeline",
    ]
    data = root_path / "data"
    return {
        f"{COLLECTOR_LABEL}.plist": _job(
            COLLECTOR_LABEL,
            collector_argv,
            root=root_path,
            interval=_interval(collector_interval, "--collector-interval"),
            log=data / "collect" / "launchd.log",
        ),
        f"{PIPELINE_LABEL}.plist": _job(
            PIPELINE_LABEL,
            pipeline_argv,
            root=root_path,
            interval=_interval(pipeline_interval, "--pipeline-interval"),
            log=data / "pipeline" / "launchd.log",
        ),
    }


def write(jobs: dict[str, dict[str, object]], out_dir: Path) -> list[Path]:
    """Write each job atomically, mode 0600, into ``out_dir``. Return the paths."""
    if out_dir.is_symlink():
        raise RenderError(f"--out {out_dir} is a symlink")
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    targets = [out_dir / name for name in jobs]
    for target in targets:
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise RenderError(f"{target} exists and is not a regular file")
    for target, job in zip(targets, jobs.values(), strict=True):
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=out_dir, prefix=".launchd-", suffix=".tmp", delete=False
            ) as stream:
                temporary = Path(stream.name)
                temporary.chmod(0o600)
                plistlib.dump(job, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(target)
            temporary = None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return targets


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", required=True, help="Absolute path of the IANUA checkout.")
    parser.add_argument(
        "--python", required=True, help="Absolute path of the virtualenv's python executable."
    )
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="PATH",
        help="Absolute path of a log file to collect. Repeatable. Declared, never discovered.",
    )
    parser.add_argument("--out", type=Path, required=True, help="Directory to write the plists to.")
    parser.add_argument("--collector-interval", type=int, default=COLLECTOR_INTERVAL)
    parser.add_argument("--pipeline-interval", type=int, default=PIPELINE_INTERVAL)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Render the two agents and print how to load them. Runs nothing."""
    args = _parse(argv)
    try:
        jobs = render(
            root=args.root,
            python=args.python,
            sources=args.source,
            collector_interval=args.collector_interval,
            pipeline_interval=args.pipeline_interval,
        )
        written = write(jobs, args.out)
    except RenderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    root = Path(args.root)
    print("rendered (nothing was loaded or started):")
    for path in written:
        print(f"  {path}")
    print("\nto install, review each file, then run these yourself:")
    print(f"  install -d -m 700 {root / 'data' / 'collect'} {root / 'data' / 'pipeline'}")
    for path in written:
        print(f"  install -m 600 {path} ~/Library/LaunchAgents/{path.name}")
        print(f"  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{path.name}")
    print("\nto stop: launchctl bootout gui/$(id -u)/<label>   (labels are the file names)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
