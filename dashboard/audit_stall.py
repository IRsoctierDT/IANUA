# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The dashboard's notice that a writer is stalled on an audit chain's lock.

A gated action does not run until its audit record is written, and the writer
waits on the chain's lock without a deadline. A writer that has waited past
``agents.policies.audit.SLOW_LOCK_WARNING_SECONDS`` posts a marker beside its
chain; :func:`stalled_writer_notice` reads those markers through
``sli.indicators`` and says what the page should show.

Purpose: surface a stalled audit writer on the page an operator already has
open. Risk level: low (read-only; lists four declared directories and opens
marker files read-only). Skill level required: none to read the notice.
Deployment complexity: none (no configuration).

Security considerations. Read-only: nothing is created, removed or locked for
longer than one non-blocking attempt. The text is returned already neutralized
for a Markdown position (``dashboard.markdown_safety.inert``). A marker that
cannot be inspected is a warning, never silence. This runs when the page is
drawn, so it shows a stall at the next rerun and not at the moment it starts:
Streamlit has no push, and the marker itself appears only after the threshold.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dashboard.markdown_safety import inert
from sli.indicators import stalled_audit_writers


@dataclass(frozen=True, slots=True)
class StallNotice:
    """What to show: ``error`` for a stalled writer, ``warning`` when it could not be checked."""

    level: Literal["error", "warning"]
    text: str


def stalled_writer_notice(root: Path, now: float) -> StallNotice | None:
    """The notice for ``root``, or ``None`` when no writer is stalled.

    ``root`` is the lab root the dashboard runs in, and ``now`` is the current
    time in seconds since the epoch. ``None`` also covers a root where no
    declared chain has a directory yet, which is a deployment that has not
    run, not one that failed a check. Never raises.
    """
    try:
        found = stalled_audit_writers(root, now)
    except OSError as exc:
        return StallNotice(
            "warning",
            "Audit writer check failed: the declared chain directories cannot be listed "
            f"({inert(type(exc).__name__)}), so a stalled writer would not be shown here.",
        )
    if found.waiting:
        return StallNotice(
            "error",
            f"**Audit writer stalled.** {inert('; '.join(found.waiting))}. Nothing gated on "
            "that chain can run until its lock is released. Find the holder with "
            "`lslocks` on Linux or `lsof` on the lock file.",
        )
    if found.unreadable is not None:
        return StallNotice(
            "warning",
            f"Audit writer check failed: {inert(found.unreadable)}, so a stalled writer "
            "would not be shown here.",
        )
    return None
