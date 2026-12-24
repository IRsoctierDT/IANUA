#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Report Dependabot pull requests that should have merged themselves and did not.

``.github/workflows/dependabot-automerge.yml`` arms GitHub's auto-merge on the
low-risk Dependabot groups, and from then on the pull request "simply sits"
until its required checks are green. Two ways of sitting are silent, and both
were measured from this repository's Actions history on 2026-12-24:

* **Arming is one-shot.** The job arms only on a run Dependabot itself started.
  Six such runs never started a job ("account is locked due to a billing
  issue", 2026-10-26, 11-02 and 11-30), and a re-run cannot repair one: the
  human re-running it becomes ``triggering_actor`` and the job's gate skips it.
  #376 waited five days unarmed.
* **A red armed pull request never retries.** A re-run reuses the merge commit
  GitHub computed when the run was created, so a fix that landed on ``main``
  afterwards is not picked up, and Dependabot does not rebase a branch that
  carries the derived-artifact repair commit. #394 waited three days and #397
  one, each on a failure #398 had to fix on ``main`` first.

Both recover with one ``@dependabot recreate`` comment. What was missing is
anything that says a pull request is waiting, and this is that: a scheduled
job fails, which notifies the owner.

**This script makes no network call and holds no credential.** The workflow
fetches the open pull requests with its read-only token and passes the JSON
here as a file, so the decision is a pure function that the tests drive
directly.

**Input is untrusted.** A pull request's title and branch name are written by
whoever opened it, and anyone can open one. So only Dependabot's own entries
are read at all, a title is never printed, a pull request number must be a
positive integer, and a branch name is printed only when it matches
:data:`_SAFE_REF`. Nothing here can therefore emit a ``::workflow-command::``
or markup into the job log or the step summary.

**A page that might be truncated is not an answer.** The workflow asks for one
page of :data:`PAGE_SIZE`. A full page means there may be more, and reporting
"nothing stuck" over a partial list would be the failure this check exists to
remove, so it exits ``2`` instead.

Exit codes: ``0`` nothing stuck · ``1`` at least one auto-merge pull request is
older than the limit · ``2`` the input could not be read as an answer.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

#: The author whose pull requests are read. A human account cannot be named
#: this: GitHub logins do not admit brackets.
DEPENDABOT_LOGIN = "dependabot[bot]"

#: Head-branch prefixes of the groups ``dependabot-automerge.yml`` arms. The
#: group names come from ``.github/dependabot.yml``; the unit tests fail if
#: either file stops naming them.
AUTO_MERGE_REF_PREFIXES: tuple[str, ...] = (
    "dependabot/uv/dev-toolchain-",
    "dependabot/github_actions/actions-all-",
)

#: The page size the workflow requests. A list this long may be truncated.
PAGE_SIZE = 100

#: An auto-merge pull request normally merges about ten minutes after it opens
#: (measured: #384, #385, #391, #392, #393, #396). Two days covers a weekend
#: morning without paging the owner for a slow runner.
DEFAULT_MAX_AGE_HOURS = 48
_MIN_MAX_AGE_HOURS = 1
_MAX_MAX_AGE_HOURS = 24 * 30

#: The GitHub API serves a full open-pull-request page well under this.
_MAX_INPUT_BYTES = 8 * 1024 * 1024

#: Tolerated disagreement between GitHub's clock and the runner's.
_CLOCK_SKEW = timedelta(minutes=5)

_SAFE_REF = re.compile(r"dependabot/[A-Za-z0-9._/-]{1,200}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


class UndeterminedError(ValueError):
    """The input cannot be read as an answer; the caller exits ``2``."""


@dataclass(frozen=True)
class Waiting:
    """One open Dependabot pull request.

    ``ref`` is already validated against :data:`_SAFE_REF`, or replaced, so it
    is safe to print.
    """

    number: int
    ref: str
    age: timedelta
    auto_merge_lane: bool
    armed: bool

    def describe(self) -> str:
        """Return a one-line description built only from validated fields."""
        hours = int(self.age.total_seconds() // 3600)
        if not self.auto_merge_lane:
            state = "waits for your review by design"
        elif self.armed:
            state = "auto-merge is armed, but the required checks are not green"
        else:
            state = "auto-merge was never armed"
        return f"#{self.number} ({self.ref}), open {hours} h: {state}"


def parse_timestamp(value: object) -> datetime:
    """Parse a GitHub ``YYYY-MM-DDTHH:MM:SSZ`` timestamp, or raise.

    Only that exact shape is accepted; anything else is undetermined rather
    than guessed at.
    """
    if not isinstance(value, str) or _TIMESTAMP.fullmatch(value) is None:
        raise UndeterminedError("a timestamp is not in the form YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise UndeterminedError("a timestamp is not a real date") from exc


def _field(entry: dict[str, Any], *path: str) -> object:
    """Return a nested field of one pull-request entry, or ``None``."""
    node: object = entry
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def waiting_pull_requests(pulls: object, now: datetime) -> list[Waiting]:
    """Return every open Dependabot pull request in ``pulls``, oldest first.

    ``pulls`` is the decoded body of ``GET /repos/{owner}/{repo}/pulls``.
    Entries by any other author are skipped without being interpreted. A
    Dependabot entry that is malformed raises :class:`UndeterminedError`, as
    does a list long enough to have been truncated.
    """
    if not isinstance(pulls, list):
        raise UndeterminedError("the input is not a JSON list of pull requests")
    if len(pulls) >= PAGE_SIZE:
        raise UndeterminedError(
            f"the list holds {len(pulls)} pull requests, a full page of {PAGE_SIZE}, "
            "so it may be truncated"
        )
    found: list[Waiting] = []
    for entry in pulls:
        if not isinstance(entry, dict):
            raise UndeterminedError("a pull-request entry is not a JSON object")
        if _field(entry, "user", "login") != DEPENDABOT_LOGIN:
            continue
        number = entry.get("number")
        # bool is an int subclass, and True is not a pull-request number.
        if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
            raise UndeterminedError("a Dependabot pull request has no valid number")
        age = now - parse_timestamp(entry.get("created_at"))
        if age < -_CLOCK_SKEW:
            raise UndeterminedError(f"#{number} was created in the future")
        raw_ref = _field(entry, "head", "ref")
        safe = isinstance(raw_ref, str) and _SAFE_REF.fullmatch(raw_ref) is not None
        ref = raw_ref if isinstance(raw_ref, str) and safe else "branch name withheld"
        found.append(
            Waiting(
                number=number,
                ref=ref,
                age=max(age, timedelta(0)),
                auto_merge_lane=safe and ref.startswith(AUTO_MERGE_REF_PREFIXES),
                armed=isinstance(entry.get("auto_merge"), dict),
            )
        )
    return sorted(found, key=lambda item: (-item.age, item.number))


def stuck(waiting: list[Waiting], max_age: timedelta) -> list[Waiting]:
    """Return the auto-merge pull requests older than ``max_age``."""
    return [item for item in waiting if item.auto_merge_lane and item.age > max_age]


def render(waiting: list[Waiting], max_age: timedelta) -> str:
    """Return the report as Markdown that also reads as plain text."""
    hours = int(max_age.total_seconds() // 3600)
    overdue = stuck(waiting, max_age)
    lines: list[str] = []
    if overdue:
        lines += [
            f"### {len(overdue)} Dependabot pull request(s) stuck for more than {hours} h",
            "",
            *(f"- {item.describe()}" for item in overdue),
            "",
            "To recover one, comment `@dependabot recreate` on it. Dependabot rebuilds the",
            "branch from main, which re-arms auto-merge and re-runs every check. Do not",
            "merge main into a Dependabot branch by hand (#346).",
        ]
    else:
        lines.append(f"### No auto-merge Dependabot pull request is older than {hours} h")
    others = [item for item in waiting if item not in overdue]
    if others:
        lines += ["", "Other open Dependabot pull requests:", ""]
        lines += [f"- {item.describe()}" for item in others]
    return "\n".join(lines)


def _max_age_hours(value: str) -> int:
    """Argparse type for ``--max-age-hours``: a bounded positive integer."""
    try:
        hours = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("not an integer") from exc
    if not _MIN_MAX_AGE_HOURS <= hours <= _MAX_MAX_AGE_HOURS:
        raise argparse.ArgumentTypeError(
            f"must be between {_MIN_MAX_AGE_HOURS} and {_MAX_MAX_AGE_HOURS}"
        )
    return hours


def load_pulls(path: Path) -> object:
    """Read and decode the pull-request list, refusing an oversized file."""
    try:
        if path.stat().st_size > _MAX_INPUT_BYTES:
            raise UndeterminedError("the input file is larger than expected")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise UndeterminedError(f"the input file could not be read: {type(exc).__name__}") from exc


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; see the module docstring for the exit codes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--pulls",
        required=True,
        type=Path,
        help="file holding the JSON body of GET /repos/{owner}/{repo}/pulls?state=open",
    )
    parser.add_argument(
        "--max-age-hours",
        type=_max_age_hours,
        default=DEFAULT_MAX_AGE_HOURS,
        help=f"age past which an auto-merge pull request is stuck (default {DEFAULT_MAX_AGE_HOURS})",
    )
    parser.add_argument(
        "--now",
        help="evaluation time as YYYY-MM-DDTHH:MM:SSZ (default: the current UTC time)",
    )
    args = parser.parse_args(argv)
    max_age = timedelta(hours=args.max_age_hours)
    try:
        now = parse_timestamp(args.now) if args.now is not None else datetime.now(UTC)
        waiting = waiting_pull_requests(load_pulls(args.pulls), now)
    except UndeterminedError as exc:
        print(f"Undetermined, so not reported as healthy: {exc}")
        return 2
    print(render(waiting, max_age))
    return 1 if stuck(waiting, max_age) else 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    sys.exit(main())
