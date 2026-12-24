# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The input boundary both ``cli/`` entry points share: one copy.

Everything an operator hands ``run_incident.py`` or ``batch_run_incidents.py``
arrives here first: the caller, the audit and policy paths, a log string and a
log file. Each is validated and a refusal raises :class:`InputRefused`, which
the entry points turn into a non-zero exit before any agent is built. Nothing
is repaired: an input that fails a rule is refused whole.

It is one module, not a helper in each script, because copies of a control
drift (``scripts/_locking.py`` records the measured case).

Security considerations:

* **A log file is bounded, regular and UTF-8.** It is opened once and every
  check and every byte comes from that one descriptor, so the file checked is
  the file read. A directory, FIFO, socket or device is refused: ``/dev/zero``
  would otherwise be read until memory ran out, and a FIFO would block.
* **A symlink is followed.** The operator names the path, and this is not the
  collector (AGENTS.md section 5 applies its no-symlink rule to ``collect/``).
  The type and size rules apply to the file the link reaches.
* **Nothing here reaches a terminal raw.** Paths in refusal messages pass
  through :func:`scripts._terminal.printable`, and the entry points use the
  same function for every value they echo from a log.
* **Identity is never read from the environment.** ``--caller`` is explicit or
  absent, and :class:`~agents.policies.principal.Principal` validates it.
"""

from __future__ import annotations

import argparse
import os
import stat
from pathlib import Path

from agents.policies.bundle import DEFAULT_BUNDLE_PATH
from agents.policies.principal import Principal, PrincipalError
from agents.tools.llm import ModelContext, ModelGateError
from scripts._terminal import printable

#: Gitignored lab data (AGENTS.md section 4). Records the model gate's and the
#: prompt-injection screen's decisions for the report's AI narrative.
DEFAULT_AUDIT = Path("data") / "agents" / "audit.log"

#: Ceiling on one log handed to the orchestrator, in UTF-8 bytes. The same
#: figure as ``ingest.schema.MAX_RAW_BYTES``; restated because this path does
#: not go through ``ingest/`` and should not start importing it for a number.
MAX_LOG_BYTES = 256 * 1024

#: Ceiling on a batch file. Each line is one orchestrator run, so the line
#: count below is the bound that matters; this one bounds the read.
MAX_BATCH_BYTES = 16 * 1024 * 1024

#: Ceiling on the non-empty lines in one batch file.
MAX_BATCH_LINES = 10_000


class InputRefused(ValueError):
    """An operator-supplied value failed validation. The message is terminal-safe."""


def add_context_arguments(parser: argparse.ArgumentParser) -> None:
    """Add ``--caller``, ``--audit`` and ``--policy`` to ``parser``."""
    parser.add_argument(
        "--caller", default=None, help="Who this run is for, recorded in the audit chain."
    )
    parser.add_argument(
        "--audit", type=Path, default=DEFAULT_AUDIT, help="Audit chain for model-call decisions."
    )
    parser.add_argument(
        "--policy", type=Path, default=DEFAULT_BUNDLE_PATH, help="Policy bundle to enforce."
    )


def model_context(args: argparse.Namespace) -> ModelContext:
    """The policy, audit chain and principal the narrative's model call runs under.

    Inputs: the parsed arguments :func:`add_context_arguments` declared.
    Output: an opened :class:`~agents.tools.llm.ModelContext`.

    ``--caller`` is explicit or absent; identity is never read from the
    environment. Raises :class:`SystemExit` if the caller is not audit-safe or
    the policy bundle or audit chain is unusable; there is no fallback context.
    """
    try:
        return ModelContext.open(
            principal=Principal("cli", args.caller),
            audit_path=args.audit,
            policy_path=args.policy,
        )
    except (PrincipalError, ModelGateError) as exc:
        raise SystemExit(f"error: {printable(str(exc))}") from exc


def check_log_text(text: str, *, max_bytes: int = MAX_LOG_BYTES) -> str:
    """Return ``text`` unchanged if it is within ``max_bytes`` of UTF-8.

    Raises :class:`InputRefused` if it is larger, or if it cannot be encoded at
    all (a lone surrogate, which an argument that was not valid UTF-8 becomes).
    """
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise InputRefused("the log text is not valid UTF-8") from exc
    if size > max_bytes:
        raise InputRefused(f"the log text is {size} bytes; the limit is {max_bytes}")
    return text


def read_log_file(raw_path: str, *, max_bytes: int) -> str:
    """Read the log file an operator named, validated, as text.

    Inputs: the path as typed, and the byte ceiling for this entry point.
    Output: the decoded text with line endings normalised to ``\\n``, as
    ``Path.read_text`` returned it before this function existed.

    Validates ``raw_path`` and fails closed: raises :class:`InputRefused` if
    the path is empty, missing or unreadable, is not a regular file, is larger
    than ``max_bytes``, or is not UTF-8. The type and size checks and the read
    use one descriptor. ``O_NONBLOCK`` is what lets a FIFO be opened, examined
    and refused instead of blocking; it has no effect on a regular file.
    """
    if not raw_path:
        raise InputRefused("the log file path is empty")
    label = printable(raw_path)
    try:
        descriptor = os.open(raw_path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError as exc:
        raise InputRefused(f"log file not found: {label}") from exc
    except (OSError, ValueError) as exc:  # ValueError: an embedded NUL
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else "invalid path"
        raise InputRefused(f"the log file could not be opened: {label}: {reason}") from exc
    try:
        # Checked on the raw descriptor: ``os.fdopen`` itself raises on a directory.
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise InputRefused(f"the log file is not a regular file: {label}")
        if status.st_size > max_bytes:
            raise InputRefused(
                f"the log file is {status.st_size} bytes; the limit is {max_bytes}: {label}"
            )
        handle = os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise
    with handle:
        try:
            data = handle.read(max_bytes + 1)
        except OSError as exc:
            raise InputRefused(
                f"the log file could not be read: {label}: {exc.strerror or 'read error'}"
            ) from exc
    if len(data) > max_bytes:  # it grew between the size check and the read
        raise InputRefused(f"the log file is larger than the limit of {max_bytes} bytes: {label}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputRefused(f"the log file is not valid UTF-8: {label}") from exc
    return text.replace("\r\n", "\n").replace("\r", "\n")


def batch_lines(text: str) -> list[str]:
    """Split a batch file's text into its non-empty, stripped lines.

    Raises :class:`InputRefused` if there are more than
    :data:`MAX_BATCH_LINES`, or if any line exceeds :data:`MAX_LOG_BYTES`. The
    whole batch is refused, before any line is processed, so a run is never
    half done because of its own input.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) > MAX_BATCH_LINES:
        raise InputRefused(
            f"the log file holds {len(lines)} entries; the limit is {MAX_BATCH_LINES}"
        )
    for number, line in enumerate(lines, start=1):
        size = len(line.encode("utf-8"))
        if size > MAX_LOG_BYTES:
            raise InputRefused(f"entry {number} is {size} bytes; the limit is {MAX_LOG_BYTES}")
    return lines


def shown(value: object) -> str:
    """``value`` as one line of printable text, for echoing to a terminal.

    The orchestrator's results quote the log they were derived from (an
    indicator *is* a substring of it), so every echoed field is escaped, not
    only the log line.
    """
    return printable(str(value))
