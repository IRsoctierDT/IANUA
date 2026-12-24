# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Ollama availability probe for the dashboard sidebar.

Security consideration: this is the one dashboard module that starts a
process. ``ensure_ollama_running`` runs on every Streamlit rerun — every
widget interaction — and the first version spawned ``ollama serve`` on each
one while the daemon was not answering: measured, three reruns against a
non-responding Ollama spawned three daemons and blocked the UI for 30 s. The
spawn is now attempted **once per process**; later reruns report the earlier
attempt instead of repeating it. The argv is a literal, the probe address is a
loopback constant, and nothing from the page reaches either.

**The probe** is one ``GET /api/tags`` to ``127.0.0.1:11434`` over
``http.client``, which connects directly: it has no proxy support, so an
environment ``http_proxy`` is never used, and it follows no redirect, so a 3xx
is simply "not running". The address is an IP literal; an earlier version
named ``localhost``, which is resolved at connect time, and used ``urlopen``,
which honours environment proxies and follows redirects. Only the status line
and headers are read (the stdlib bounds those); **no byte of the body is
read**, and the answer is a bool.

**The probe is a health check outside the model gate, by decision**
(DESIGN.md §11, 2026-12-23). The gate decides and records requests that carry
model input. This one carries none: a fixed method and path to a fixed
loopback address, with nothing from a user, a log or the environment in it.
It also runs on every rerun, so a record per probe would turn each widget
interaction into an append to a hash chain, the amplifier AGENTS.md §5 stage 7
bounds for the same reason. Consequence, stated: deny-listing ``llm:generate``
or ``llm:embed`` does not stop this probe or the one-time ``ollama serve``
start below. ``tests/security/test_embed_gate.py`` holds the probe to a
literal loopback constant, no body, no proxy and no redirect, and fails if
this module gains a second subprocess call.
"""

from __future__ import annotations

import http.client
import shutil
import subprocess  # nosec B404 - fixed argv, shell=False, local ollama only
import time
from typing import Final

#: The probe's destination. Literals, never configuration: ``OLLAMA_HOST`` is not
#: read here, so a daemon moved to another port reads as not running.
OLLAMA_PROBE_ADDRESS: Final = "127.0.0.1"
OLLAMA_PROBE_PORT: Final = 11434
OLLAMA_PROBE_PATH: Final = "/api/tags"
PROBE_TIMEOUT_SECONDS: Final = 2.0

_start_attempted = False


def is_ollama_installed() -> bool:
    """Return whether an ``ollama`` executable is on ``PATH``."""
    return shutil.which("ollama") is not None


def is_ollama_running() -> bool:
    """Return whether the loopback Ollama API answers 200 (any failure is ``False``).

    Sends no body and reads none. A redirect, any other status, a refused
    connection, a timeout or a malformed response is ``False``.
    """
    connection = http.client.HTTPConnection(
        OLLAMA_PROBE_ADDRESS, OLLAMA_PROBE_PORT, timeout=PROBE_TIMEOUT_SECONDS
    )
    try:
        connection.request("GET", OLLAMA_PROBE_PATH)
        return connection.getresponse().status == 200
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        connection.close()


def ensure_ollama_running(timeout_seconds: int = 10) -> str:
    """Return Ollama's status, starting it at most once per dashboard process.

    A detached ``ollama serve`` is spawned only when Ollama is installed, not
    answering, and no earlier call in this process already tried; the result
    is a status label the sidebar shows verbatim.
    """
    global _start_attempted
    if not is_ollama_installed():
        return "Ollama not installed"

    if is_ollama_running():
        return "Ollama running"

    if _start_attempted:
        return "Ollama start attempted earlier but not responding (not retried)"
    _start_attempted = True

    subprocess.Popen(  # nosec B603 B607 - fixed argv, no user input
        ["ollama", "serve"],  # noqa: S607 - ollama is a known, user-installed system tool
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

    deadline = time.time() + timeout_seconds

    while time.time() < deadline:
        if is_ollama_running():
            return "Ollama started"
        time.sleep(0.5)

    return "Ollama start attempted but not responding"
