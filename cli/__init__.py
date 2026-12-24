# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""User-facing entry points to the orchestrator: one log, or a file of them.

``run_incident.py`` analyses one log; ``batch_run_incidents.py`` analyses each
line of a file. Both read operator-named input through :mod:`cli._input`, which
is the one place that input is validated and the one place the model context is
built.

Security consideration: everything these modules read is untrusted. Files are
bounded, must be regular and must be UTF-8; text echoed to the terminal is
escaped at the print.
"""
