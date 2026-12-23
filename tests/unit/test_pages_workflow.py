# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The Pages deploy retries once on the artifact-listing race, and still fails closed.

``pages.yml`` builds, uploads and deploys in one approval-gated job (its header
says why it cannot be split). That puts ``actions/deploy-pages`` a fraction of a
second after ``actions/upload-pages-artifact`` has finalized, and the run's
artifact list is eventually consistent. Measured from this repository's job
logs, 2026-11-22 to 2026-11-24: 5 of 12 deploys failed with ``Found 0
artifact(s)`` 0.27 to 0.50 s after the upload logged ``successfully
finalized``, while a passing run read the list at 0.45 s.

The fix is one retry after a bounded wait, which needs ``continue-on-error`` on
the first attempt. That key is the hazard this file exists for: on the wrong
step, or with the retry able to swallow its own failure, a deploy that never
happened reports green. So the shape is pinned here, and the rule is a function
driven against planted workflows as well as the shipped one, because a guard
that only ever sees a passing file proves nothing by passing.

The artifact is also named per run attempt, and that is pinned too. A re-run
uploads beside the previous attempt's artifact, which lives for a day, and
deploy-pages refuses a run holding two of the name it reads — measured on
2026-11-22, when a re-run failed with ``Multiple artifacts named
"github-pages" ... Artifact count is 2``. The upload and both deploy steps must
name the same per-attempt artifact, or the retry reads one the upload never
wrote.

What this does not hold, stated so it is not read in: it reads the workflow, it
does not run GitHub. That an ``if:`` with no status function is skipped after a
cancellation, and that a failed step under ``continue-on-error`` leaves the job
successful, are GitHub's documented semantics and are not measured here.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOW = _REPO / ".github" / "workflows" / "pages.yml"

_DEPLOY_ACTION = "actions/deploy-pages@"
_UPLOAD_ACTION = "actions/upload-pages-artifact@"
#: The whole ``if:`` of both retry steps. Exact, so a status function such as
#: ``always()`` — which would let a cancelled, superseded run retry — fails.
RETRY_GATE = "steps.deployment.outcome == 'failure'"
#: The environment URL must come from whichever attempt succeeded.
ENVIRONMENT_URL = (
    "${{ steps.deployment.outputs.page_url || steps.deployment_retry.outputs.page_url }}"
)
#: The one artifact name the upload writes and both deploy attempts read.
ARTIFACT_NAME = "github-pages-${{ github.run_attempt }}"
_SLEEP = re.compile(r"^sleep ([1-9][0-9]*)$")
#: The job holds the ``pages`` concurrency group and an approved environment for
#: its whole length, so the wait before the retry stays short and bounded.
MAX_WAIT_SECONDS = 60

Job = dict[str, Any]


def _norm(value: object) -> str:
    return " ".join(str(value).split())


def _shipped_job() -> Job:
    data = yaml.safe_load(_WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict), "pages.yml must parse to a mapping"
    job = data["jobs"]["deploy"]
    assert isinstance(job, dict), "pages.yml must define a `deploy` job"
    return job


def retry_violations(job: Job) -> list[str]:
    """Every way ``job`` departs from a fail-closed deploy with exactly one retry.

    Args:
        job: The parsed ``deploy`` job mapping from ``pages.yml``.

    Returns:
        A list of human-readable problems; empty means the shape is sound.
    """
    problems: list[str] = []
    steps: list[dict[str, Any]] = [s for s in job.get("steps") or [] if isinstance(s, dict)]

    if "continue-on-error" in job:
        problems.append("the job carries continue-on-error, so a failed deploy cannot fail it")

    ids = [step.get("id") for step in steps]
    if ids.count("deployment") != 1:
        return [*problems, "expected exactly one step with id `deployment`"]
    first_index = ids.index("deployment")
    first = steps[first_index]

    if first.get("continue-on-error") is not True:
        problems.append("the first attempt lacks `continue-on-error: true`, so the retry is dead")
    swallowing = [
        str(step.get("id") or step.get("name") or index)
        for index, step in enumerate(steps)
        if step is not first and step.get("continue-on-error") not in (None, False)
    ]
    if swallowing:
        problems.append(f"only the first attempt may continue on error, not {swallowing}")

    deploys = [s for s in steps if str(s.get("uses", "")).startswith(_DEPLOY_ACTION)]
    if len(deploys) != 2:
        problems.append(
            f"expected two deploy-pages steps (attempt + one retry), found {len(deploys)}"
        )

    uploads = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith(_UPLOAD_ACTION)]
    if not uploads or max(uploads) > first_index:
        problems.append("the Pages artifact must be uploaded before the first deploy attempt")
    if len(uploads) != 1:
        problems.append(f"expected exactly one Pages artifact upload, found {len(uploads)}")

    def _with(step: dict[str, Any], key: str) -> str:
        inputs = step.get("with")
        return _norm(inputs.get(key, "")) if isinstance(inputs, dict) else ""

    named = [_with(steps[i], "name") for i in uploads]
    if named != [ARTIFACT_NAME]:
        problems.append(f"the upload must name its artifact `{ARTIFACT_NAME}`, not {named}")
    read = [_with(s, "artifact_name") for s in deploys]
    if any(name != ARTIFACT_NAME for name in read):
        problems.append(f"every deploy attempt must read `{ARTIFACT_NAME}`, not {read}")

    tail = steps[first_index + 1 :]
    if len(tail) != 2:
        return [
            *problems,
            f"expected a wait and a retry after the first attempt, found {len(tail)}",
        ]
    wait, retry = tail

    for label, step in (("wait", wait), ("retry", retry)):
        if _norm(step.get("if", "")) != RETRY_GATE:
            problems.append(f"the {label} step's if: must be exactly `{RETRY_GATE}`")

    match = _SLEEP.match(str(wait.get("run", "")).strip())
    if "uses" in wait or match is None:
        problems.append("the step before the retry must be a plain `sleep <seconds>`")
    elif int(match.group(1)) > MAX_WAIT_SECONDS:
        problems.append(f"the wait exceeds {MAX_WAIT_SECONDS} s")

    if retry.get("id") != "deployment_retry":
        problems.append("the retry must have id `deployment_retry` (the environment URL reads it)")
    if retry.get("uses") != first.get("uses"):
        problems.append("the retry must run the same pinned deploy-pages SHA as the first attempt")
    if retry.get("with") != first.get("with"):
        problems.append("the retry must pass the same inputs as the first attempt")

    environment = job.get("environment")
    url = environment.get("url") if isinstance(environment, dict) else None
    if _norm(url) != ENVIRONMENT_URL:
        problems.append("the environment URL must fall through to the retry's page_url")

    return problems


@pytest.mark.unit
def test_the_shipped_deploy_job_retries_once_and_fails_closed() -> None:
    assert retry_violations(_shipped_job()) == []


def _step(job: Job, step_id: str) -> dict[str, Any]:
    step: dict[str, Any] = next(s for s in job["steps"] if s.get("id") == step_id)
    return step


def _index(job: Job, step_id: str) -> int:
    return next(i for i, s in enumerate(job["steps"]) if s.get("id") == step_id)


def _wait(job: Job) -> dict[str, Any]:
    step: dict[str, Any] = job["steps"][_index(job, "deployment") + 1]
    return step


def _upload(job: Job) -> dict[str, Any]:
    step: dict[str, Any] = next(
        s for s in job["steps"] if str(s.get("uses", "")).startswith(_UPLOAD_ACTION)
    )
    return step


def _move_upload_last(job: Job) -> None:
    upload = _upload(job)
    job["steps"].remove(upload)
    job["steps"].append(upload)


def _deploy_steps(job: Job) -> list[dict[str, Any]]:
    return [s for s in job["steps"] if str(s.get("uses", "")).startswith(_DEPLOY_ACTION)]


def _name_everything(name: str) -> Callable[[Job], None]:
    """Consistent across all three steps, so only the per-attempt rule can catch it."""

    def mutate(job: Job) -> None:
        _upload(job)["with"]["name"] = name
        for step in _deploy_steps(job):
            step["with"]["artifact_name"] = name

    return mutate


def _drop_artifact_names(job: Job) -> None:
    for step in _deploy_steps(job):
        step.pop("with")


#: Each a single plausible edit that would make the deploy fail open, dead, or
#: unbounded. Every one must be caught; that is what gives the guard teeth.
PLANTED: dict[str, Callable[[Job], None]] = {
    "retry swallows its own failure": lambda j: _step(j, "deployment_retry").update(
        {"continue-on-error": True}
    ),
    "retry swallows it via an expression": lambda j: _step(j, "deployment_retry").update(
        {"continue-on-error": "${{ true }}"}
    ),
    "job-level continue-on-error": lambda j: j.update({"continue-on-error": True}),
    "retry also runs after a cancel": lambda j: _step(j, "deployment_retry").update(
        {"if": f"always() && {RETRY_GATE}"}
    ),
    "retry runs unconditionally": lambda j: _step(j, "deployment_retry").pop("if"),
    "first attempt does not continue": lambda j: _step(j, "deployment").pop("continue-on-error"),
    "no wait before the retry": lambda j: j["steps"].remove(_wait(j)),
    "unbounded wait": lambda j: _wait(j).update({"run": "sleep 900"}),
    "wait is not a sleep": lambda j: _wait(j).update({"run": "true"}),
    "retry on another action version": lambda j: _step(j, "deployment_retry").update(
        {"uses": "actions/deploy-pages@" + "0" * 40}
    ),
    "retry with different inputs": lambda j: _step(j, "deployment_retry").update(
        {"with": {"artifact_name": "other"}}
    ),
    "a second retry": lambda j: j["steps"].append(copy.deepcopy(_step(j, "deployment_retry"))),
    "upload after the deploy": _move_upload_last,
    "url ignores the retry": lambda j: j["environment"].update(
        {"url": "${{ steps.deployment.outputs.page_url }}"}
    ),
    "artifact name shared across attempts": _name_everything("github-pages"),
    "deploys read the default name": _drop_artifact_names,
    "upload writes the default name": lambda j: _upload(j)["with"].pop("name"),
    "a second upload": lambda j: j["steps"].insert(0, copy.deepcopy(_upload(j))),
}


@pytest.mark.unit
@pytest.mark.parametrize("name", sorted(PLANTED))
def test_each_planted_regression_is_caught(name: str) -> None:
    job = copy.deepcopy(_shipped_job())
    PLANTED[name](job)
    assert retry_violations(job), f"the guard accepted a planted regression: {name}"
