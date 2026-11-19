# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Workflow triggers: no untrusted-code trigger, no shell interpolation, gated ``workflow_run``.

A workflow is privileged code that runs on every push or pull request, so the
OpenSSF Scorecard *Dangerous-Workflow* criteria are asserted here against every
file under ``.github/workflows/`` — ``*.yml`` **and** ``*.yaml``, since GitHub
loads both and a pin that reads one extension is evaded by the other (review
measured exactly that: one ``.yaml`` file violating every property below left
this suite green). The extension is matched case-insensitively, so a ``.YML``
file is read too; whether GitHub loads one was not measured, and reading it is
the fail-closed direction.

* **No ``pull_request_target``.** It runs with the base repository's secrets
  against a pull request from anywhere; nothing in this repository needs it.
* **No ``${{ }}`` expression inside a ``run:`` block.** An event field
  (``github.event.*``, ``inputs.*``, ``head_ref``) interpolated into a shell
  script is script injection. Every event-derived value this repository hands
  to a shell goes through ``env:`` instead, so the shell sees a variable and
  never the expression. The match spans lines, because an expression split
  across a newline is still one expression, and a ``run:`` that is not a
  string (``!!binary``) fails rather than going unread. A ``with:`` input
  that executes its value (``actions/github-script``'s ``script``) is not
  read here — a stated limit of this pin, not a claim about it.
* **``workflow_run`` is gated on the triggering run, not on its colour.** The
  trigger's ``branches: [main]`` filter applies to the triggering run's *head*
  branch, so a ``pull_request`` CI run from a fork whose head branch is named
  ``main`` (the default name for a fork) satisfies it as well. Every entry job
  of a ``workflow_run`` workflow must carry, as its **whole** ``if:``, the
  condition :data:`WORKFLOW_RUN_GATES` records for it — an equality, not a
  substring search. Review measured that the four conditions joined with
  ``||`` plus ``|| true``, and the four negated as one block, each contained
  every required substring and each passed the earlier check. A dependant job
  (``needs``) inherits the gate only while its ``if:`` calls no status
  function: ``always()``, ``!cancelled()`` and ``!failure()`` run it when the
  gated job was *skipped*, so a dependant that names one must carry the gate
  itself. The function names are matched case-insensitively: review measured
  ``Always()``, ``ALWAYS()``, ``${{ !CANCELLED() }}`` and ``${{ !Failure() }}``
  passing a case-sensitive match, and cited the runner's case-insensitive
  function lookup (not measured here; the pin refuses them regardless).
* **A ``workflow_run`` workflow never cancels at the workflow level.** A
  workflow-level ``concurrency`` group is claimed when the *run* is created,
  before any job ``if:`` is evaluated, so a run whose only job is then skipped
  still cancels the in-progress one. Measured by review from this repository's
  Actions history: four Pages deploys waiting for approval were cancelled by
  runs whose only job was ``skipped``, the cancellation landing one second
  before the canceller's job was evaluated. The gate above closes the enqueue
  half of that hole; this requires any ``cancel-in-progress`` group of a
  ``workflow_run`` workflow to sit on the gated job, relying on a job skipped
  by its ``if:`` never entering its job-level group — behaviour the move
  depends on and that was not measured here. ``cancel-in-progress: false`` at
  the workflow level is tolerated (``release-on-merge.yml``): it cannot cancel
  a running job, though GitHub keeps one *pending* run per group, so an
  unprivileged wake can still displace a legitimate run that has not started
  — a narrower residual, recorded here rather than closed.
* **No other workflow can claim a gated job's group.** Groups are
  repository-wide, so the rule above was evaded from a *different* file:
  review measured a new ``on: issues`` workflow, a new ``on: pull_request``
  one, and a one-line rename of ``ci.yml``'s group, each claiming ``pages``
  with ``cancel-in-progress: true`` and each leaving this suite green. Every
  declaration in every workflow, at either level, must equal
  :data:`CONCURRENCY_GROUPS`, and no group but a gated job's own may be able
  to *evaluate* to that job's group: compared case-insensitively (how GitHub
  treats case in a group name was not measured), a group containing ``${{``
  counting as able to spell anything that starts with its literal prefix.
  Both read the YAML node tree, so ``cancel-in-progress`` must be the plain
  scalar ``true`` or ``false``; PyYAML reads ``off`` and ``no`` as False and
  GitHub's parser need not.

  **What this does not reach.** It is a merge gate over the files in this
  tree. A ``pull_request`` run executes the pull request's own workflow files
  (documented; not measured here), so a pull request that adds a ``pages``
  claim runs it before this suite or a reviewer sees it, and whether a fork's
  run shares this repository's group namespace was not measured. The
  compensating control is the repository setting that requires approval
  before outside collaborators' workflows run; it lives in the repository's
  settings, nothing in this tree can check it, and keeping it on is the
  owner's decision. ``release.yml``'s group can spell ``release-on-merge``
  (a tag named ``on-merge``, which takes write access to create); only gated
  jobs' groups are checked for that, so this pair is held by the allow-list
  alone, and both sides are ``cancel-in-progress: false``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOWS = sorted(
    path
    for path in (_REPO / ".github" / "workflows").iterdir()
    if path.suffix.lower() in (".yml", ".yaml")
)

#: A GitHub Actions expression, possibly spanning lines. Inside ``run:`` it is
#: expanded *before* the shell starts, so a value containing ``"; curl ...``
#: becomes code.
_EXPRESSION = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)

#: A status function in a dependant's ``if:`` replaces the implicit
#: ``success()`` that otherwise skips it when a needed job was skipped.
_STATUS_FUNCTION = re.compile(r"\b(?:always|cancelled|failure|success)\s*\(", re.IGNORECASE)

#: Not a legal job id (letters, digits, ``-`` and ``_``), so never one's name.
_WORKFLOW_LEVEL = "(workflow)"
_STR, _BOOL = "tag:yaml.org,2002:str", "tag:yaml.org,2002:bool"

#: Every ``concurrency`` declaration in every workflow, at either level, as
#: ``(file, job or _WORKFLOW_LEVEL) -> (group, cancel-in-progress)``. Groups
#: are repository-wide, so a claim from any file reaches a run of any other;
#: a new or changed claim is a deliberate edit that fails here first.
CONCURRENCY_GROUPS: dict[tuple[str, str], tuple[str, bool]] = {
    ("ci.yml", _WORKFLOW_LEVEL): ("ci-${{ github.ref }}", True),
    # A newer Dependabot push supersedes an older regeneration of the same PR.
    # On the gated job, NOT the workflow: the repair App's own commit fires a
    # run whose jobs all skip, and a workflow-level group would let that run
    # cancel the one that just committed (the Pages hazard above). Its literal
    # prefix cannot spell a gated job's group (`pages`).
    ("dependabot-derived.yml", "regenerate"): (
        "dependabot-derived-${{ github.event.pull_request.number }}",
        True,
    ),
    ("pages.yml", "deploy"): ("pages", True),
    ("penthera.yml", _WORKFLOW_LEVEL): ("penthera-${{ github.ref }}", True),
    ("release-on-merge.yml", _WORKFLOW_LEVEL): ("release-on-merge", False),
    ("release.yml", _WORKFLOW_LEVEL): (
        "release-${{ github.event.release.tag_name || inputs.tag }}",
        False,
    ),
    ("runner-canary.yml", _WORKFLOW_LEVEL): ("runner-canary-${{ github.ref }}", True),
    ("scorecard.yml", _WORKFLOW_LEVEL): ("scorecard-${{ github.ref }}", True),
}

_PUSH_TO_MAIN = (
    "github.event.workflow_run.conclusion == 'success' && "
    "github.event.workflow_run.event == 'push' && "
    "github.event.workflow_run.head_branch == 'main' && "
    "github.event.workflow_run.head_repository.full_name == github.repository"
)

#: The whole ``if:`` of every entry job of every ``workflow_run`` workflow,
#: whitespace-normalised and compared for equality. A new ``workflow_run``
#: workflow, or a changed gate, is a deliberate edit that fails here first.
WORKFLOW_RUN_GATES: dict[tuple[str, str], str] = {
    ("release-on-merge.yml", "detect"): _PUSH_TO_MAIN,
    ("pages.yml", "deploy"): (
        "(github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main') || "
        f"(github.event_name == 'workflow_run' && {_PUSH_TO_MAIN})"
    ),
}


def _load(path: Path) -> dict[Any, Any]:
    # ``dict[Any, Any]``: PyYAML's YAML 1.1 loader reads the key ``on`` as the
    # boolean True, so the top-level mapping is not keyed by str alone.
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path.name} must parse to a mapping"
    return data


def _triggers(workflow: dict[Any, Any]) -> dict[str, Any]:
    # A bare ``on`` and a quoted ``"on"`` are one key to GitHub and two here.
    assert not (True in workflow and "on" in workflow), "a workflow declares `on` twice"
    on = workflow.get(True, workflow.get("on"))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return dict.fromkeys(on)
    assert isinstance(on, dict), "a workflow must declare its triggers"
    return on


def _canonical(condition: object) -> str:
    return " ".join(str(condition).split())


def _entries(node: object, where: str) -> dict[str, Any]:
    """A mapping node's entries by key; a duplicate, merge (``<<``) or non-scalar key fails."""
    assert isinstance(node, yaml.MappingNode), f"{where} must be a mapping"
    entries: dict[str, Any] = {}
    for key, value in node.value:
        assert isinstance(key, yaml.ScalarNode) and key.tag in (_STR, _BOOL), (
            f"{where}: a merged or non-scalar key"
        )
        assert key.value not in entries, f"{where}: {key.value!r} appears twice"
        entries[key.value] = value
    return entries


def _concurrency(path: Path) -> dict[tuple[str, str], tuple[str, bool]]:
    """Every ``concurrency`` declaration in one workflow, from the YAML node tree."""
    root = _entries(yaml.compose(path.read_text(encoding="utf-8")), path.name)
    levels = [(_WORKFLOW_LEVEL, root.get("concurrency"))] + [
        (job, _entries(node, f"{path.name}/{job}").get("concurrency"))
        for job, node in _entries(root.get("jobs"), f"{path.name} jobs").items()
    ]
    found: dict[tuple[str, str], tuple[str, bool]] = {}
    for where, node in levels:
        if node is None:
            continue
        entries = _entries(node, f"{path.name}/{where} concurrency")
        group, cancel = entries.get("group"), entries.get("cancel-in-progress")
        assert (
            set(entries) == {"group", "cancel-in-progress"}
            and isinstance(group, yaml.ScalarNode)
            and group.tag == _STR
            and isinstance(cancel, yaml.ScalarNode)
            and cancel.tag == _BOOL
            and cancel.value in ("true", "false")
        ), f"{path.name}/{where}: concurrency must be a string group and a plain true/false"
        assert (path.name, where) not in found, f"{path.name}: {where!r} declared twice"
        found[(path.name, where)] = (group.value, cancel.value == "true")
    return found


def _ungated_jobs(name: str, workflow: dict[Any, Any]) -> list[str]:
    """Each job of a ``workflow_run`` workflow that can run without its recorded gate."""
    found = []
    for job_name, job in workflow["jobs"].items():
        condition = _canonical(job.get("if", ""))
        gate = WORKFLOW_RUN_GATES.get((name, job_name))
        if gate is not None:
            if condition != gate:
                found.append(f"entry job {job_name!r} carries {condition!r}, not the recorded gate")
        elif not job.get("needs"):
            found.append(f"entry job {job_name!r} has no gate recorded in WORKFLOW_RUN_GATES")
        elif _STATUS_FUNCTION.search(condition):
            found.append(f"dependant job {job_name!r} calls a status function in its if:")
    return found


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_uses_pull_request_target(path: Path) -> None:
    assert "pull_request_target" not in _triggers(_load(path)), (
        f"{path.name} uses pull_request_target, which runs with this repository's "
        "secrets against code from any fork"
    )


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_no_expression_is_interpolated_into_a_run_block(path: Path) -> None:
    offenders = [
        f"{job_name}/{step.get('name') or step.get('id') or index}: {match}"
        for job_name, job in _load(path)["jobs"].items()
        for index, step in enumerate(job.get("steps") or [])
        for match in _EXPRESSION.findall(str(step["run"]) if "run" in step else "")
    ]
    offenders += [
        f"{job_name}/{index}: run is a {type(step['run']).__name__}, not a string"
        for job_name, job in _load(path)["jobs"].items()
        for index, step in enumerate(job.get("steps") or [])
        if "run" in step and not isinstance(step["run"], str)
    ]
    assert not offenders, (
        f"{path.name} expands an expression inside a shell script (script injection); "
        f"route the value through env: instead — {offenders}"
    )


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_workflow_run_jobs_gate_on_a_push_to_main_from_this_repository(path: Path) -> None:
    workflow = _load(path)
    triggers = _triggers(workflow)
    if "workflow_run" not in triggers:
        pytest.skip("not a workflow_run workflow")
    assert triggers["workflow_run"].get("branches") == ["main"], (
        f"{path.name}: workflow_run must filter on the triggering run's head branch"
    )
    ungated = _ungated_jobs(path.name, workflow)
    assert not ungated, (
        f"{path.name}: an entry job must carry exactly its recorded gate as its whole if:, and "
        "a dependant that calls a status function runs when its gated predecessor was skipped "
        f"— {ungated}"
    )


@pytest.mark.security
@pytest.mark.parametrize(
    "condition",
    ["always()", "Always()", "ALWAYS ()", "${{ !CANCELLED() }}", "${{ !Failure() }}", "SuCcEsS()"],
)
def test_a_dependants_status_function_is_caught_in_any_case(condition: str) -> None:
    # The entry job carries its recorded gate, so the dependant branch is the
    # one reached: review found the earlier harness failing on the entry job
    # first and never exercising this check.
    workflow = {
        "jobs": {
            "detect": {"if": _PUSH_TO_MAIN},
            "ungated": {"needs": "detect", "if": condition},
            "inherits": {"needs": "detect", "if": "needs.detect.result == 'skipped'"},
        }
    }
    assert _ungated_jobs("release-on-merge.yml", workflow) == [
        "dependant job 'ungated' calls a status function in its if:"
    ]


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_workflow_run_workflows_never_cancel_at_the_workflow_level(path: Path) -> None:
    if "workflow_run" not in _triggers(_load(path)):
        pytest.skip("not a workflow_run workflow")
    declared = _concurrency(path).get((path.name, _WORKFLOW_LEVEL))
    assert declared is None or declared[1] is False, (
        f"{path.name}: a workflow-level concurrency group is claimed when the run is created, "
        "before any job gate is evaluated, so a run whose job is then skipped still cancels a "
        "deploy waiting for approval; put the cancel-in-progress group on the gated job"
    )


@pytest.mark.security
def test_every_concurrency_group_is_on_the_allow_list() -> None:
    found: dict[tuple[str, str], tuple[str, bool]] = {}
    for path in _WORKFLOWS:
        found.update(_concurrency(path))
    assert found == CONCURRENCY_GROUPS, (
        "concurrency groups drifted from the allow-list — "
        f"unexpected: { {k: v for k, v in found.items() if CONCURRENCY_GROUPS.get(k) != v} }; "
        f"missing: { {k: v for k, v in CONCURRENCY_GROUPS.items() if found.get(k) != v} }"
    )


@pytest.mark.security
def test_no_other_group_can_evaluate_to_a_gated_jobs_group() -> None:
    declared: dict[tuple[str, str], tuple[str, bool]] = {}
    for path in _WORKFLOWS:
        declared.update(_concurrency(path))
    clashes = []
    for gated in WORKFLOW_RUN_GATES.keys() & declared.keys():
        name = declared[gated][0].casefold()
        assert "${{" not in name, f"{gated}: a gated job's group must be a literal"
        for other, (group, _) in declared.items():
            prefix, expression, _rest = group.casefold().partition("${{")
            if other != gated and (name.startswith(prefix) if expression else name == prefix):
                clashes.append(f"{other} {group!r} can evaluate to {gated}'s {name!r}")
    assert not clashes, f"a gated job's concurrency group is reachable from elsewhere: {clashes}"
