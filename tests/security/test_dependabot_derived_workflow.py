# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The Dependabot derived-artifact repair workflow keeps its write where it belongs.

``.github/workflows/dependabot-derived.yml`` commits to Dependabot branches, so
it is the one workflow here that *writes code* on a pull request. Its safety is
a handful of structural properties, and each is asserted here rather than left
to the header comment that describes it:

* **Trigger.** ``pull_request`` only — never ``pull_request_target`` or
  ``workflow_run``, which run with base-repository credentials. And no
  workflow-level ``concurrency``: the App's own commit starts a run whose jobs
  all skip, and a group claimed at run creation would let that run cancel the
  one that committed.
* **Gate.** Both jobs carry the whole Dependabot gate, compared for equality:
  author, actor and triggering actor are all ``dependabot[bot]`` (the triple
  check ``dependabot-automerge.yml`` measured on #189) and the head repository
  is this one. ``regenerate`` additionally requires a ``dependabot/uv/`` or
  ``dependabot/npm_and_yarn/`` head branch.
* **Split.** ``regenerate`` — the job that runs network-facing tooling — holds
  no write credential: ``contents: read``, no ``secrets.`` reference, no App
  token. ``commit`` — the job that holds the write — runs only first-party
  actions, so the write credential is only ever handed to GitHub's own code.
  The token is *job*-scoped, which is why this is a job boundary and not a step
  ordering (the same reasoning as ``test_scorecard_boundary.py``).
* **The write is narrow.** Exactly one ``actions/create-github-app-token`` step
  in the whole tree, in ``commit``, asking for ``permission-contents: write``
  and nothing else, for this repository only; minted *after* validation; its
  token read by the final step alone, which commits through
  ``createCommitOnBranch`` with ``expectedHeadOid`` (refused if the branch
  moved).
* **The validator is main's.** ``commit`` checks out the PR's **base** commit
  and runs that copy of ``scripts/check_locks.py``; it never runs code from the
  PR it is about to write to.
* **The path allow-lists agree with the code.** Both jobs' derived-file lists
  equal ``scripts/refresh_derived.DERIVED``, and the manifest list is exactly
  the four files Dependabot edits.
* **CI reads a lock's syntax before it installs from it.** ``ci.yml``'s
  static-analysis job runs ``check_locks.py --syntax-only`` ahead of its first
  ``pip install --require-hashes``, so an option line in a committed lock —
  from this workflow or anyone else — is refused before pip reads it.

GITHUB_TOKEN write grants are pinned by ``test_workflow_permissions.py``; an
App installation token is invisible to that test, which is why the App token's
scope is pinned here instead.

What this does not hold: whether the App the owner creates is itself scoped to
this repository with ``Contents: write`` only (a setting, not a file), and
whether GitHub honours ``permission-contents`` (the action's documented input).
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.refresh_derived import DERIVED

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO / ".github" / "workflows"
_FILE = _WORKFLOWS / "dependabot-derived.yml"

_FIRST_PARTY_OWNERS = frozenset({"actions", "github", "dependabot"})
_APP_ACTION = "actions/create-github-app-token@"
_MANIFESTS = {"pyproject.toml", "uv.lock", "package.json", "package-lock.json"}

_GATE = (
    "github.event.pull_request.user.login == 'dependabot[bot]' && "
    "github.actor == 'dependabot[bot]' && "
    "github.triggering_actor == 'dependabot[bot]' && "
    "github.event.pull_request.head.repo.full_name == github.repository"
)
#: The whole ``if:`` of each job, whitespace-normalised and compared for equality.
EXPECTED_IF = {
    "regenerate": _GATE
    + " && (startsWith(github.event.pull_request.head.ref, 'dependabot/uv/') || "
    "startsWith(github.event.pull_request.head.ref, 'dependabot/npm_and_yarn/'))",
    "commit": "needs.regenerate.outputs.changed == 'true' && " + _GATE,
}


def _load(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _norm(text: Any) -> str:
    return " ".join(str(text).split())


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return list(job.get("steps") or [])


def _owner(uses: str) -> str:
    return uses.split("/", 1)[0].lower()


def _run(step: dict[str, Any]) -> str:
    return str(step.get("run", ""))


def _ansi_c_list(script: str, var: str) -> list[str]:
    """``var=$'a\\nb'`` in a bash script -> ``["a", "b"]``."""
    match = re.search(rf"{var}=\$'([^']*)'", script)
    return match.group(1).split("\\n") if match else []


def _bash_array(script: str, var: str) -> list[str]:
    """``var=(a b\\n c)`` in a bash script -> ``["a", "b", "c"]``."""
    match = re.search(rf"{var}=\(([^)]*)\)", script)
    return match.group(1).split() if match else []


def boundary_violations(workflow: dict[Any, Any]) -> list[str]:
    """Every way ``workflow`` departs from the properties in the module docstring."""
    problems: list[str] = []
    # PyYAML reads the bare key `on` as the boolean True.
    triggers = workflow.get("on", workflow.get(True))
    if not (isinstance(triggers, dict) and set(triggers) == {"pull_request"}):
        problems.append(f"trigger must be pull_request only, got {triggers!r}")

    if "concurrency" in workflow:
        problems.append(
            "no workflow-level concurrency: the App's own commit starts a run whose jobs"
            " all skip, and a run-level group would let it cancel the run that committed"
        )

    top = workflow.get("permissions")
    if top != {"contents": "read"}:
        problems.append(f"workflow-level permissions must be contents: read, got {top!r}")

    jobs = workflow.get("jobs") or {}
    if set(jobs) != {"regenerate", "commit"}:
        return [*problems, f"jobs must be exactly regenerate and commit, got {sorted(jobs)}"]
    regenerate, commit = jobs["regenerate"], jobs["commit"]

    for name, job in (("regenerate", regenerate), ("commit", commit)):
        if _norm(job.get("if", "")) != _norm(EXPECTED_IF[name]):
            problems.append(f"{name}: the Dependabot gate changed: {_norm(job.get('if', ''))!r}")
        if job.get("permissions") != {"contents": "read"}:
            problems.append(f"{name}: GITHUB_TOKEN must stay contents: read")
    if commit.get("needs") != "regenerate":
        problems.append("commit must need regenerate")

    # --- regenerate: no write credential of any kind -------------------------
    regen_text = json.dumps(regenerate)
    if "secrets." in regen_text:
        problems.append("regenerate references a secret")
    if _APP_ACTION in regen_text:
        problems.append("regenerate mints an App token")

    # --- commit: first-party actions only; one narrow App token, late -------
    steps = _steps(commit)
    for index, step in enumerate(steps):
        uses = str(step.get("uses", ""))
        if uses and _owner(uses) not in _FIRST_PARTY_OWNERS:
            problems.append(f"commit/{index}: runs a third-party action {uses}")
    app_steps = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith(_APP_ACTION)]
    if len(app_steps) != 1:
        problems.append(f"commit must mint exactly one App token, found {len(app_steps)}")
        return problems
    app_index = app_steps[0]
    app = steps[app_index]
    inputs = app.get("with") or {}
    if set(inputs) != {"client-id", "private-key", "repositories", "permission-contents"}:
        problems.append(f"App token inputs changed: {sorted(inputs)}")
    if inputs.get("permission-contents") != "write":
        problems.append("App token must ask for permission-contents: write")
    if _norm(inputs.get("repositories", "")) != "${{ github.event.repository.name }}":
        problems.append("App token must be scoped to this repository")
    token_ref = f"steps.{app.get('id')}.outputs.token"
    readers = [i for i, s in enumerate(steps) if token_ref in json.dumps(s)]
    if app.get("id") is None or readers != [len(steps) - 1]:
        problems.append(f"the App token must be read by the final step only, read by {readers}")
    final = _run(steps[-1])
    if "createCommitOnBranch" not in final or "expectedHeadOid" not in final:
        problems.append("the final step must commit via createCommitOnBranch with expectedHeadOid")

    validator = [
        i for i, s in enumerate(steps) if ".derived-base/scripts/check_locks.py" in _run(s)
    ]
    if not validator or validator[0] > app_index:
        problems.append("main's check_locks.py must run, and before the App token is minted")
    # An invocation, not a mention: the error text and the commit body name
    # scripts/refresh_derived.py for the reader, which runs nothing.
    invokes_pr_script = re.compile(r"(?:\bpython3?\s+(?:-\S+\s+)*|(?:^|\s)\./)scripts/", re.M)
    if any(invokes_pr_script.search(_run(s)) for s in steps):
        problems.append("commit runs a script from the PR checkout")
    base = [
        s
        for s in steps
        if str(s.get("uses", "")).startswith("actions/checkout@")
        and (s.get("with") or {}).get("path") == ".derived-base"
    ]
    if len(base) != 1 or _norm(base[0]["with"].get("ref")) != (
        "${{ github.event.pull_request.base.sha }}"
    ):
        problems.append("the validator must come from a checkout of the PR's base commit")

    # --- path allow-lists agree with the code --------------------------------
    regen_scripts = "\n".join(_run(s) for s in _steps(regenerate))
    commit_scripts = "\n".join(_run(s) for s in steps)
    if set(_ansi_c_list(regen_scripts, "allowed")) != _MANIFESTS:
        problems.append("regenerate's manifest allow-list changed")
    if tuple(_bash_array(regen_scripts, "derived")) != DERIVED:
        problems.append("regenerate's derived-file list differs from refresh_derived.DERIVED")
    if tuple(_ansi_c_list(commit_scripts, "allowed")) != DERIVED:
        problems.append("commit's path allow-list differs from refresh_derived.DERIVED")
    return problems


def _shipped() -> dict[Any, Any]:
    return _load(_FILE)


@pytest.mark.security
def test_the_shipped_workflow_holds_its_boundary() -> None:
    assert boundary_violations(_shipped()) == []


@pytest.mark.security
def test_only_this_job_mints_an_app_token_or_reads_the_repair_secrets() -> None:
    minting: list[str] = []
    reading: list[str] = []
    for path in sorted(_WORKFLOWS.iterdir()):
        if path.suffix.lower() not in (".yml", ".yaml"):
            continue
        for job_name, job in (_load(path).get("jobs") or {}).items():
            text = json.dumps(job)
            if _APP_ACTION in text or "create-github-app-token" in text:
                minting.append(f"{path.name}/{job_name}")
            if "DERIVED_REPAIR_APP_" in text:
                reading.append(f"{path.name}/{job_name}")
    assert minting == ["dependabot-derived.yml/commit"]
    assert reading == ["dependabot-derived.yml/commit"]


def _plant(mutate: Any) -> list[str]:
    workflow = copy.deepcopy(_shipped())
    mutate(workflow)
    return boundary_violations(workflow)


def _commit_steps(w: dict[Any, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = w["jobs"]["commit"]["steps"]
    return steps


def _app(w: dict[Any, Any]) -> dict[str, Any]:
    return next(s for s in _commit_steps(w) if str(s.get("uses", "")).startswith(_APP_ACTION))


def _set_trigger(w: dict[Any, Any]) -> None:
    w[True] = {"pull_request_target": {}}


def _move_token_to_regenerate(w: dict[Any, Any]) -> None:
    w["jobs"]["regenerate"]["steps"].insert(0, copy.deepcopy(_app(w)))


def _drop_actor_check(w: dict[Any, Any]) -> None:
    w["jobs"]["commit"]["if"] = w["jobs"]["commit"]["if"].replace(
        "github.actor == 'dependabot[bot]' &&", ""
    )


def _widen_token(w: dict[Any, Any]) -> None:
    _app(w)["with"]["permission-pull-requests"] = "write"


def _vendor_action(w: dict[Any, Any]) -> None:
    _commit_steps(w).insert(0, {"uses": "evilcorp/helper@" + "0" * 40})


def _validator_from_pr(w: dict[Any, Any]) -> None:
    for step in _commit_steps(w):
        if "run" in step:
            step["run"] = step["run"].replace(".derived-base/scripts/", "scripts/")


def _token_read_early(w: dict[Any, Any]) -> None:
    _commit_steps(w).insert(-1, {"run": "true", "env": {"T": "${{ steps.app.outputs.token }}"}})


def _write_grant(w: dict[Any, Any]) -> None:
    w["jobs"]["regenerate"]["permissions"] = {"contents": "write"}


def _widen_paths(w: dict[Any, Any]) -> None:
    for step in _commit_steps(w):
        if "run" in step and "allowed=$'" in step["run"]:
            step["run"] = step["run"].replace("allowed=$'", "allowed=$'scripts/evil.py\\n", 1)


def _no_expected_head(w: dict[Any, Any]) -> None:
    _commit_steps(w)[-1]["run"] = _commit_steps(w)[-1]["run"].replace("expectedHeadOid", "x")


def _workflow_level_concurrency(w: dict[Any, Any]) -> None:
    w["concurrency"] = {"group": "dependabot-derived-x", "cancel-in-progress": True}


def _secret_in_regenerate(w: dict[Any, Any]) -> None:
    w["jobs"]["regenerate"]["steps"][0].setdefault("env", {})["K"] = "${{ secrets.X }}"


@pytest.mark.security
@pytest.mark.parametrize(
    "mutate",
    [
        _set_trigger,
        _move_token_to_regenerate,
        _drop_actor_check,
        _widen_token,
        _vendor_action,
        _validator_from_pr,
        _token_read_early,
        _write_grant,
        _widen_paths,
        _no_expected_head,
        _secret_in_regenerate,
        _workflow_level_concurrency,
    ],
    ids=lambda f: f.__name__.lstrip("_"),
)
def test_each_planted_weakening_is_caught(mutate: Any) -> None:
    assert _plant(mutate), f"{mutate.__name__} was not caught"


def ci_install_order_violations(ci: dict[Any, Any]) -> list[str]:
    """``static-analysis`` must check lock syntax before its first hashed install."""
    steps = _steps((ci.get("jobs") or {}).get("static-analysis") or {})
    runs = [_run(s) for s in steps]
    check = [i for i, r in enumerate(runs) if "scripts/check_locks.py --syntax-only" in r]
    install = [i for i, r in enumerate(runs) if "pip install --require-hashes" in r]
    if not install:
        return ["static-analysis no longer installs from a hashed lock; re-read this rule"]
    if not check or check[0] > install[0]:
        return ["check_locks.py --syntax-only must run before the first hashed install"]
    return []


@pytest.mark.security
def test_ci_checks_lock_syntax_before_installing_from_it() -> None:
    ci = _load(_WORKFLOWS / "ci.yml")
    assert ci_install_order_violations(ci) == []
    moved = copy.deepcopy(ci)
    steps = moved["jobs"]["static-analysis"]["steps"]
    index = next(i for i, s in enumerate(steps) if "--syntax-only" in _run(s))
    steps.append(steps.pop(index))  # the check moved after the install
    assert ci_install_order_violations(moved)
    removed = copy.deepcopy(ci)
    removed["jobs"]["static-analysis"]["steps"] = [
        s for s in removed["jobs"]["static-analysis"]["steps"] if "--syntax-only" not in _run(s)
    ]
    assert ci_install_order_violations(removed)
