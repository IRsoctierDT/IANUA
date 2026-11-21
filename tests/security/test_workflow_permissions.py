# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Workflow tokens and pins: every write grant is named, every action is a commit.

Any ``write`` scope on ``GITHUB_TOKEN`` is the blast radius of the job that
holds it, so the grants are pinned here as an allow-list rather than audited by
hand on each change. Every file under ``.github/workflows/`` is read — ``*.yml``
**and** ``*.yaml``, since GitHub loads both and review measured that one
``.yaml`` file violating every property below left this suite green. The
extension compares case-insensitively, so ``.YML`` is read too (whether GitHub
loads one was not measured). Three assertions, each the mechanical form of an
AGENTS.md §3 or §8 claim:

* **Workflow-level permissions are a mapping and are read-only.** A write at
  the workflow level reaches every job, including one added later for an
  unrelated reason. Measured before this test existed:
  ``dependabot-automerge.yml`` granted ``contents: write`` + ``pull-requests:
  write`` and ``pages.yml`` granted ``pages: write`` + ``id-token: write`` to
  their whole workflow (zizmor ``excessive-permissions``, four hits). Both now
  grant them on the one job. A bare ``permissions:`` with no value counted as
  "declared" until review tried it; a mapping is required, at either level,
  and every level in it must be exactly ``read``, ``write`` or ``none`` — a
  ``Write`` is neither counted as a write nor accepted.
* **The set of (workflow, job, scope) write grants is exactly this list.** A new
  write is a deliberate edit that fails here first, with the reason beside it.
* **Every ``uses:`` is pinned to a full commit SHA with a version comment, and
  every checkout leaves the token off disk** — except the checkouts named in
  ``PERSISTED_CHECKOUTS``, each with its reason. ``tests/security/
  test_scorecard_boundary.py`` asserts both for ``scorecard.yml``; this extends
  them to the other ten files. A tag is mutable, a commit is not, and a
  persisted credential is reachable by every later step in the job, so an
  exemption is a named decision that fails here when it appears, and fails
  again if it outlives the checkout it names.
* **No ``run:`` step makes a ``git`` network call in a job that holds no
  persisted credential.** Such a call is anonymous, and an anonymous read of
  this repository works only while it is public. Measured on 2026-11-21: the
  repository went private and ``ci.yml``'s append-only-log gate failed on every
  pull request at ``git fetch`` ("could not read Username"), with nothing in the
  diff of any of them to blame. The rule is visibility-independent by
  construction: a job either lets ``actions/checkout`` fetch what it needs (it
  authenticates, then removes the token) or holds a named persisted credential. The
  ``uses:`` values are taken from the *parsed* jobs and steps, not from a line
  regex alone: review measured that ``- {uses: actions/checkout@main, ...}``
  and ``"uses": actions/setup-python@main`` matched no line the regex looked
  for and passed. The line regex stays as a second layer, and the checkout
  check compares case-insensitively. The ref must begin with an owner-shaped
  segment (letters, digits, ``-``) and a slash, so a local ``./`` action or a
  ``docker://`` image fails here however it is suffixed: review measured
  ``docker://alpine@<40 hex>`` and ``./x@<40 hex>`` passing the earlier
  pattern; neither form is used. The whole value must match, so a trailing
  newline in the parsed value fails the pattern itself.

  What this does not hold, stated so it is not read in: a SHA is checked for
  shape, not provenance; "a checkout" means ``actions/checkout``, so a fork of
  it under another owner is not checked for ``persist-credentials``; a job's
  ``container:`` or ``services:`` image is not a ``uses:`` and is not read;
  and the version comment is looked for on any line carrying ``@<sha>``, so
  a flow-style step can take it from another such line, a comment included.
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

#: ``owner/repo[/path]@<40 hex>`` — the SHA is what runs. The owner segment
#: is letters, digits and ``-``, which ``.`` and ``docker:`` are not.
_PINNED_REF = re.compile(r"^[A-Za-z0-9-]+/[^@\s]+@[0-9a-f]{40}$")
#: ...and on the raw line the version comment Dependabot's ``actions-all``
#: group keeps in step with the SHA.
_PINNED_USES = re.compile(r"^\s*-?\s*uses:\s*\S+@[0-9a-f]{40}\s+#\s*v?\d")
_ANY_USES = re.compile(r"^\s*-?\s*uses:")
_LEVELS = frozenset({"read", "write", "none"})

#: Every write scope a job may hold, and why. Anything else fails the test.
WRITE_GRANTS: dict[tuple[str, str], dict[str, str]] = {
    ("ci.yml", "build"): {
        "id-token": "OIDC for Sigstore keyless signing of the SBOM/provenance",
        "attestations": "store the signed attestations (push to main only)",
    },
    ("release.yml", "publish-assets"): {
        "contents": "upload assets to this repository's releases",
        "id-token": "OIDC for Sigstore keyless signing",
        "attestations": "store the signed attestations",
    },
    ("release-on-merge.yml", "publish"): {
        "contents": "create the tag ref (create-only; never moved)",
        "actions": "dispatch release.yml; read the release environment's rules",
    },
    ("pages.yml", "deploy"): {
        "pages": "actions/deploy-pages creates the Pages deployment",
        "id-token": "OIDC token presented to the Pages service",
    },
    ("dependabot-automerge.yml", "automerge"): {
        "contents": "enable auto-merge; GitHub performs the squash merge",
        "pull-requests": "gh pr merge --auto sets the PR's auto-merge flag",
    },
    # Moved off ("scorecard.yml", "analysis") deliberately. A workflow token is
    # JOB-scoped, so while the upload lived in `analysis` that job's write was
    # handed to the scorecard container — a Docker action whose two token inputs
    # default to `${{ github.token }}` and whose image our SHA does not pin. The
    # grant now sits in a job that runs no third-party action, which is the only
    # way to express least privilege here; `tests/security/test_scorecard_boundary.py`
    # asserts the split in both directions.
    ("scorecard.yml", "code-scanning"): {
        "security-events": "upload the Scorecard SARIF to Code scanning",
    },
    ("penthera.yml", "deps"): {
        "pull-requests": "one PR comment with the capability diff, updated in place",
        "security-events": "upload the Penthera SARIF to Code scanning",
    },
    ("penthera.yml", "agents"): {
        "security-events": "upload the Penthera SARIF to Code scanning",
    },
}


#: Checkouts allowed to persist the job token, and why. Anything else fails, and
#: an entry whose checkout no longer persists fails too. Keyed (workflow, job).
PERSISTED_CHECKOUTS: dict[tuple[str, str], str] = {
    ("penthera.yml", "deps"): (
        "owner decision 2026-11-21: the repository went private, and the third-party "
        "action's own base fetch needs a credential. The cost is recorded in the "
        "workflow header, security/third-party-actions.json and DESIGN.md section 11."
    ),
}

#: A ``git`` subcommand that talks to a remote. Matched per non-comment line.
_GIT_NETWORK = re.compile(r"\bgit\b.*\b(fetch|pull|push|clone|ls-remote)\b")


def _is_checkout(step: dict[Any, Any]) -> bool:
    return str(step.get("uses", "")).lower().startswith("actions/checkout@")


def _persisting_checkouts(workflow: dict[Any, Any]) -> list[tuple[str, int]]:
    """(job, step index) of every checkout that does not set ``persist-credentials: false``."""
    return [
        (job_name, index)
        for job_name, job in workflow["jobs"].items()
        for index, step in enumerate(job.get("steps") or [])
        if _is_checkout(step) and (step.get("with") or {}).get("persist-credentials") is not False
    ]


def _anonymous_git_network_steps(workflow: dict[Any, Any]) -> list[str]:
    """``job/index: line`` for each git network call in a job holding no persisted credential."""
    persisted = {job_name for job_name, _ in _persisting_checkouts(workflow)}
    found = []
    for job_name, job in workflow["jobs"].items():
        if job_name in persisted:
            continue
        for index, step in enumerate(job.get("steps") or []):
            for line in str(step.get("run", "")).splitlines():
                code = line.strip()
                if code and not code.startswith("#") and _GIT_NETWORK.search(code):
                    found.append(f"{job_name}/{index}: {code}")
    return found


def _load(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path.name} must parse to a mapping"
    return data


def _writes(permissions: Any, where: str) -> set[str]:
    # ``write-all`` / ``read-all`` shorthands and a bare ``permissions:`` with
    # no value say nothing a reviewer can read; only a mapping is accepted.
    assert isinstance(permissions, dict), f"{where}: permissions must be a mapping"
    bad = {
        scope: level
        for scope, level in permissions.items()
        if not (isinstance(level, str) and level in _LEVELS)
    }
    assert not bad, f"{where}: a permission level is read, write or none — {bad}"
    return {scope for scope, level in permissions.items() if level == "write"}


def _uses(workflow: dict[Any, Any]) -> list[tuple[str, str]]:
    """Every ``uses:`` value: job-level reusable workflows and steps alike."""
    found = [
        (job_name, str(job["uses"])) for job_name, job in workflow["jobs"].items() if "uses" in job
    ]
    found += [
        (f"{job_name}/{index}", str(step["uses"]))
        for job_name, job in workflow["jobs"].items()
        for index, step in enumerate(job.get("steps") or [])
        if "uses" in step
    ]
    return found


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_workflow_level_permissions_are_declared_and_read_only(path: Path) -> None:
    workflow = _load(path)
    assert "permissions" in workflow, f"{path.name} does not declare top-level permissions"
    assert not _writes(workflow["permissions"], path.name), (
        f"{path.name} grants a write scope to the whole workflow; grant it on the one job"
    )


@pytest.mark.security
def test_every_job_write_grant_is_on_the_allow_list() -> None:
    found: dict[tuple[str, str], set[str]] = {}
    for path in _WORKFLOWS:
        for job_name, job in _load(path)["jobs"].items():
            if "permissions" not in job:
                continue
            writes = _writes(job["permissions"], f"{path.name}/{job_name}")
            if writes:
                found[(path.name, job_name)] = writes
    expected = {key: set(scopes) for key, scopes in WRITE_GRANTS.items()}
    assert found == expected, (
        "job-level write grants drifted from the allow-list — "
        f"unexpected: { {k: v for k, v in found.items() if expected.get(k) != v} }; "
        f"missing: { {k: v for k, v in expected.items() if found.get(k) != v} }"
    )


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_full_commit_sha_with_a_version_comment(
    path: Path,
) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    unpinned = [
        f"{path.name}:{number}: {line.strip()}"
        for number, line in enumerate(lines, 1)
        if _ANY_USES.match(line) and not _PINNED_USES.match(line)
    ]
    for where, ref in _uses(_load(path)):
        if not _PINNED_REF.fullmatch(ref):
            unpinned.append(f"{path.name} {where}: {ref}")
            continue
        sha = ref.rsplit("@", 1)[1]
        if not any(re.search(rf"@{sha}\b.*#\s*v?\d", line) for line in lines):
            unpinned.append(f"{path.name} {where}: {ref} carries no version comment")
    assert not unpinned, f"actions not pinned to a 40-hex commit with a version comment: {unpinned}"


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_every_checkout_leaves_the_token_off_disk(path: Path) -> None:
    """Only a checkout named in ``PERSISTED_CHECKOUTS`` persists, and it says so explicitly."""
    workflow = _load(path)
    persisting = [
        f"{job_name}/{index}"
        for job_name, index in _persisting_checkouts(workflow)
        if (path.name, job_name) not in PERSISTED_CHECKOUTS
    ]
    assert not persisting, f"{path.name}: checkouts persisting credentials: {persisting}"
    for job_name, index in _persisting_checkouts(workflow):
        step = workflow["jobs"][job_name]["steps"][index]
        assert (step.get("with") or {}).get("persist-credentials") is True, (
            f"{path.name}/{job_name}: an exempt checkout must set persist-credentials: true "
            "explicitly, so the decision is visible in the diff rather than a default"
        )


@pytest.mark.security
def test_every_persisted_checkout_exemption_is_still_in_use() -> None:
    """An exemption that outlives its checkout would silently pre-approve the next one."""
    persisting = {
        (path.name, job_name)
        for path in _WORKFLOWS
        for job_name, _ in _persisting_checkouts(_load(path))
    }
    assert set(PERSISTED_CHECKOUTS) <= persisting, (
        f"stale persisted-checkout exemptions: {sorted(set(PERSISTED_CHECKOUTS) - persisting)}"
    )


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_no_step_depends_on_reading_the_repository_anonymously(path: Path) -> None:
    """A git network call needs a credential the job holds, whatever the repository's visibility."""
    found = _anonymous_git_network_steps(_load(path))
    assert not found, (
        f"{path.name}: git network calls in jobs that persist no credential, which work "
        f"only while the repository is public (use the checkout's fetch-depth instead): {found}"
    )


@pytest.mark.security
def test_the_anonymous_git_rule_catches_the_step_that_broke_on_2026_11_21() -> None:
    """Driven against the exact step ci.yml carried, so the rule above is not vacuous."""
    broken = {
        "jobs": {
            "status-page-sync": {
                "steps": [
                    {
                        "uses": f"actions/checkout@{'0' * 40}",
                        "with": {"persist-credentials": False, "fetch-depth": 0},
                    },
                    {
                        "run": 'git fetch --no-tags origin \\\n  "+refs/heads/main:refs/remotes/origin/main"\n'
                        'python scripts/check_append_only_logs.py --base "origin/main"\n'
                    },
                ]
            }
        }
    }
    assert _anonymous_git_network_steps(broken) == [
        "status-page-sync/1: git fetch --no-tags origin \\"
    ]
    persisted: dict[str, Any] = {
        "jobs": {
            "j": {
                "steps": [
                    {"uses": f"actions/checkout@{'0' * 40}", "with": {"persist-credentials": True}},
                    {"run": "git -C . fetch origin main"},
                ]
            }
        }
    }
    assert _anonymous_git_network_steps(persisted) == []
    commented = {"jobs": {"j": {"steps": [{"run": "# git fetch is not run here\necho ok"}]}}}
    assert _anonymous_git_network_steps(commented) == []
