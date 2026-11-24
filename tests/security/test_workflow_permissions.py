# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Workflow tokens and pins: every write grant is named, every action is a commit.

Any ``write`` scope on ``GITHUB_TOKEN`` is the blast radius of the job that
holds it, so the grants are pinned here as an allow-list rather than audited by
hand on each change. Every file under ``.github/workflows/`` is read — ``*.yml``
**and** ``*.yaml``, since GitHub loads both and review measured that one
``.yaml`` file violating every property below left this suite green. The
extension compares case-insensitively, so ``.YML`` is read too (whether GitHub
loads one was not measured). Four assertions, each the mechanical form of an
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
  again if it outlives the checkout it names. The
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
* **No ``run:`` step makes a ``git`` network call before its job holds a
  credential for this repository.** Such a call is anonymous, and an anonymous
  read of this repository works only while it is public. Measured on
  2026-11-21: the repository went private and ``ci.yml``'s append-only-log
  gate failed on every pull request at ``git fetch`` ("could not read
  Username"), with nothing in the diff of any of them to blame. The rule is
  visibility-independent by construction: a job either lets
  ``actions/checkout`` fetch what it needs (it authenticates, then removes the
  token) or holds a named persisted credential. A failure names the fix for
  the call it found: ``fetch-depth``/``ref:`` for a fetch, a second checkout
  for a clone, ``submodules:``/``lfs:`` for those, ``PERSISTED_CHECKOUTS`` or
  an App token for a push.

  The first version of this rule (#356) matched one regex per physical line
  over five verbs and treated a persisting checkout anywhere in the job as the
  job's credential. Measured against it, six anonymous calls passed — a
  ``git \\`` line continuation, ``git submodule update``, ``git remote
  update``, ``git archive --remote``, a persisted checkout placed *after* the
  fetch, and a checkout of another repository — and four harmless lines
  failed: ``git log --grep=push``, ``grep pull .git/config``, a quoted
  ``echo``, and ``git branch --list 'pull/*'``. The rule now reads a script the
  way bash does, as far as a test can: backslash-newline joined; a comment
  dropped only where bash starts one, an unquoted ``#`` at a word start (so
  ``${#a[@]}`` is not one — shlex thinks it is, and its comment handling is
  off); words split by shlex; ``$(...)`` and backtick substitutions read, inside
  double quotes too; git's global options (``-C``, ``-c``, ...) skipped to find
  the subcommand; and the subcommand classed by what it does, not by a word
  appearing on the line. A credential counts only from the step that creates
  it, only for this repository, and only when ``persist-credentials`` is absent
  (the action's default) or ``true`` — a ``${{ }}`` expression or any other
  value is not one this rule can see. A line shlex cannot tokenize (an
  unbalanced quote, as in a heredoc body) is matched broadly, not skipped.

  **The workflows are read with YAML 1.2 core-schema booleans, file-wide.**
  ``yaml.safe_load`` applies YAML 1.1, where ``yes``/``no``/``on``/``off`` are
  booleans, and GitHub does not: these workflows' own ``on:`` key, which
  ``yaml.safe_load`` returns as ``True``, is the trigger key GitHub runs them
  on. So ``persist-credentials: yes`` loads as ``True`` here and, by the same
  rule, as the string ``"yes"`` on GitHub, which passed both this rule and the
  explicit-``true`` exemption check while the job held no credential.

  What this does not hold: a call made by a script a step runs (measured,
  nothing under ``scripts/`` or ``agents/`` passes a network verb to git
  today); a third-party action's internal fetch (Penthera's was why the one
  exemption existed, until its removal on 2026-11-24); a command name built at run time (``$GIT fetch``, an
  alias); a ``shell:`` other than bash; and ``git submodule foreach``, whose
  command is arbitrary. A single-quoted ``'$(git fetch)'`` is flagged although
  bash would not run it, because shlex does not report quoting: the
  fail-closed side of the trade.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, NamedTuple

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
}


#: Checkouts allowed to persist the job token, and why. Anything else fails, and
#: an entry whose checkout no longer persists fails too. Keyed (workflow, job).
#: Empty since 2026-11-24: its one entry, Penthera's ``deps`` job, went when the
#: owner removed that workflow. An empty map means no checkout may persist.
PERSISTED_CHECKOUTS: dict[tuple[str, str], str] = {}

#: git's global options whose value is the NEXT word (git(1)), skipped to reach the subcommand.
_GIT_OPTS_WITH_ARG = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"}
)
#: bash's metacharacters: a word made only of these ends a command.
_METACHARS = frozenset(";&|()<>")

FIX_FETCH = (
    "let actions/checkout fetch it: `fetch-depth: 0` brings every branch and tag, "
    "`ref:` names one; checkout authenticates and then removes the token"
)
FIX_CLONE = "add a second actions/checkout step with `repository:` and `path:`"
FIX_SUBMODULE = "set `submodules: true` (or `recursive`) on the checkout step"
FIX_LFS = "set `lfs: true` on the checkout step"
FIX_ARCHIVE = "archive the checked-out tree (`git archive HEAD`), not `--remote`"
FIX_WRITE = (
    "a write needs a credential this job holds: persist it on the job's checkout and name "
    "(workflow, job) in PERSISTED_CHECKOUTS with the reason, or commit through the API with "
    "an App token as dependabot-derived.yml does"
)
FIX_UNPARSED = (
    "this line does not tokenize (an unbalanced quote), so it was matched broadly; if it is "
    "a git network call, " + FIX_FETCH
)
#: Fallback for a line shlex cannot split: matched broadly, never skipped (fail closed).
_UNPARSED_NETWORK = re.compile(
    r"(?<![\w./-])git\b.*\b(?:fetch|pull|push|clone|ls-remote|fetch-pack|send-pack|update)\b"
)


class _CoreSchemaLoader(yaml.SafeLoader):
    """``SafeLoader`` whose booleans are YAML 1.2's: only ``true``/``false`` spellings.

    GitHub reads ``on:`` as a key and ``yes`` as a string; ``yaml.safe_load``
    reads both as ``True``. See the module docstring.
    """


_CoreSchemaLoader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:bool"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_CoreSchemaLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


class GitCall(NamedTuple):
    """A git network call: ``where`` is ``job/step``, ``code`` the logical line."""

    where: str
    code: str
    fix: str


def _first_word(args: list[str]) -> str | None:
    return next((arg for arg in args if not arg.startswith("-")), None)


def _network_fix(sub: str, rest: list[str]) -> str | None:
    """The fix for ``git <sub> <rest...>`` when that call reaches a remote, else ``None``."""
    then = _first_word(rest)
    if sub in {"fetch", "pull", "ls-remote", "fetch-pack"} or (
        sub == "remote" and then in {"update", "prune", "show", "set-head"}
    ):
        return FIX_FETCH
    if sub == "clone":
        return FIX_CLONE
    if sub in {"push", "send-pack"} or (sub == "lfs" and then == "push"):
        return FIX_WRITE
    if sub == "submodule" and then in {"update", "add"}:
        return FIX_SUBMODULE
    if sub == "lfs" and then in {"fetch", "pull", "clone"}:
        return FIX_LFS
    if sub == "archive" and any(arg == "--remote" or arg.startswith("--remote=") for arg in rest):
        return FIX_ARCHIVE
    return None


def _strip_comment(line: str) -> str:
    """Drop a bash comment: an unquoted ``#`` that starts a word (bash(1), COMMENTS)."""
    quote = ""
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#" and (
            index == 0 or line[index - 1].isspace() or line[index - 1] in _METACHARS
        ):
            return line[:index]
    return line


def _words(code: str) -> list[str]:
    """Shell words; raises ``ValueError`` on an unbalanced quote."""
    lexer = shlex.shlex(code, posix=True, punctuation_chars=True)
    lexer.commenters = ""  # shlex starts a comment mid-word ("${#a[@]}"); bash does not
    lexer.whitespace_split = True
    return list(lexer)


def _fixes_in(words: list[str]) -> Iterator[str]:
    """The fix for each git network call among ``words``, command substitutions included."""
    # An unquoted backtick substitution spans words ("x=`git", "fetch", "origin`").
    # A word holding no whitespace was not quoted around a space, so split it there.
    words = [
        piece
        for word in words
        for piece in (
            word.split("`") if "`" in word and not any(c.isspace() for c in word) else [word]
        )
        if piece
    ]
    for index, word in enumerate(words):
        for opener in ("$(", "`"):  # a substitution inside double quotes is still run
            if opener in word:
                inner = word.split(opener, 1)[1].rstrip(")`")
                try:
                    yield from _fixes_in(_words(inner))
                except ValueError:
                    if _UNPARSED_NETWORK.search(inner):
                        yield FIX_UNPARSED
        if word != "git" and not word.endswith("/git"):
            continue
        args: list[str] = []
        for arg in words[index + 1 :]:
            if set(arg) <= _METACHARS:
                break
            args.append(arg)
        position = 0
        while position < len(args):
            if args[position] in _GIT_OPTS_WITH_ARG:
                position += 2
            elif args[position].startswith("-"):
                position += 1
            else:
                fix = _network_fix(args[position], args[position + 1 :])
                if fix:
                    yield fix
                break


def _git_network_calls(script: str) -> Iterator[tuple[str, str]]:
    """``(logical line, fix)`` for each git network call in a ``run:`` script."""
    for raw in script.replace("\\\n", " ").splitlines():  # bash drops a backslash-newline
        code = _strip_comment(raw).strip()
        if not code:
            continue
        try:
            words = _words(code)
        except ValueError:  # an unbalanced quote: a multi-line string or a heredoc body
            if _UNPARSED_NETWORK.search(code):
                yield code, FIX_UNPARSED
            continue
        for fix in _fixes_in(words):
            yield code, fix


def _is_checkout(step: dict[Any, Any]) -> bool:
    return str(step.get("uses", "")).lower().startswith("actions/checkout@")


def _holds_credential(step: Any) -> bool:
    """True only when ``step`` certainly leaves a credential for THIS repository on disk.

    The opposite default from ``_persisting_checkouts``, deliberately: asking
    "could the token be on disk?" fails closed by assuming yes, and asking
    "does this git call have a credential?" fails closed by assuming no.
    """
    if not isinstance(step, dict) or not _is_checkout(step):
        return False
    inputs = step.get("with") or {}
    repository = inputs.get("repository")
    if repository is not None and re.sub(r"\s", "", str(repository)) not in (
        "",
        "${{github.repository}}",
    ):
        return False
    if "persist-credentials" not in inputs:
        return True  # actions/checkout's own default
    value = inputs["persist-credentials"]
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _persisting_checkouts(workflow: dict[Any, Any]) -> list[tuple[str, int]]:
    """(job, step index) of every checkout that does not set ``persist-credentials: false``."""
    return [
        (job_name, index)
        for job_name, job in workflow["jobs"].items()
        for index, step in enumerate(job.get("steps") or [])
        if _is_checkout(step) and (step.get("with") or {}).get("persist-credentials") is not False
    ]


def _anonymous_git_network_steps(workflow: dict[Any, Any]) -> list[GitCall]:
    """Each git network call made before its job holds a credential for this repository."""
    found = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        steps = (job.get("steps") or []) if isinstance(job, dict) else []
        credential_at = next(
            (index for index, step in enumerate(steps) if _holds_credential(step)), None
        )
        for index, step in enumerate(steps):
            if not isinstance(step, dict) or (credential_at is not None and index > credential_at):
                continue
            for code, fix in _git_network_calls(str(step.get("run", ""))):
                if credential_at is not None:
                    fix += (
                        f"; this job's credential arrives at step {credential_at}, after this call"
                    )
                found.append(GitCall(f"{job_name}/{index}", code, fix))
    return found


def _parse(text: str, where: str) -> dict[Any, Any]:
    """Parse a workflow with YAML 1.2 core-schema booleans, as GitHub does."""
    loader = _CoreSchemaLoader(text)
    try:
        data = loader.get_single_data()
    finally:
        loader.dispose()
    assert isinstance(data, dict), f"{where} must parse to a mapping"
    return data


def _load(path: Path) -> dict[Any, Any]:
    return _parse(path.read_text(encoding="utf-8"), path.name)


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


def _exempt_checkouts_not_explicitly_true(
    workflow: dict[Any, Any],
    name: str,
    exempt: Mapping[tuple[str, str], str] | None = None,
) -> list[str]:
    """Exempt checkouts that do not say ``persist-credentials: true`` in so many words.

    ``exempt`` defaults to the shipped :data:`PERSISTED_CHECKOUTS`. Tests pass a
    planted map, because the shipped one is empty and a rule driven only by it
    would be proven by absence.
    """
    exemptions = PERSISTED_CHECKOUTS if exempt is None else exempt
    return [
        f"{job_name}/{index}"
        for job_name, index in _persisting_checkouts(workflow)
        if (name, job_name) in exemptions
        and (workflow["jobs"][job_name]["steps"][index].get("with") or {}).get(
            "persist-credentials"
        )
        is not True
    ]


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
    implicit = _exempt_checkouts_not_explicitly_true(workflow, path.name)
    assert not implicit, (
        f"{path.name} {implicit}: an exempt checkout must set persist-credentials: true "
        "explicitly, so the decision is visible in the diff rather than a default"
    )


def _stale_exemptions(
    exempt: Mapping[tuple[str, str], str], workflows: Mapping[str, dict[Any, Any]]
) -> list[tuple[str, str]]:
    """Exemptions naming a (workflow, job) that has no persisting checkout."""
    persisting = {
        (name, job_name)
        for name, workflow in workflows.items()
        for job_name, _ in _persisting_checkouts(workflow)
    }
    return sorted(set(exempt) - persisting)


@pytest.mark.security
def test_every_persisted_checkout_exemption_is_still_in_use() -> None:
    """An exemption that outlives its checkout would silently pre-approve the next one."""
    stale = _stale_exemptions(PERSISTED_CHECKOUTS, {p.name: _load(p) for p in _WORKFLOWS})
    assert not stale, f"stale persisted-checkout exemptions: {stale}"


@pytest.mark.security
def test_a_stale_exemption_is_reported_while_none_ship() -> None:
    """The shipped map is empty, so the stale rule is driven against planted entries.

    An exemption whose checkout stopped persisting is reported, as is one naming
    a job that does not exist. An exemption whose checkout still persists is not.
    """
    exempt = {("planted.yml", "j"): "planted", ("planted.yml", "gone"): "planted"}
    stopped = _planted_job(_checkout("{persist-credentials: false}"))
    assert _stale_exemptions(exempt, {"planted.yml": stopped}) == [
        ("planted.yml", "gone"),
        ("planted.yml", "j"),
    ]
    persists = _planted_job(_checkout("{persist-credentials: true}"))
    assert _stale_exemptions(exempt, {"planted.yml": persists}) == [("planted.yml", "gone")]


def _anonymous_git_message(name: str, found: list[GitCall]) -> str:
    return (
        f"{name}: a git call reaches a remote before its job holds a credential for this "
        "repository. It is anonymous, and a private repository refuses an anonymous read "
        '("could not read Username").\n'
        + "".join(f"  {call.where}: {call.code}\n    fix: {call.fix}\n" for call in found)
        + "If the job genuinely needs a credential, persist it on the job's checkout, before "
        "this step, and name (workflow, job) in PERSISTED_CHECKOUTS with the reason."
    )


@pytest.mark.security
@pytest.mark.parametrize("path", _WORKFLOWS, ids=lambda p: p.name)
def test_no_step_depends_on_reading_the_repository_anonymously(path: Path) -> None:
    """A git network call needs a credential the job holds, whatever the repository's visibility."""
    found = _anonymous_git_network_steps(_load(path))
    assert not found, _anonymous_git_message(path.name, found)


#: ``ci.yml``'s append-only-log step as it stood at ``ae305a7``, the day it broke —
#: verbatim but for the pinned SHA, zeroed so it reads as no real commit.
_BROKE_ON_2026_11_21 = """\
jobs:
  status-page-sync:
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000 # v7
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: DESIGN.md §11 and docs/Changelog.md lost no entry vs the merge base
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
        run: |
          git fetch --no-tags origin \\
            "+refs/heads/${BASE_REF}:refs/remotes/origin/${BASE_REF}"
          python scripts/check_append_only_logs.py --base "origin/${BASE_REF}"
"""


@pytest.mark.security
def test_the_anonymous_git_rule_catches_the_step_that_broke_on_2026_11_21() -> None:
    """Driven against that step, so the rule above is not vacuous.

    Also run by hand against ``ae305a7:.github/workflows/ci.yml`` itself, the
    whole file: it reported this call and nothing else. The continued line is
    reported whole, and the fix it names is the one #356 applied.
    """
    found = _anonymous_git_network_steps(_parse(_BROKE_ON_2026_11_21, "planted"))
    assert [(call.where, " ".join(call.code.split()), call.fix) for call in found] == [
        (
            "status-page-sync/1",
            'git fetch --no-tags origin "+refs/heads/${BASE_REF}:refs/remotes/origin/${BASE_REF}"',
            FIX_FETCH,
        )
    ]
    message = _anonymous_git_message("ci.yml", found)
    assert "fetch-depth: 0" in message
    assert "PERSISTED_CHECKOUTS" in message


#: ``run:`` scripts that reach a remote, and the fix each must name. The first four
#: passed #356's per-line regex (measured); the rest are the shapes the bash reading
#: in the module docstring exists for.
_ANONYMOUS_CALLS: dict[str, tuple[str, str]] = {
    "line-continuation": ("git \\\n  fetch origin main", FIX_FETCH),
    "submodule-update": ("git submodule update --init", FIX_SUBMODULE),
    "remote-update": ("git remote update", FIX_FETCH),
    "archive-remote": ("git archive --remote=origin HEAD", FIX_ARCHIVE),
    "command-substitution": ("x=$(git ls-remote origin main)", FIX_FETCH),
    "substitution-in-double-quotes": ('echo "$(git ls-remote origin)"', FIX_FETCH),
    "backticks": ("x=`git fetch origin`", FIX_FETCH),
    "global-options": ("git -C . -c protocol.version=2 fetch origin", FIX_FETCH),
    "absolute-path": ("/usr/bin/git pull", FIX_FETCH),
    "after-separators": ("cd x; true && git push origin HEAD", FIX_WRITE),
    "hash-in-parameter-expansion": ("echo ${#a[@]}; git fetch", FIX_FETCH),
    "quoted-hash": ("echo '#'; git fetch", FIX_FETCH),
    "clone": ("git clone https://example.invalid/o/r", FIX_CLONE),
    "lfs": ("git lfs pull", FIX_LFS),
    # Bash runs both substitutions; shlex cannot split the text they sit in, so the
    # broad fallback is what finds them.
    "multi-line-double-quoted-string": ('msg="first line\n$(git ls-remote origin)"', FIX_UNPARSED),
    "substitution-that-does-not-split": ('echo "$(git fetch origin; echo it\'s)"', FIX_UNPARSED),
}

#: ``run:`` lines that reach no remote. The first four failed #356's rule (measured).
_OFFLINE_LINES: dict[str, str] = {
    "log-grep": "git log --grep=push",
    "grep-config": "cat .git/config | grep pull",
    "quoted-echo": "echo 'never run git fetch here'",
    "branch-list": "git branch --list 'pull/*'",
    "whole-line-comment": "# git fetch origin",
    "trailing-comment": "echo ok  # then git fetch",
    "remote-local": "git remote -v\ngit remote add origin https://example.invalid/r",
    "submodule-status": "git submodule status",
    "archive-local": "git archive HEAD",
    "install-git": "apt-get install -y git",
    "merge-base": 'git merge-base --is-ancestor HEAD "refs/remotes/origin/main"',
}


@pytest.mark.security
@pytest.mark.parametrize(("script", "fix"), _ANONYMOUS_CALLS.values(), ids=list(_ANONYMOUS_CALLS))
def test_an_anonymous_git_call_is_found_and_its_fix_named(script: str, fix: str) -> None:
    found = _anonymous_git_network_steps({"jobs": {"j": {"steps": [{"run": script}]}}})
    assert [call.fix for call in found] == [fix], found


@pytest.mark.security
@pytest.mark.parametrize("script", _OFFLINE_LINES.values(), ids=list(_OFFLINE_LINES))
def test_a_local_git_command_or_a_mention_of_one_is_not_flagged(script: str) -> None:
    assert _anonymous_git_network_steps({"jobs": {"j": {"steps": [{"run": script}]}}}) == []


_FETCH = "{run: git fetch origin main}"


def _checkout(inputs: str = "") -> str:
    """A flow-style checkout step, with ``inputs`` as its ``with:`` mapping if given."""
    return f"{{uses: actions/checkout@{'0' * 40}" + (f", with: {inputs}" if inputs else "") + "}"


def _planted_job(*steps: str) -> dict[Any, Any]:
    """One job named ``j``, parsed as the workflows are, from flow-style steps."""
    body = "".join(f"      - {step}\n" for step in steps)
    return _parse(f"on: push\njobs:\n  j:\n    steps:\n{body}", "planted")


#: (steps, whether the fetch is anonymous). Each flagged case is a way a job can
#: look credentialed to a reader and hold nothing at the moment of the call.
_CREDENTIAL_CASES: dict[str, tuple[list[str], bool]] = {
    "checkout-after-the-call": (
        [_checkout("{persist-credentials: false}"), _FETCH, _checkout()],
        True,
    ),
    "checkout-of-another-repository": (
        [
            _checkout("{persist-credentials: false}"),
            _checkout("{repository: o/r, path: r}"),
            _FETCH,
        ],
        True,
    ),
    "persist-credentials-yes": ([_checkout("{persist-credentials: yes}"), _FETCH], True),
    "persist-credentials-expression": (
        [_checkout("{persist-credentials: '${{ inputs.persist }}'}"), _FETCH],
        True,
    ),
    "no-checkout": ([_FETCH], True),
    "default-checkout": ([_checkout(), _FETCH], False),
    "persist-credentials-true": ([_checkout("{persist-credentials: true}"), _FETCH], False),
    "this-repository-by-expression": (
        [_checkout("{repository: '${{ github.repository }}'}"), _FETCH],
        False,
    ),
}


@pytest.mark.security
@pytest.mark.parametrize(
    ("steps", "flagged"), _CREDENTIAL_CASES.values(), ids=list(_CREDENTIAL_CASES)
)
def test_a_credential_counts_only_from_its_step_and_for_this_repository(
    steps: list[str], flagged: bool
) -> None:
    found = _anonymous_git_network_steps(_planted_job(*steps))
    assert bool(found) is flagged, found


@pytest.mark.security
def test_a_credential_that_arrives_after_the_call_is_named_in_the_fix() -> None:
    found = _anonymous_git_network_steps(
        _planted_job(_checkout("{persist-credentials: false}"), _FETCH, _checkout())
    )
    assert [call.where for call in found] == ["j/1"]
    assert found[0].fix == FIX_FETCH + "; this job's credential arrives at step 2, after this call"


@pytest.mark.security
def test_workflows_are_read_with_githubs_booleans_not_yaml_1_1() -> None:
    """``yes`` is a string to GitHub: neither a credential nor an explicit ``true``.

    ``yaml.safe_load`` is shown disagreeing on the same text, so the loader is
    the control under test rather than an assumption about it.
    """
    text = (
        f"on: push\njobs:\n  deps:\n    steps:\n      - {_checkout('{persist-credentials: yes}')}\n"
    )
    yaml_1_1 = yaml.safe_load(text)
    assert set(yaml_1_1) == {True, "jobs"}
    assert yaml_1_1["jobs"]["deps"]["steps"][0]["with"]["persist-credentials"] is True
    planted = {("planted.yml", "deps"): "a planted exemption: the shipped map is empty"}
    assert _exempt_checkouts_not_explicitly_true(yaml_1_1, "planted.yml", planted) == []

    ours = _parse(text, "planted")
    assert set(ours) == {"on", "jobs"}
    assert ours["jobs"]["deps"]["steps"][0]["with"]["persist-credentials"] == "yes"
    assert _exempt_checkouts_not_explicitly_true(ours, "planted.yml", planted) == ["deps/0"]
    assert not _holds_credential(ours["jobs"]["deps"]["steps"][0])
