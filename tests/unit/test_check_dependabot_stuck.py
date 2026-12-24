# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for scripts/check_dependabot_stuck.py and its workflow.

The decision is a pure function over the pull-request list, so every outcome is
driven directly: stuck and not stuck, armed and unarmed, the human-review
groups that must never fail the job, and each input the script must refuse to
read as "healthy". The list is untrusted (anyone can open a pull request), so
the output is checked for anything a hostile title or branch name could carry
into a job log.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

import scripts.check_dependabot_stuck as cds

_REPO = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO / ".github" / "workflows"
_NOW = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
_LIMIT = timedelta(hours=48)

_DEV = "dependabot/uv/dev-toolchain-ff6a037e87"
_ACTIONS = "dependabot/github_actions/actions-all-4c611ed624"
_RUNTIME = "dependabot/uv/runtime-cf4237b95f"


def _pull(
    number: int,
    ref: str,
    hours_old: float,
    *,
    armed: bool = True,
    login: str = cds.DEPENDABOT_LOGIN,
    title: str = "deps: Bump something",
) -> dict[str, Any]:
    created = _NOW - timedelta(hours=hours_old)
    return {
        "number": number,
        "title": title,
        "user": {"login": login},
        "head": {"ref": ref},
        "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "auto_merge": {"merge_method": "squash"} if armed else None,
    }


def _run(tmp_path: Path, pulls: object, *extra: str) -> int:
    path = tmp_path / "pulls.json"
    path.write_text(json.dumps(pulls), encoding="utf-8")
    return cds.main(["--pulls", str(path), "--now", "2026-12-24T12:00:00Z", *extra])


# --- the decision -----------------------------------------------------------


def test_no_pull_requests_is_healthy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, []) == 0
    assert "No auto-merge Dependabot pull request is older than 48 h" in capsys.readouterr().out


@pytest.mark.parametrize("ref", [_DEV, _ACTIONS])
def test_an_old_auto_merge_pull_request_is_stuck(
    ref: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(tmp_path, [_pull(394, ref, 72)]) == 1
    out = capsys.readouterr().out
    assert "#394" in out and "open 72 h" in out
    assert "@dependabot recreate" in out


def test_a_young_auto_merge_pull_request_is_not_stuck(tmp_path: Path) -> None:
    assert _run(tmp_path, [_pull(394, _DEV, 47)]) == 0


def test_the_limit_itself_is_not_stuck() -> None:
    waiting = cds.waiting_pull_requests([_pull(1, _DEV, 48)], _NOW)
    assert cds.stuck(waiting, _LIMIT) == []
    waiting = cds.waiting_pull_requests([_pull(1, _DEV, 48.01)], _NOW)
    assert [item.number for item in cds.stuck(waiting, _LIMIT)] == [1]


def test_the_report_says_whether_auto_merge_was_armed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pulls = [_pull(376, _ACTIONS, 120, armed=False), _pull(394, _DEV, 72, armed=True)]
    assert _run(tmp_path, pulls) == 1
    lines = capsys.readouterr().out.splitlines()
    assert any("#376" in line and "never armed" in line for line in lines)
    assert any("#394" in line and "checks are not green" in line for line in lines)


def test_a_human_review_group_never_fails_the_job(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The runtime group and a lone major wait for a human by design.
    pulls = [
        _pull(395, _RUNTIME, 500, armed=False),
        _pull(314, "dependabot/github_actions/danoszz/penthera-2.2.0", 500, armed=False),
    ]
    assert _run(tmp_path, pulls) == 0
    out = capsys.readouterr().out
    assert "#395" in out and "waits for your review by design" in out


def test_another_authors_pull_request_is_not_read(tmp_path: Path) -> None:
    # Same branch name, different author: a human cannot be dependabot[bot].
    pulls = [
        _pull(7, _DEV, 500, login="someone"),
        {"user": {"login": "someone"}, "number": "not-a-number"},
    ]
    assert _run(tmp_path, pulls) == 0


def test_the_threshold_is_configurable_and_bounded(tmp_path: Path) -> None:
    pulls = [_pull(394, _DEV, 30)]
    assert _run(tmp_path, pulls, "--max-age-hours", "24") == 1
    for bad in ("0", "-1", "721", "two"):
        with pytest.raises(SystemExit) as raised:
            _run(tmp_path, pulls, "--max-age-hours", bad)
        assert raised.value.code == 2


def test_oldest_is_listed_first() -> None:
    waiting = cds.waiting_pull_requests([_pull(2, _DEV, 50), _pull(1, _ACTIONS, 90)], _NOW)
    assert [item.number for item in waiting] == [1, 2]


# --- inputs that must not read as healthy -----------------------------------


@pytest.mark.parametrize(
    "pulls",
    [
        {"message": "Bad credentials"},
        "[]",
        None,
        [["not", "an", "object"]],
        [{"user": {"login": cds.DEPENDABOT_LOGIN}, "number": True, "created_at": "x"}],
        [{"user": {"login": cds.DEPENDABOT_LOGIN}, "number": 0}],
        [{"user": {"login": cds.DEPENDABOT_LOGIN}, "number": 5, "created_at": "yesterday"}],
        [
            {
                "user": {"login": cds.DEPENDABOT_LOGIN},
                "number": 5,
                "created_at": "2026-13-45T00:00:00Z",
            }
        ],
        [
            {
                "user": {"login": cds.DEPENDABOT_LOGIN},
                "number": 5,
                "created_at": "2027-06-01T00:00:00Z",
            }
        ],
    ],
)
def test_malformed_input_is_undetermined(
    pulls: object, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(tmp_path, pulls) == 2
    assert "Undetermined" in capsys.readouterr().out


def test_a_full_page_is_undetermined_because_it_may_be_truncated(tmp_path: Path) -> None:
    page = [_pull(n, "feature", 1, login="someone") for n in range(1, cds.PAGE_SIZE + 1)]
    assert _run(tmp_path, page) == 2
    assert _run(tmp_path, page[:-1]) == 0


def test_an_unreadable_or_oversized_file_is_undetermined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "absent.json"
    assert cds.main(["--pulls", str(missing)]) == 2
    garbage = tmp_path / "garbage.json"
    garbage.write_bytes(b"\xff\xfe not json")
    assert cds.main(["--pulls", str(garbage)]) == 2
    monkeypatch.setattr(cds, "_MAX_INPUT_BYTES", 4)
    assert _run(tmp_path, []) == 0  # "[]" is two bytes
    assert _run(tmp_path, [_pull(1, _DEV, 1)]) == 2


def test_a_bad_now_is_undetermined(tmp_path: Path) -> None:
    path = tmp_path / "pulls.json"
    path.write_text("[]", encoding="utf-8")
    assert cds.main(["--pulls", str(path), "--now", "noon"]) == 2


def test_small_clock_skew_is_tolerated() -> None:
    waiting = cds.waiting_pull_requests([_pull(1, _DEV, -0.05)], _NOW)
    assert waiting[0].age == timedelta(0)


# --- untrusted text never reaches the log -----------------------------------

_HOSTILE = "::error file=x::pwned\n::set-output name=a::b <script>`$(id)`"


def test_a_title_is_never_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(tmp_path, [_pull(394, _DEV, 72, title=_HOSTILE)]) == 1
    out = capsys.readouterr().out
    assert "pwned" not in out and "::" not in out


@pytest.mark.parametrize(
    "ref",
    [_HOSTILE, "dependabot/uv/dev-toolchain-x\n::error::y", "dependabot/uv/" + "a" * 300, 42, None],
)
def test_an_unsafe_branch_name_is_withheld_and_not_treated_as_auto_merge(
    ref: object, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pull = _pull(9, _DEV, 500)
    pull["head"] = {"ref": ref}
    # Still listed, so it is not hidden; not failed on a name that cannot be trusted.
    assert _run(tmp_path, [pull]) == 0
    out = capsys.readouterr().out
    assert "#9 (branch name withheld)" in out
    assert "::" not in out and "pwned" not in out


def test_a_lookalike_branch_is_not_in_the_auto_merge_lane() -> None:
    lookalike = "dependabot/uv/dev-toolchainx-1"
    waiting = cds.waiting_pull_requests([_pull(1, lookalike, 500)], _NOW)
    assert not waiting[0].auto_merge_lane


# --- the script and the workflows stay in step ------------------------------


def _load(name: str) -> dict[str, Any]:
    data = yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_the_lanes_are_the_groups_the_automerge_workflow_arms() -> None:
    groups = {prefix.rsplit("/", 1)[1].rstrip("-") for prefix in cds.AUTO_MERGE_REF_PREFIXES}
    assert groups == {"dev-toolchain", "actions-all"}
    automerge = (_WORKFLOWS / "dependabot-automerge.yml").read_text(encoding="utf-8")
    dependabot = (_REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    for group in groups:
        assert f"dependency-group == '{group}'" in automerge
        assert f"{group}:" in dependabot
    # And no third group is armed that this check would not watch.
    assert automerge.count("dependency-group ==") == len(groups)


def test_the_workflow_is_scheduled_read_only_and_asks_for_the_checked_page_size() -> None:
    workflow = _load("dependabot-stuck.yml")
    # PyYAML reads the bare key `on` as the boolean True (YAML 1.1).
    keyed = {str(key): value for key, value in workflow.items()}
    triggers = keyed.get("on", keyed.get("True"))
    assert isinstance(triggers, dict)
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    (job,) = workflow["jobs"].values()
    assert job["permissions"] == {"contents": "read", "pull-requests": "read"}
    text = (_WORKFLOWS / "dependabot-stuck.yml").read_text(encoding="utf-8")
    assert f"per_page={cds.PAGE_SIZE}" in text
    assert "secrets." not in text
    assert "scripts/check_dependabot_stuck.py" in text
