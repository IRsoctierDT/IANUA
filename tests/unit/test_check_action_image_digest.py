# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The image-digest drift check, driven without touching a registry.

``scripts/check_action_image_digest.py`` exists because a 40-hex ``uses:`` pin
does not fix the code a **Docker** action runs: the pin fixes ``action.yml``, and
``action.yml`` names an image. ``ossf/scorecard-action`` names
``docker://ghcr.io/ossf/scorecard-action:v2.6.0`` — a mutable tag.

Every test here is offline. The reference parser is pure, and the comparison is
driven with a stub resolver, so the suite proves the decision logic without
depending on ``ghcr.io`` being reachable or on what the tag resolves to today.
The networked form runs in CI (``.github/workflows/scorecard.yml``, the
``image-pin`` job) and against the live registry during review.

The three outcomes are deliberately distinguished, and that is what most of
these tests pin: a **moved** tag exits 1, an **undetermined** answer exits 2,
and only agreement exits 0. A gate that conflated the first two would teach an
operator to ignore the one that matters.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import scripts.check_action_image_digest as module
from scripts.check_action_image_digest import (
    ImageRef,
    Pin,
    check,
    docker_records,
    main,
    parse_image_reference,
    pin_disagreements,
    workflow_pins,
)

_DIGEST_A = "sha256:" + "a" * 64
_DIGEST_B = "sha256:" + "b" * 64
_SHA_REVIEWED = "0" * 40
_SHA_BUMPED = "1" * 40

#: The pins a consistent fixture record is run against: one workflow, pinned at
#: the reviewed SHA, with a version comment naming the entrypoint's tag.
_PINS = {"vendor/thing": [Pin("scorecard.yml", 1, _SHA_REVIEWED, "v2.6.0")]}


def _record(**execution: Any) -> dict[str, Any]:
    """One minimal record carrying the ``execution`` block under test."""
    base = {
        "using": "docker",
        "entrypoint": "docker://ghcr.io/ossf/scorecard-action:v2.6.0",
        "hooks": [],
        "pinned_by_sha": False,
        "pin_gap": "x" * 50,
        "image_digest": _DIGEST_A,
        "measured_on": "2026-11-05",
    }
    base.update(execution)
    return {
        "version": 1,
        "actions": [
            {
                "action": "vendor/thing",
                "status": "accepted_unreviewed",
                "reviewed_version": "2.6.0",
                "reviewed_sha": _SHA_REVIEWED,
                "reviewed_in": "",
                "reason": "test fixture",
                "execution": base,
                "properties_verified": [],
                "not_reviewed": ["fixture"],
                "bounded_by": ["fixture"],
            }
        ],
    }


# --------------------------------------------------------------------------- #
# The reference parser
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        (
            "docker://ghcr.io/ossf/scorecard-action:v2.5.0",
            ImageRef("ghcr.io", "ossf/scorecard-action", "v2.5.0"),
        ),
        # No tag is the registry's implicit `latest` — the most mutable
        # reference there is, so it is checked rather than waved through.
        (
            "docker://ghcr.io/ossf/scorecard-action",
            ImageRef("ghcr.io", "ossf/scorecard-action", "latest"),
        ),
        (
            "  docker://ghcr.io/a/b/c:1.2.3  ",
            ImageRef("ghcr.io", "a/b/c", "1.2.3"),
        ),
    ],
)
def test_the_parser_reads_tag_references(image: str, expected: ImageRef) -> None:
    assert parse_image_reference(image) == expected


@pytest.mark.parametrize(
    "image",
    [
        # Already digest-pinned: there is no tag that can move.
        "docker://ghcr.io/ossf/scorecard-action@sha256:" + "c" * 64,
        # A Dockerfile path is built from the tree the SHA already pins.
        "Dockerfile",
        "build/Dockerfile",
        # Composite and node entrypoints are not image references at all.
        "inline steps in action.yml",
        "dist/index.js",
    ],
)
def test_the_parser_skips_what_needs_no_check(image: str) -> None:
    assert parse_image_reference(image) is None


@pytest.mark.parametrize(
    "image",
    [
        "docker://ghcr.io:443/ossf/scorecard-action:v2.5.0",  # a port
        "docker://ghcr.io",  # no repository
        "docker://ghcr.io/Ossf/Scorecard-Action:v2.5.0",  # uppercase is not an OCI name
        "docker://ghcr.io/ossf/scorecard-action:" + "v" * 200,  # tag over the bound
        "docker://ghcr.io/ossf/scorecard-action:bad tag",  # space in the tag
    ],
)
def test_an_unreadable_tag_reference_raises_rather_than_being_skipped(image: str) -> None:
    """A reference it cannot read is one it cannot check.

    Returning ``None`` here would make the check silently pass over a real
    Docker action — the vacuous guard `AGENTS.md` names as a failure mode in
    its own terms. It raises, and ``check`` turns that into exit 2.
    """
    with pytest.raises(ValueError):
        parse_image_reference(image)


# --------------------------------------------------------------------------- #
# The three outcomes
# --------------------------------------------------------------------------- #


def test_a_matching_digest_is_the_only_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", lambda _ref: _DIGEST_A)
    results = check(_record(), offline=False, pins=_PINS)
    assert len(results) == 1
    assert (results[0].moved, results[0].undetermined) == (False, False)
    assert results[0].observed == _DIGEST_A


def test_a_moved_tag_is_reported_as_moved_and_not_as_undetermined(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", lambda _ref: _DIGEST_B)
    results = check(_record(), offline=False, pins=_PINS)
    assert (results[0].moved, results[0].undetermined) == (True, False)


@pytest.mark.parametrize(
    "boom",
    [
        OSError("connection reset"),
        ValueError("returned no usable Docker-Content-Digest"),
        json.JSONDecodeError("bad", "{", 0),
    ],
)
def test_a_registry_failure_is_undetermined_and_never_a_pass(
    monkeypatch: pytest.MonkeyPatch, boom: Exception
) -> None:
    """The failure that must not look like success.

    An outage, a rewritten response and a malformed token all land here. If any
    of them read as agreement, the gate would go quiet exactly when it stopped
    working.
    """

    def _raise(_ref: ImageRef) -> str:
        raise boom

    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", _raise)
    results = check(_record(), offline=False, pins=_PINS)
    assert (results[0].moved, results[0].undetermined) == (False, True)


@pytest.mark.parametrize("digest", ["", "sha256:short", "deadbeef" * 8, "SHA256:" + "a" * 64])
def test_a_missing_or_malformed_committed_digest_is_undetermined(digest: str) -> None:
    """A tag-referenced Docker action with no usable digest cannot be checked."""
    results = check(_record(image_digest=digest), offline=False, pins=_PINS)
    assert (results[0].moved, results[0].undetermined) == (False, True)
    assert "image_digest" in results[0].detail


def test_an_unparseable_reference_is_undetermined() -> None:
    results = check(_record(entrypoint="docker://ghcr.io:443/a/b:1"), offline=False, pins=_PINS)
    assert results[0].undetermined is True


def test_a_non_docker_record_is_not_checked_at_all() -> None:
    record = _record()
    record["actions"][0]["execution"]["using"] = "node24"
    assert docker_records(record) == []
    assert check(record, offline=False, pins=_PINS) == []


def test_the_offline_form_validates_the_record_without_resolving(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline must not reach the registry, and must not claim it did."""

    def _never(_ref: ImageRef) -> str:  # pragma: no cover - must not be called
        raise AssertionError("offline mode contacted the registry")

    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", _never)
    results = check(_record(), offline=True, pins=_PINS)
    assert len(results) == 1
    assert results[0].observed is None
    assert (results[0].moved, results[0].undetermined) == (False, False)


def test_the_offline_form_still_catches_an_absent_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _never(_ref: ImageRef) -> str:  # pragma: no cover - must not be called
        raise AssertionError("offline mode contacted the registry")

    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", _never)
    execution = dict(_record()["actions"][0]["execution"])
    del execution["image_digest"]
    record = _record()
    record["actions"][0]["execution"] = execution
    assert check(record, offline=True, pins=_PINS)[0].undetermined is True


# --------------------------------------------------------------------------- #
# The shipped record, and the CLI's exit codes
# --------------------------------------------------------------------------- #


def test_the_shipped_record_passes_the_offline_gate() -> None:
    """The live assertion: every tag-referenced Docker action carries a digest.

    This is the form §7 runs. A new Docker action pinned without a committed
    digest turns this red before CI's networked job does.
    """
    assert main(["--offline"]) == 0


def test_the_shipped_record_still_has_a_tag_reference_to_check() -> None:
    """A guard over zero references proves nothing, so assert there is one.

    If upstream ever references its image by digest, this test is the one to
    delete — and deleting it should be a deliberate act, because at that point
    the whole mechanism is unnecessary rather than merely quiet.
    """
    record = json.loads(
        (Path(__file__).resolve().parents[2] / "security" / "third-party-actions.json").read_text(
            encoding="utf-8"
        )
    )
    tagged = [
        entry
        for entry in docker_records(record)
        if parse_image_reference(str(entry["execution"]["entrypoint"])) is not None
    ]
    assert tagged, (
        "no tag-referenced Docker action remains in the record; the image-pin job is now "
        "vacuous and this mechanism can be removed deliberately"
    )


# --------------------------------------------------------------------------- #
# The record must describe the image the workflows run
# --------------------------------------------------------------------------- #


def _never(_ref: ImageRef) -> str:  # pragma: no cover - must not be called
    raise AssertionError("the registry was contacted for a record that describes another image")


def test_pr_361_replayed_is_refused_before_the_registry_is_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#361: the pin moved v2.5.0 -> v2.6.0 and the record stayed at v2.5.0.

    Before this check the networked run re-resolved the v2.5.0 tag, matched the
    committed v2.5.0 digest and passed, while the analysis job pulled v2.6.0.
    It must now refuse, and refuse without resolving: a digest compared for an
    image that does not run proves nothing.
    """
    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", _never)
    record = _record(entrypoint="docker://ghcr.io/ossf/scorecard-action:v2.5.0")
    record["actions"][0]["reviewed_version"] = "2.5.0"
    bumped = {"vendor/thing": [Pin("scorecard.yml", 166, _SHA_BUMPED, "v2.6.0")]}
    (result,) = check(record, offline=False, pins=bumped)
    assert (result.moved, result.undetermined) == (False, True)
    assert _SHA_BUMPED in result.detail and "v2.6.0" in result.detail
    assert "registry was not asked" in result.detail


@pytest.mark.parametrize(
    ("pins", "reviewed_version", "expected"),
    [
        pytest.param([Pin("a.yml", 1, _SHA_REVIEWED, "v2.6.0")], "2.6.0", 0, id="consistent"),
        pytest.param(
            [Pin("a.yml", 1, _SHA_REVIEWED, "2.6.0")], "v2.6.0", 0, id="v-prefix-either-side"
        ),
        pytest.param([Pin("a.yml", 1, _SHA_BUMPED, "v2.6.0")], "2.6.0", 1, id="sha-moved-only"),
        pytest.param(
            [Pin("a.yml", 1, _SHA_REVIEWED, "v2.7.0")], "2.6.0", 1, id="comment-moved-only"
        ),
        pytest.param([Pin("a.yml", 1, _SHA_REVIEWED, None)], "2.6.0", 1, id="no-version-comment"),
        pytest.param(
            [Pin("a.yml", 1, _SHA_REVIEWED, "v2.6.0")], "2.5.0", 1, id="record-half-updated"
        ),
        pytest.param([], "2.6.0", 1, id="no-pin-at-all"),
        pytest.param(
            [Pin("a.yml", 1, _SHA_REVIEWED, "v2.6.0"), Pin("b.yaml", 9, _SHA_BUMPED, "v2.7.0")],
            "2.6.0",
            2,
            id="second-workflow-disagrees",
        ),
    ],
)
def test_each_way_a_record_can_stop_describing_what_runs(
    pins: list[Pin], reviewed_version: str, expected: int
) -> None:
    entry = {
        "action": "vendor/thing",
        "reviewed_sha": _SHA_REVIEWED,
        "reviewed_version": reviewed_version,
    }
    ref = ImageRef("ghcr.io", "ossf/scorecard-action", "v2.6.0")
    problems = pin_disagreements(entry, ref, pins)
    assert len(problems) == expected, problems


def test_any_disagreement_is_undetermined_in_both_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scripts.check_action_image_digest.resolve_digest", _never)
    bumped = {"vendor/thing": [Pin("scorecard.yml", 1, _SHA_BUMPED, "v2.6.0")]}
    for offline in (True, False):
        (result,) = check(_record(), offline=offline, pins=bumped)
        assert result.undetermined is True, offline


def test_workflow_pins_reads_the_spellings_a_workflow_can_use(tmp_path: Path) -> None:
    sha = "a" * 40
    (tmp_path / "block.yml").write_text(
        f"jobs:\n  j:\n    steps:\n      - uses: vendor/thing@{sha} # v2.6.0\n", encoding="utf-8"
    )
    (tmp_path / "flow.YAML").write_text(
        f"      - {{uses: vendor/thing@{sha}, with: {{a: 1}}}} # v2.6.0\n", encoding="utf-8"
    )
    (tmp_path / "quoted.yaml").write_text(
        f"      - uses: 'vendor/thing@{sha}'\n      - uses: vendor/thing/sub@{sha} # v1\n",
        encoding="utf-8",
    )
    (tmp_path / "ignored.yml").write_text(
        "      - uses: ./local/action\n      - uses: docker://alpine:3.20\n", encoding="utf-8"
    )
    (tmp_path / "notes.md").write_text(f"uses: vendor/thing@{sha} # v9\n", encoding="utf-8")
    pins = workflow_pins(tmp_path)
    assert pins["vendor/thing"] == [
        Pin("block.yml", 4, sha, "v2.6.0"),
        Pin("flow.YAML", 1, sha, "v2.6.0"),
        Pin("quoted.yaml", 1, sha, None),
    ]
    assert pins["vendor/thing/sub"] == [Pin("quoted.yaml", 2, sha, "v1")]
    assert set(pins) == {"vendor/thing", "vendor/thing/sub"}, (
        "local and docker steps name no record"
    )


def _plant_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pin_line: str) -> None:
    """Point ``main`` at a planted record and a planted workflow directory."""
    record_path = tmp_path / "third-party-actions.json"
    record_path.write_text(json.dumps(_record()), encoding="utf-8")
    workflows = tmp_path / "workflows"
    workflows.mkdir()
    (workflows / "scorecard.yml").write_text(pin_line, encoding="utf-8")
    monkeypatch.setattr(module, "_RECORD", record_path)
    monkeypatch.setattr(module, "_WORKFLOWS", workflows)


def test_main_passes_a_consistent_planted_tree_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plant_tree(tmp_path, monkeypatch, f"      - uses: vendor/thing@{_SHA_REVIEWED} # v2.6.0\n")
    assert main(["--offline"]) == 0


def test_main_exits_2_on_pr_361_replayed_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plant_tree(tmp_path, monkeypatch, f"      - uses: vendor/thing@{_SHA_BUMPED} # v2.7.0\n")
    assert main(["--offline"]) == 2


def test_main_exits_2_when_the_workflows_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _plant_tree(tmp_path, monkeypatch, "")
    monkeypatch.setattr(module, "_WORKFLOWS", tmp_path / "absent")
    assert main(["--offline"]) == 2


def test_the_shipped_workflows_pin_the_recorded_docker_action() -> None:
    """Non-vacuity: the live comparison above has a real pin to compare against."""
    pins = workflow_pins(Path(__file__).resolve().parents[2] / ".github" / "workflows")
    scorecard = pins.get("ossf/scorecard-action", [])
    assert scorecard, "no workflow pins ossf/scorecard-action; the pin comparison is vacuous"
    assert all(len(pin.at) == 40 and pin.version for pin in scorecard), scorecard
