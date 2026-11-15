# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Security tests: ``scripts/render_launchd.py`` renders and never runs.

The renderer puts a log-reading job on a timer, so three things are pinned:
it refuses what the collector would refuse (declared, absolute, regular,
not a credential), the jobs it renders cannot spin, run a shell or run as a
daemon, and the script itself cannot start anything, asserted by AST because
"it only prints the launchctl commands" is a claim a later edit could break.
"""

from __future__ import annotations

import ast
import plistlib
import stat
import sys
from pathlib import Path

import pytest

from scripts import render_launchd
from scripts.render_launchd import (
    COLLECTOR_LABEL,
    PIPELINE_LABEL,
    RenderError,
    main,
    render,
    write,
)

_SCRIPT = Path(render_launchd.__file__)


@pytest.fixture
def lab(tmp_path: Path) -> dict[str, Path]:
    root = tmp_path / "ianua"
    (root / "scripts").mkdir(parents=True)
    log = tmp_path / "logs" / "auth.log"
    log.parent.mkdir()
    log.write_text("line\n", encoding="utf-8")
    return {"root": root, "log": log, "out": tmp_path / "out", "tmp": tmp_path}


def _render(lab: dict[str, Path], **overrides: object) -> dict[str, dict[str, object]]:
    args: dict[str, object] = {
        "root": str(lab["root"]),
        "python": sys.executable,
        "sources": [str(lab["log"])],
    }
    args.update(overrides)
    return render(**args)  # type: ignore[arg-type]


def test_the_rendered_jobs_are_bounded_one_pass_user_agents(lab: dict[str, Path]) -> None:
    jobs = _render(lab)
    assert set(jobs) == {f"{COLLECTOR_LABEL}.plist", f"{PIPELINE_LABEL}.plist"}
    for name, job in jobs.items():
        argv = job["ProgramArguments"]
        assert isinstance(argv, list)
        assert all(isinstance(part, str) for part in argv)
        assert argv[0] == sys.executable and Path(argv[1]).is_absolute()
        assert not any(part in {"sh", "bash", "zsh", "-c"} for part in argv), name
        assert "KeepAlive" not in job, "a one-pass CLI under KeepAlive spins"
        assert "UserName" not in job and "GroupName" not in job, "an agent, not a daemon"
        assert job["RunAtLoad"] is False
        assert job["Umask"] == 0o077
        assert job["ProcessType"] == "Background"
        assert isinstance(job["StartInterval"], int) and job["StartInterval"] >= 30
        assert str(job["StandardOutPath"]).startswith(str(lab["root"] / "data"))
        assert job["WorkingDirectory"] == str(lab["root"])
        assert argv[argv.index("--root") + 1] == str(lab["root"])
        assert argv[argv.index("--caller") + 1].startswith("launchd-")
    collector = jobs[f"{COLLECTOR_LABEL}.plist"]["ProgramArguments"]
    assert isinstance(collector, list)
    assert collector[-2:] == ["--source", str(lab["log"])]
    assert "--source" not in jobs[f"{PIPELINE_LABEL}.plist"]["ProgramArguments"]  # type: ignore[operator]


def test_a_duplicate_source_is_collapsed_as_the_collector_would(lab: dict[str, Path]) -> None:
    jobs = _render(lab, sources=[str(lab["log"]), str(lab["log"])])
    argv = jobs[f"{COLLECTOR_LABEL}.plist"]["ProgramArguments"]
    assert isinstance(argv, list)
    assert argv.count("--source") == 1


def test_inputs_the_collector_would_refuse_are_refused_before_writing(
    lab: dict[str, Path],
) -> None:
    link = lab["tmp"] / "link.log"
    link.symlink_to(lab["log"])
    ssh = lab["tmp"] / ".ssh"
    ssh.mkdir()
    key = ssh / "id_ed25519"
    key.write_text("not a key\n", encoding="utf-8")
    not_executable = lab["tmp"] / "python"
    not_executable.write_text("", encoding="utf-8")
    refused: list[dict[str, object]] = [
        {"sources": []},
        {"sources": ["relative.log"]},
        {"sources": [str(lab["tmp"] / "absent.log")]},
        {"sources": [str(lab["log"].parent)]},
        {"sources": [str(link)]},
        {"sources": [str(key)]},
        {"sources": [str(lab["log"])] * 33},
        {"root": "relative/root"},
        {"root": str(lab["tmp"] / "absent")},
        {"python": "python3"},
        {"python": str(not_executable)},
        {"collector_interval": 1},
        {"pipeline_interval": 10**6},
    ]
    for overrides in refused:
        with pytest.raises(RenderError):
            _render(lab, **overrides)
    argv = ["--root", str(lab["root"]), "--python", sys.executable, "--out", str(lab["out"])]
    assert main([*argv, "--source", str(key)]) == 2
    assert main(argv) == 2
    assert not lab["out"].exists(), "a refusal writes nothing"


def test_the_written_plists_are_private_parse_back_and_replace_only_regular_files(
    lab: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["--root", str(lab["root"]), "--python", sys.executable, "--out", str(lab["out"])]
    assert main([*argv, "--source", str(lab["log"])]) == 0
    printed = capsys.readouterr().out
    assert "nothing was loaded or started" in printed
    assert "launchctl bootstrap" in printed
    written = sorted(lab["out"].iterdir())
    assert [p.name for p in written] == [f"{COLLECTOR_LABEL}.plist", f"{PIPELINE_LABEL}.plist"]
    for path in written:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        with path.open("rb") as stream:
            assert plistlib.load(stream)["Label"] == path.stem
    assert main([*argv, "--source", str(lab["log"])]) == 0, "re-rendering is idempotent"

    jobs = _render(lab)
    occupied = lab["tmp"] / "occupied"
    (occupied / f"{COLLECTOR_LABEL}.plist").mkdir(parents=True)
    with pytest.raises(RenderError):
        write(jobs, occupied)
    assert not (occupied / f"{PIPELINE_LABEL}.plist").exists(), "all-or-nothing"
    linked = lab["tmp"] / "linked"
    linked.symlink_to(lab["out"])
    with pytest.raises(RenderError):
        write(jobs, linked)


def test_the_renderer_cannot_start_anything() -> None:
    """No subprocess, no ``os.system``/``exec``/``spawn``, no network import."""
    tree = ast.parse(_SCRIPT.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint({"subprocess", "socket", "urllib", "http", "shutil", "pty"})
    banned = {"system", "popen", "startfile", "posix_spawn", "posix_spawnp", "fork"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and getattr(node.value, "id", None) == "os":
            assert node.attr not in banned, node.attr
            assert not node.attr.startswith(("exec", "spawn")), node.attr
