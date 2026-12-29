# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""``cli/``'s input boundary: what an operator-named log may be, and what is echoed.

Both entry points take a log an operator names and hand it to the orchestrator,
then print values derived from it. Until this file nothing validated either
side: ``Path.read_text`` read whatever the path reached, at any size, and the
log line went to the terminal raw.

Four properties, each asserted through the shipped ``main``:

* **A refusal does no work.** Each refused input exits ``2`` before an
  orchestrator is built, so no report, no audit record and no ``data/`` tree.
  The message goes to standard error and nothing is printed to standard output.
* **A file is regular, bounded and UTF-8**, checked on the descriptor that is
  then read.
* **Nothing from the log reaches the terminal raw**, on the success path or in
  a refusal message.
* **There is one boundary.** Neither entry point opens a file itself or prints
  an unescaped value; both rules are driven against planted source, because a
  guard that only ever sees compliant files proves nothing.
"""

from __future__ import annotations

import ast
import contextlib
import io
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType

import pytest

from cli import _input, batch_run_incidents, run_incident

pytestmark = pytest.mark.security

_REPO = Path(__file__).resolve().parents[2]
_SSH = "Failed password for root from 10.0.0.5 port 22 ssh2"
_ENTRY_POINTS: tuple[ModuleType, ...] = (run_incident, batch_run_incidents)
_IDS = [module.__name__.rsplit(".", 1)[1] for module in _ENTRY_POINTS]

Main = Callable[[Sequence[str] | None], None]


class _Built(AssertionError):
    """An orchestrator was constructed for input that should have been refused."""


@pytest.fixture(autouse=True)
def _no_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run in a scratch directory, with building an orchestrator made an error.

    Tests of the success path ask for ``real_orchestrator`` to undo the second half.
    """
    monkeypatch.chdir(tmp_path)

    def refuse(*args: object, **kwargs: object) -> None:
        raise _Built("the orchestrator was built before the input was validated")

    for module in _ENTRY_POINTS:
        monkeypatch.setattr(module, "OrchestratorAgent", refuse)


@pytest.fixture
def real_orchestrator(monkeypatch: pytest.MonkeyPatch) -> None:
    from agents.orchestrator_agent import OrchestratorAgent

    for module in _ENTRY_POINTS:
        monkeypatch.setattr(module, "OrchestratorAgent", OrchestratorAgent)


def _refusal(module: ModuleType, argv: list[str]) -> str:
    """Run ``main`` on input that must be refused and return what it wrote to stderr.

    Asserts the exit status is exactly ``2``, that standard output stayed
    empty, and that the run left nothing behind.
    """
    out, err = io.StringIO(), io.StringIO()
    with (
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
        pytest.raises(SystemExit) as caught,
    ):
        module.main(argv)
    assert caught.value.code == _input.EXIT_REFUSED == 2
    assert out.getvalue() == "", "a refusal wrote to standard output"
    assert not Path("data").exists(), "a refused run left files behind"
    message = err.getvalue()
    assert message.startswith("error: ") and message.endswith("\n")
    assert message.count("\n") == 1, "a refusal is one line"
    return message


def _refused(module: ModuleType, argv: list[str], match: str) -> None:
    message = _refusal(module, argv)
    assert re.search(match, message), message


# ------------------------------------------------------------------ the file
@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_missing_file_is_refused(module: ModuleType, tmp_path: Path) -> None:
    _refused(module, ["--file", str(tmp_path / "absent.log")], "log file not found")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_directory_is_refused(module: ModuleType, tmp_path: Path) -> None:
    _refused(module, ["--file", str(tmp_path)], "not a regular file")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_fifo_is_refused_without_blocking(module: ModuleType, tmp_path: Path) -> None:
    """A plain ``open`` of a FIFO with no writer never returns."""
    fifo = tmp_path / "pipe.log"
    os.mkfifo(fifo, 0o600)
    _refused(module, ["--file", str(fifo)], "not a regular file")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_character_device_is_refused(module: ModuleType) -> None:
    """``/dev/zero`` reports size 0 and never ends, so only the type check stops it."""
    _refused(module, ["--file", "/dev/zero"], "not a regular file")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_symlink_to_a_directory_is_refused(module: ModuleType, tmp_path: Path) -> None:
    link = tmp_path / "link.log"
    link.symlink_to(tmp_path, target_is_directory=True)
    _refused(module, ["--file", str(link)], "is a symbolic link")


@pytest.mark.parametrize(
    ("module", "limit"),
    [(run_incident, _input.MAX_LOG_BYTES), (batch_run_incidents, _input.MAX_BATCH_BYTES)],
    ids=_IDS,
)
def test_a_file_over_the_limit_is_refused(module: ModuleType, limit: int, tmp_path: Path) -> None:
    big = tmp_path / "big.log"
    with big.open("wb") as handle:
        handle.truncate(limit + 1)  # sparse: the size is what is checked
    _refused(module, ["--file", str(big)], f"the limit is {limit}")


def test_a_file_that_grows_after_the_size_check_is_still_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The size check is advisory; the read ceiling is the control.

    ``fstat`` is made to report an empty file, which is what a log that grew
    between the check and the read looks like to this function.
    """
    log = tmp_path / "growing.log"
    log.write_bytes(b"x" * 65)
    real = os.fstat

    def shrunk(descriptor: int) -> os.stat_result:
        status = list(real(descriptor))
        status[6] = 0  # st_size
        return os.stat_result(status)

    monkeypatch.setattr(_input.os, "fstat", shrunk)
    with pytest.raises(_input.InputRefused, match="larger than the limit of 64"):
        _input.read_log_file(str(log), max_bytes=64)


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_file_that_is_not_utf8_is_refused(module: ModuleType, tmp_path: Path) -> None:
    log = tmp_path / "latin1.log"
    log.write_bytes(b"Failed password for ren\xe9 from 10.0.0.5\n")
    _refused(module, ["--file", str(log)], "not valid UTF-8")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_an_unreadable_file_is_refused(module: ModuleType, tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads through file modes")
    log = tmp_path / "locked.log"
    log.write_text(_SSH, encoding="utf-8")
    log.chmod(0o000)
    _refused(module, ["--file", str(log)], "could not be opened")


@pytest.mark.parametrize("raw", ["", "bad\x00name.log"], ids=["empty", "embedded-nul"])
def test_a_path_that_names_nothing_is_refused(raw: str) -> None:
    with pytest.raises(_input.InputRefused):
        _input.read_log_file(raw, max_bytes=64)


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_symlink_to_a_regular_file_is_refused(module: ModuleType, tmp_path: Path) -> None:
    """Followed until 2026-12-29. The target is valid input; the link is still refused."""
    target = tmp_path / "real.log"
    target.write_text(_SSH, encoding="utf-8")
    link = tmp_path / "link.log"
    link.symlink_to(target)
    _refused(module, ["--file", str(link)], "is a symbolic link")
    assert _input.read_log_file(str(target), max_bytes=1024) == _SSH


def test_a_dangling_symlink_is_refused_as_a_link(tmp_path: Path) -> None:
    link = tmp_path / "link.log"
    link.symlink_to(tmp_path / "absent.log")
    with pytest.raises(_input.InputRefused, match="is a symbolic link"):
        _input.read_log_file(str(link), max_bytes=1024)


def test_a_symlinked_parent_directory_is_still_read(tmp_path: Path) -> None:
    """Only the final component is checked: ``/var/log`` is a link on several systems."""
    real = tmp_path / "real"
    real.mkdir()
    (real / "one.log").write_text(_SSH, encoding="utf-8")
    (tmp_path / "alias").symlink_to(real, target_is_directory=True)
    assert _input.read_log_file(str(tmp_path / "alias" / "one.log"), max_bytes=1024) == _SSH


def test_the_open_itself_refuses_the_link() -> None:
    """``O_NOFOLLOW`` on the one ``os.open``: a check before the open could be raced."""
    tree = ast.parse(Path(_input.__file__).read_text(encoding="utf-8"))
    opens = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "open"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "os"
    ]
    assert len(opens) == 1
    flags = {n.attr for n in ast.walk(opens[0].args[1]) if isinstance(n, ast.Attribute)}
    assert "O_NOFOLLOW" in flags


# ------------------------------------------------------------- the log text
def test_a_log_string_over_the_limit_is_refused() -> None:
    _refused(run_incident, ["--log", "x" * (_input.MAX_LOG_BYTES + 1)], "the limit is")


def test_a_log_string_that_is_not_utf8_is_refused() -> None:
    """An argument that was not UTF-8 reaches Python as lone surrogates."""
    _refused(run_incident, ["--log", "ren\udce9"], "not valid UTF-8")


def test_a_log_string_and_a_file_together_are_refused(tmp_path: Path) -> None:
    """Previously the file won silently and the string was dropped."""
    log = tmp_path / "one.log"
    log.write_text(_SSH, encoding="utf-8")
    _refused(run_incident, ["--log", _SSH, "--file", str(log)], "not both")


def test_a_batch_with_too_many_entries_is_refused_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_input, "MAX_BATCH_LINES", 3)
    log = tmp_path / "many.log"
    log.write_text((_SSH + "\n") * 4, encoding="utf-8")
    _refused(batch_run_incidents, ["--file", str(log)], "holds 4 entries; the limit is 3")


def test_a_batch_with_one_oversized_entry_is_refused_whole(tmp_path: Path) -> None:
    log = tmp_path / "wide.log"
    log.write_text(f"{_SSH}\n{'x' * (_input.MAX_LOG_BYTES + 1)}\n", encoding="utf-8")
    _refused(batch_run_incidents, ["--file", str(log)], "entry 2 is")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_the_input_is_validated_before_the_caller(module: ModuleType, tmp_path: Path) -> None:
    """Both are refused; neither order builds an agent or writes a file."""
    _refused(module, ["--file", str(tmp_path / "absent.log"), "--caller", "a|b"], "not found")
    log = tmp_path / "one.log"
    log.write_text(_SSH, encoding="utf-8")
    _refused(module, ["--file", str(log), "--caller", "a|b"], "^error: ")


# ------------------------------------------------------------ the exit code


def test_no_input_at_all_is_a_refusal_not_a_failure() -> None:
    _refused(run_incident, [], "Provide either --log or --file")


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_an_unusable_policy_bundle_is_a_refusal(module: ModuleType, tmp_path: Path) -> None:
    """The context is refused with the same status as the input: nothing ran."""
    log = tmp_path / "one.log"
    log.write_text(_SSH, encoding="utf-8")
    _refused(module, ["--file", str(log), "--policy", str(tmp_path / "absent.json")], "^error: ")


def test_refuse_is_the_only_exit_an_entry_point_writes() -> None:
    """A bare ``SystemExit("text")`` exits 1; neither entry point may raise one."""

    def offenders(source: str) -> list[int]:
        return [
            node.lineno
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Name) and node.id in {"SystemExit", "exit", "quit"}
        ] + [
            node.lineno
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Attribute) and node.attr in {"exit", "_exit"}
        ]

    assert offenders("raise SystemExit('error: no')\n") == [1]
    assert offenders("import sys\nsys.exit(1)\n") == [2]
    assert offenders("import os\nos._exit(1)\n") == [2]
    for module in _ENTRY_POINTS:
        assert module.__file__ is not None
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert offenders(source) == [], module.__name__


# ------------------------------------------------------------- the terminal
_HOSTILE = "\x1b[2J\x1b[Hok\r"


@pytest.mark.parametrize("module", _ENTRY_POINTS, ids=_IDS)
def test_a_refusal_does_not_echo_the_path_raw(module: ModuleType, tmp_path: Path) -> None:
    message = _refusal(module, ["--file", str(tmp_path / f"{_HOSTILE}.log")])
    assert "\x1b" not in message and "\r" not in message
    assert "\\x1b[2J" in message, "the hostile name was dropped, not escaped"


@pytest.mark.usefixtures("real_orchestrator")
def test_a_batch_does_not_echo_a_log_line_raw(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A log line is attacker-written text; this CLI printed it verbatim."""
    log = tmp_path / "hostile.log"
    log.write_text(f"Failed password for root from 10.0.0.5 {_HOSTILE}\u202e\n", encoding="utf-8")
    batch_run_incidents.main(["--file", str(log)])
    captured = capsys.readouterr()
    for stream in (captured.out, captured.err):
        assert not {"\x1b", "\r", "\u202e"} & set(stream)
    assert "\\x1b[2J" in captured.out and "\\u202e" in captured.out


@pytest.mark.usefixtures("real_orchestrator")
def test_a_single_run_does_not_echo_a_hostile_log_raw(capsys: pytest.CaptureFixture[str]) -> None:
    run_incident.main(["--log", f"Failed password for root from 10.0.0.5 {_HOSTILE}\u202e"])
    captured = capsys.readouterr()
    for stream in (captured.out, captured.err):
        assert not {"\x1b", "\r", "\u202e"} & set(stream)
    assert "SOC AI Workflow Complete" in captured.out


# ---------------------------------------------------------- one boundary
_READERS = frozenset({"open", "read_text", "read_bytes", "fdopen"})
#: Calls whose result is safe to print: the escaper, and an integer.
_SAFE_CALLS = frozenset({"shown", "len"})
#: Loop counters the entry points interpolate into a heading.
_SAFE_NAMES = frozenset({"index"})


def _called(node: ast.Call) -> str:
    func = node.func
    return func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")


def _direct_reads(source: str) -> list[int]:
    """Lines where a module opens or reads a file itself."""
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and _called(node) in _READERS
    )


def _safe_to_print(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Call):
        return _called(node) in _SAFE_CALLS
    if isinstance(node, ast.Name):
        return node.id in _SAFE_NAMES
    if isinstance(node, ast.JoinedStr):
        return all(
            _safe_to_print(part.value) if isinstance(part, ast.FormattedValue) else True
            for part in node.values
        )
    return False  # anything not recognized is treated as untrusted


def _raw_prints(source: str) -> list[int]:
    """Lines where ``print`` is given a value that did not pass through ``shown``."""
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and _called(node) == "print"
        and not all(_safe_to_print(arg) for arg in [*node.args, *(k.value for k in node.keywords)])
    )


def _entry_sources() -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted((_REPO / "cli").glob("*.py"))
        if not path.name.startswith("_")
    }


def test_the_guards_see_both_entry_points() -> None:
    assert set(_entry_sources()) == {"run_incident.py", "batch_run_incidents.py"}, (
        "cli/ gained or lost an entry point; decide whether these guards cover it"
    )


def test_no_entry_point_reads_a_file_itself() -> None:
    planted = {
        "builtin open": "data = open(path).read()\n",
        "read_text": "from pathlib import Path\ntext = Path(p).read_text(encoding='utf-8')\n",
        "read_bytes": "text = path.read_bytes().decode()\n",
        "os.fdopen": "import os\nhandle = os.fdopen(os.open(p, 0))\n",
    }
    for label, source in planted.items():
        assert _direct_reads(source), f"the guard missed: {label}"
    assert _direct_reads("lines = batch_lines(read_log_file(args.file, max_bytes=9))\n") == []
    for name, source in _entry_sources().items():
        assert _direct_reads(source) == [], f"cli/{name} reads a file outside cli/_input.py"


def test_no_entry_point_prints_an_unescaped_value() -> None:
    planted = {
        "bare name": "print('Log:', line)\n",
        "subscript": "print('Severity:', result['soc']['severity'])\n",
        "f-string": "print(f'Log: {line}')\n",
        "str() of it": "print(str(line))\n",
        "concatenation": "print('Log: ' + line)\n",
        "keyword": "print('x', end=line)\n",
        "second argument": "print(shown(a), b)\n",
    }
    for label, source in planted.items():
        assert _raw_prints(source), f"the guard missed: {label}"
    good = "print('Log:', shown(line))\nprint(f'=== Event {index} ===')\nprint()\n"
    assert _raw_prints(good + "print(f'Processing {len(lines)} entries')\n") == []
    for name, source in _entry_sources().items():
        assert _raw_prints(source) == [], f"cli/{name} prints a value that was not escaped"
