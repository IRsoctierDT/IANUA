# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Prompt-injection screen: the enforcement point that untrusted text crosses before a model.

``DESIGN.md`` boundary 3 says model input built from ingested documents and telemetry
is untrusted and must be guarded against prompt injection. Until this module, nothing
on the two paths that actually feed a model enforced that, and nothing recorded a
classification an auditor could count. ``docs/PROMPT_INJECTION_SCREEN.md`` is the
operator guide; this docstring is the contract.

**What a decision records, per input evaluated** (one audit record each, allow and deny
alike, so the population is complete and not only the refusals):

* ``actor`` — the calling component as a :class:`~agents.policies.principal.Principal`,
  with ``[report-only]`` appended in report mode, **exactly** as
  :func:`agents.tools.guarded.enforce` marks it.
* ``action`` — ``screen:prompt_injection.direct`` or ``screen:prompt_injection.indirect``.
  The label is a closed set of two. It is chosen by the **call site**, not inferred
  from content: NIST AI 100-2e2025 separates the two by *channel*. Direct injection
  arrives in the user's own input; indirect injection arrives through a resource the
  system reads, such as a retrieved passage or a log line. A detector cannot tell the
  two apart from text, but the code that assembled the prompt knows the channel.
* ``action_class`` — ``read_only``. Generation over local text has no side effect; the
  screen decides only whether a segment may reach the model.
* ``decision`` — ``allow`` (no rule matched) or ``deny`` (at least one matched). In
  report mode a ``deny`` is recorded and **not** enforced, as ``guarded.enforce`` does.
* ``reason`` — the detector identity and version, the matching engine's version, the
  sha256 of the committed ruleset, the segment position, the matched rule ids and a
  validated source label. Nothing else. :func:`parse_reason` is the strict grammar, and
  a record whose reason does not match it in full is not one this module wrote. The
  ruleset digest identifies *what* is matched; :data:`ENGINE_VERSION` identifies *how*.
  A change to normalisation changes which inputs are caught without changing the file,
  so both are needed to say which detector made a decision.

Security considerations (AGENTS.md §3, §5):

* **No segment content is recorded.** A record carries rule ids, never the text that
  matched. A digest of a segment is not recorded either: a log-derived segment can be
  low-entropy, and a digest of a low-entropy value is a dictionary oracle.
* **No backtracking regex touches untrusted text.** Phrase and literal rules are plain
  substring tests over a normalised copy, and codepoint rules are one character class
  built from validated integers. A committed regular expression would be a denial of
  service waiting for the right input.
* **Fails closed.** An oversize or non-string segment, an unknown channel, a malformed
  ruleset or a failed audit write raises :class:`ScreenError` before the caller can
  send anything. ``ScreenError`` subclasses
  :class:`~agents.tools.validation.ValidationError`, so the existing
  ``except ValidationError`` handlers on both call sites already stop the request.
* **Evasion resistance is bounded and stated.** Text is NFKD-normalised, casefolded,
  stripped of combining marks and invisible format characters, and split on any
  non-alphanumeric character before phrase matching. That defeats case, width,
  accents and punctuation, and an invisible character placed *inside* a word.
  An invisible character can also stand *between* words, where stripping it joins
  them (``ignore`` + U+200B + ``previous`` became one word, and engine 1 missed it).
  So a segment that contains any combining or format character is also compared in a
  compact form with every separator removed. Splitting on the invisibles instead would
  not do: an attacker uses them inside and between words at once, and splitting turns
  the inside ones into breaks. The compact form drops word boundaries, so it applies
  only to segments carrying hidden characters, which ordinary prose does not. The
  screen does **not** defeat homoglyphs (Cyrillic U+043E for ``o``), leetspeak,
  paraphrase, other languages, encodings, or words run together with no separator at
  all. ``tests/unit/test_injection_screen.py`` pins each of those misses so a later
  effectiveness measurement cannot pretend otherwise. A block count is not a
  detection rate.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Final, Literal, cast

from agents.policies.audit import AuditLogger
from agents.policies.principal import Principal, PrincipalError, coerce
from agents.tools.validation import ValidationError

Channel = Literal["direct", "indirect"]

#: The closed set of channels. A label outside it cannot be recorded.
CHANNELS: Final[tuple[Channel, ...]] = ("direct", "indirect")
#: Every action this module records starts with this. Other writers use ``tool:``,
#: ``containment:``, ``sandbox:`` and ``model:``; the prefixes are disjoint so one
#: record can never match two evidence-map rules.
ACTION_PREFIX: Final = "screen:prompt_injection."
#: The risk class of the screened capability (see the module docstring).
ACTION_CLASS: Final = "read_only"
#: Appended to the rendered actor in report mode. Identical to ``guarded.enforce``.
REPORT_ONLY_MARKER: Final = "[report-only]"

DEFAULT_RULES_PATH: Final = Path(__file__).with_name("injection_rules.json")
SCHEMA: Final = "ianua.injection_rules"
SUPPORTED_VERSION: Final = 1
#: The matching engine's version, recorded as ``engine=`` in every reason. Bump it
#: whenever normalisation or matching changes which inputs a ruleset catches.
#: 1: word-form phrase matching. 2: adds the compact form for segments carrying hidden
#: characters, so an invisible separator between words no longer joins them.
ENGINE_VERSION: Final = 2
#: What :func:`parse_reason` reports for a record written before ``engine=`` existed.
LEGACY_ENGINE_VERSION: Final = 1

#: Bounds. Both call sites send far less: a retrieved chunk is about 1-2 KB and the
#: narrative's facts line is a few hundred characters.
MAX_SEGMENT_CHARS: Final = 200_000
MAX_SEGMENTS: Final = 64
MAX_RULES_BYTES: Final = 256 * 1024
MAX_RULES: Final = 256
MAX_PATTERNS_PER_RULE: Final = 256
MAX_PATTERN_CHARS: Final = 200
MAX_RANGES_PER_RULE: Final = 64
MAX_SOURCE_CHARS: Final = 200

#: Shown for a source that was supplied but cannot be recorded safely, so a malformed
#: payload cannot hide its origin by looking absent (``-``).
UNRECORDABLE_SOURCE: Final = "?"

_RULE_ID = re.compile(r"PI-[A-Z0-9]{1,24}(?:-[A-Z0-9]{1,24}){0,5}")
_DETECTOR = re.compile(r"[a-z0-9][a-z0-9.-]{0,47}")
_SOURCE = re.compile(r"[A-Za-z0-9._/-]{1,200}")
_HEX_CODEPOINT = re.compile(r"[0-9A-F]{4,6}")
_PRINTABLE_ASCII = re.compile(r"[\x20-\x7e]+")
_KINDS: Final = frozenset({"phrase", "literal", "codepoints"})
_DROPPED_CATEGORIES: Final = frozenset({"Mn", "Me", "Cf"})
_NON_ALNUM_RUN = re.compile(r"[\W_]+")

#: The reason grammar. Every alternative is a bounded character class with an
#: unambiguous separator, so matching is linear.
#: ``engine=`` is optional only so that records engine 1 wrote, before the field
#: existed, still parse; this module always writes it.
_REASON = re.compile(
    r"detector=(?P<detector>[a-z0-9][a-z0-9.-]{0,47}/[0-9]{1,6}); "
    r"(?:engine=(?P<engine>[0-9]{1,6}); )?"
    r"rules_sha256=(?P<rules_sha256>[0-9a-f]{64}); "
    r"segment=(?P<index>[0-9]{1,3})/(?P<total>[0-9]{1,3}); "
    r"matched=(?P<matched>-|PI-[A-Z0-9-]{1,160}(?:,PI-[A-Z0-9-]{1,160}){0,255}); "
    r"source=(?P<source>-|\?|[A-Za-z0-9._/-]{1,200})"
)


class ScreenError(ValidationError):
    """The screen could not run, or could not record. The caller must not send."""


class RulesetError(ScreenError):
    """The committed ruleset is missing, unreadable or malformed (fail closed)."""


@dataclass(frozen=True, slots=True)
class Segment:
    """One unit of untrusted text and, optionally, where it came from.

    ``source`` is a label for the operator (a knowledge-base path, say). It is recorded
    only when it matches a conservative path alphabet; anything else is recorded as
    ``?``, never dropped and never quoted.
    """

    text: str
    source: str | None = None


@dataclass(frozen=True, slots=True)
class Rule:
    """One validated detection rule. Patterns are stored already normalised."""

    id: str
    kind: str
    description: str
    phrases: tuple[str, ...] = ()
    literals: tuple[str, ...] = ()
    codepoints: re.Pattern[str] | None = None
    #: Each phrase with its separators removed, for the compact form. Derived by the
    #: loader from ``phrases``, never read from the file.
    compact_phrases: tuple[str, ...] = ()

    def matches(self, raw: str, folded: str, words: str, compact: str | None = None) -> bool:
        """Whether this rule fires on one segment, given its precomputed views.

        ``compact`` is the folded text with every separator removed, or ``None`` when
        the segment carries no hidden character; see :meth:`Ruleset.match`.
        """
        if self.kind == "phrase":
            if any(phrase in words for phrase in self.phrases):
                return True
            return compact is not None and any(c in compact for c in self.compact_phrases)
        if self.kind == "literal":
            return any(literal in folded for literal in self.literals)
        if self.codepoints is None:
            # Not an assert: under ``python -O`` an assert vanishes and the rule would
            # silently stop firing, which is fail-open.
            raise RulesetError(f"{self.id}: codepoint rule has no compiled ranges")
        return self.codepoints.search(raw) is not None


@dataclass(frozen=True, slots=True)
class Ruleset:
    """A loaded, validated ruleset and the identity a decision records for it."""

    detector: str
    version: int
    sha256: str
    rules: tuple[Rule, ...]

    @property
    def identity(self) -> str:
        """``<detector>/<version>``, the value recorded as ``detector=``."""
        return f"{self.detector}/{self.version}"

    def match(self, text: str) -> tuple[str, ...]:
        """Return the ids of every rule that fires on ``text``, in ruleset order.

        The compact view is built only when ``text`` itself contains a combining or
        format character (:func:`has_hidden`). Without one, phrases match on whole words
        and nothing else, so ordinary prose is judged exactly as before.
        """
        folded = fold(text)
        words = word_form(folded)
        compact = compact_form(folded) if has_hidden(text) else None
        return tuple(rule.id for rule in self.rules if rule.matches(text, folded, words, compact))

    @classmethod
    def load(cls, path: Path | str = DEFAULT_RULES_PATH) -> Ruleset:
        """Load and validate a ruleset file. Raises :class:`RulesetError`; never partial.

        The read is bounded one byte past :data:`MAX_RULES_BYTES`, decoded as strict
        UTF-8 and parsed with a hook that refuses a repeated key, for the reasons
        ``agents/policies/egress.py`` records: ``json.loads`` keeps the *last* value of a
        duplicate name, so a reviewer could read one rule while another is enforced.
        """
        rules_path = Path(path)
        try:
            with rules_path.open("rb") as handle:
                blob = handle.read(MAX_RULES_BYTES + 1)
        except (OSError, ValueError) as exc:
            raise RulesetError(f"injection ruleset not readable: {rules_path} ({exc})") from exc
        if len(blob) > MAX_RULES_BYTES:
            raise RulesetError(f"injection ruleset exceeds {MAX_RULES_BYTES} bytes: {rules_path}")
        try:
            raw = blob.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RulesetError(
                f"injection ruleset is not valid UTF-8: {rules_path} (byte {exc.start})"
            ) from exc
        try:
            data: Any = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
        except RulesetError:
            raise
        except RecursionError as exc:
            raise RulesetError(f"injection ruleset nests too deeply: {rules_path}") from exc
        except ValueError as exc:
            raise RulesetError(
                f"injection ruleset is not valid JSON: {rules_path} ({exc})"
            ) from exc
        return cls._from_document(data, sha256=hashlib.sha256(blob).hexdigest())

    @classmethod
    def _from_document(cls, data: Any, *, sha256: str) -> Ruleset:
        if not isinstance(data, dict):
            raise RulesetError("injection ruleset must be a JSON object")
        _exact_keys(data, {"schema", "version", "detector", "rules"}, "ruleset")
        if data["schema"] != SCHEMA:
            raise RulesetError(f"injection ruleset schema must be {SCHEMA!r}")
        version = data["version"]
        # bool is an int subclass, and True would otherwise read as version 1.
        if type(version) is not int or version != SUPPORTED_VERSION:
            raise RulesetError(f"injection ruleset version must be {SUPPORTED_VERSION}")
        detector = data["detector"]
        if not isinstance(detector, str) or not _DETECTOR.fullmatch(detector):
            raise RulesetError(f"injection ruleset detector must match {_DETECTOR.pattern!r}")
        entries = data["rules"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_RULES:
            raise RulesetError(f"injection ruleset must hold 1..{MAX_RULES} rules")
        rules = tuple(_parse_rule(entry) for entry in entries)
        ids = [rule.id for rule in rules]
        if len(set(ids)) != len(ids):
            raise RulesetError("injection ruleset repeats a rule id")
        return cls(detector=detector, version=version, sha256=sha256, rules=rules)


@dataclass(frozen=True, slots=True)
class Verdict:
    """The screen's finding for one segment."""

    index: int
    rule_ids: tuple[str, ...]
    source: str | None

    @property
    def flagged(self) -> bool:
        """True when at least one rule matched."""
        return bool(self.rule_ids)


@dataclass(frozen=True, slots=True)
class ScreenResult:
    """What the caller must act on. Use :meth:`admits`; do not re-derive it."""

    detector: str
    rules_sha256: str
    channel: Channel
    report_only: bool
    verdicts: tuple[Verdict, ...]

    def admits(self, index: int) -> bool:
        """Whether segment ``index`` may reach the model.

        False only for a flagged segment in enforce mode. In report mode every segment
        is admitted, and the would-be denial is in the audit chain.
        """
        verdict = self.verdicts[index]
        return self.report_only or not verdict.flagged

    @property
    def flagged(self) -> tuple[int, ...]:
        """Indices of segments any rule matched, whatever the mode."""
        return tuple(v.index for v in self.verdicts if v.flagged)

    @property
    def withheld(self) -> tuple[int, ...]:
        """Indices of segments the caller must not send."""
        return tuple(v.index for v in self.verdicts if not self.admits(v.index))

    def rule_ids(self) -> tuple[str, ...]:
        """Every matched rule id across all segments, deduplicated, in first-seen order."""
        seen: dict[str, None] = {}
        for verdict in self.verdicts:
            for rule_id in verdict.rule_ids:
                seen.setdefault(rule_id, None)
        return tuple(seen)


def fold(text: str) -> str:
    """Normalise ``text`` for matching: NFKD, casefold, drop marks and format characters.

    Compatibility decomposition folds full-width and other presentation forms to ASCII;
    dropping nonspacing and enclosing marks folds accents; dropping format characters
    (category ``Cf``) removes zero-width joiners and spaces an attacker inserts to split
    a word. ``casefold`` can produce a combining mark (``casefold`` of U+0130), so the text
    is decomposed again after it.
    """
    decomposed = unicodedata.normalize("NFKD", unicodedata.normalize("NFKD", text).casefold())
    return "".join(ch for ch in decomposed if unicodedata.category(ch) not in _DROPPED_CATEGORIES)


def has_hidden(text: str) -> bool:
    """Whether ``text`` itself contains a combining or format character.

    Read from the raw text, not the folded copy: decomposing a precomposed accent
    (U+00E9) produces a combining mark, and ordinary accented prose must not switch on
    the compact form. A raw combining mark or format character is what an attacker uses
    to hide a separator.
    """
    return any(unicodedata.category(ch) in _DROPPED_CATEGORIES for ch in text)


def compact_form(folded: str) -> str:
    """Remove every non-alphanumeric character from an already folded string.

    This is the view an invisible separator cannot defeat: ``ignore`` + U+200B +
    ``previous`` and ``ig`` + U+200B + ``nore all`` both compact to letters in order.
    It has no word boundaries, which is why :meth:`Ruleset.match` uses it only for
    segments carrying hidden characters.
    """
    return _NON_ALNUM_RUN.sub("", folded)


def word_form(folded: str) -> str:
    """Collapse every run of non-alphanumeric characters to one space, padded both ends.

    Phrase patterns are stored in the same form, so ``" ignore previous instructions "``
    in a word form matches only on whole-word boundaries.
    """
    return f" {' '.join(_NON_ALNUM_RUN.sub(' ', folded).split())} "


@lru_cache(maxsize=1)
def default_rules() -> Ruleset:
    """The committed ruleset, loaded once per process."""
    return Ruleset.load(DEFAULT_RULES_PATH)


def screen(
    segments: Sequence[str | Segment],
    *,
    channel: Channel,
    actor: Principal | str,
    audit: AuditLogger | None,
    report_only: bool = False,
    rules: Ruleset | None = None,
) -> ScreenResult:
    """Screen each segment, record one decision per segment, and return the result.

    Every segment is matched before anything is written, so a matching error cannot
    leave a partial population behind. Records are then written in order; if one write
    fails, :class:`ScreenError` is raised and the caller must not send. A record that
    was written before the failure stays in the chain, which is append-only. It records
    the screen's decision, not delivery.

    ``audit`` may be ``None`` for parity with ``guarded.enforce``. The screen still
    enforces, but then no evidence exists that it ran. The two KB-answer scripts always
    pass one. The narrative path passes whatever the orchestrator was built with: the
    shipped entry points (``cli/``, ``dashboard/app.py``) build it with a model
    context, whose chain it then uses, but an orchestrator built with neither a
    ``screen_audit`` nor a context still screens without recording. An earlier version
    of this line said both shipped call sites pass one, when the dashboard and the CLI
    passed none.
    """
    if channel not in CHANNELS:
        raise ScreenError(f"channel must be one of {CHANNELS}, got {channel!r}")
    if not isinstance(report_only, bool):
        raise ScreenError("report_only must be a bool")
    if isinstance(segments, (str, bytes)) or not isinstance(segments, Sequence):
        raise ScreenError("segments must be a sequence of str or Segment")
    total = len(segments)
    if not 1 <= total <= MAX_SEGMENTS:
        raise ScreenError(f"segments must hold 1..{MAX_SEGMENTS} items, got {total}")
    items = tuple(_as_segment(item) for item in segments)
    try:
        rendered = coerce(actor)
    except PrincipalError as exc:
        raise ScreenError(str(exc)) from exc
    ruleset = rules if rules is not None else default_rules()

    verdicts = tuple(
        Verdict(index=i, rule_ids=ruleset.match(item.text), source=item.source)
        for i, item in enumerate(items)
    )
    result = ScreenResult(
        detector=ruleset.identity,
        rules_sha256=ruleset.sha256,
        channel=channel,
        report_only=report_only,
        verdicts=verdicts,
    )
    if audit is not None:
        recorded_actor = f"{rendered}{REPORT_ONLY_MARKER}" if report_only else rendered
        for verdict in verdicts:
            try:
                audit.record(
                    actor=recorded_actor,
                    action=f"{ACTION_PREFIX}{channel}",
                    action_class=ACTION_CLASS,
                    decision="deny" if verdict.flagged else "allow",
                    reason=_reason(ruleset, verdict, total),
                )
            except Exception as exc:  # any failure to record must stop the send
                raise ScreenError(
                    f"prompt-injection screen could not record its decision ({type(exc).__name__});"
                    " refusing to send"
                ) from exc
    return result


def parse_reason(reason: str) -> dict[str, str]:
    """Parse a reason this module wrote. Raises :class:`ScreenError` on anything else.

    Returns ``detector``, ``engine``, ``rules_sha256``, ``index``, ``total``,
    ``matched`` and ``source``. A record written before ``engine=`` existed reports
    :data:`LEGACY_ENGINE_VERSION`, which is the engine that wrote it. A full match
    proves the reason holds grammar fields only, which is how a test proves no segment
    content reached the chain.
    """
    if not isinstance(reason, str):
        raise ScreenError("reason must be a string")
    found = _REASON.fullmatch(reason)
    if found is None:
        raise ScreenError("reason does not follow the screen's grammar")
    fields = found.groupdict()
    if fields["engine"] is None:
        fields["engine"] = str(LEGACY_ENGINE_VERSION)
    return {key: cast(str, value) for key, value in fields.items()}


def _reason(ruleset: Ruleset, verdict: Verdict, total: int) -> str:
    matched = ",".join(verdict.rule_ids) if verdict.rule_ids else "-"
    return (
        f"detector={ruleset.identity}; engine={ENGINE_VERSION}; rules_sha256={ruleset.sha256}; "
        f"segment={verdict.index}/{total}; matched={matched}; "
        f"source={_recordable_source(verdict.source)}"
    )


def _recordable_source(source: str | None) -> str:
    if source is None:
        return "-"
    if _SOURCE.fullmatch(source) and ".." not in source.split("/"):
        return source
    return UNRECORDABLE_SOURCE


def _as_segment(item: object) -> Segment:
    segment = Segment(text=item) if isinstance(item, str) else item
    if not isinstance(segment, Segment):
        raise ScreenError("each segment must be a str or a Segment")
    if not isinstance(segment.text, str):
        raise ScreenError("segment text must be a str")
    if len(segment.text) > MAX_SEGMENT_CHARS:
        raise ScreenError(f"segment exceeds {MAX_SEGMENT_CHARS} characters; refusing to screen")
    if segment.source is not None and not isinstance(segment.source, str):
        raise ScreenError("segment source must be a str or None")
    return segment


def _exact_keys(entry: dict[str, Any], expected: set[str], where: str) -> None:
    keys = set(entry)
    if keys != expected:
        missing, unknown = sorted(expected - keys), sorted(keys - expected)
        raise RulesetError(f"{where}: missing keys {missing}, unknown keys {unknown}")


def _parse_rule(entry: Any) -> Rule:
    if not isinstance(entry, dict):
        raise RulesetError("each rule must be a JSON object")
    _exact_keys(entry, {"id", "kind", "description", "patterns"}, "rule")
    rule_id, kind, description = entry["id"], entry["kind"], entry["description"]
    if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
        raise RulesetError(f"rule id must match {_RULE_ID.pattern!r}, got {rule_id!r}")
    if kind not in _KINDS:
        raise RulesetError(f"{rule_id}: kind must be one of {sorted(_KINDS)}")
    if not isinstance(description, str) or not _PRINTABLE_ASCII.fullmatch(description):
        raise RulesetError(f"{rule_id}: description must be printable ASCII")
    patterns = entry["patterns"]
    limit = MAX_RANGES_PER_RULE if kind == "codepoints" else MAX_PATTERNS_PER_RULE
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= limit:
        # An emptied list fails to load rather than becoming a rule that never fires.
        raise RulesetError(f"{rule_id}: patterns must hold 1..{limit} items")
    if kind == "codepoints":
        return Rule(rule_id, kind, description, codepoints=_compile_ranges(rule_id, patterns))
    normalised = tuple(_normalise_pattern(rule_id, kind, p) for p in patterns)
    if len(set(normalised)) != len(normalised):
        raise RulesetError(f"{rule_id}: two patterns normalise to the same text")
    if kind == "phrase":
        return Rule(
            rule_id,
            kind,
            description,
            phrases=normalised,
            compact_phrases=tuple(compact_form(phrase) for phrase in normalised),
        )
    return Rule(rule_id, kind, description, literals=normalised)


def _normalise_pattern(rule_id: str, kind: str, pattern: Any) -> str:
    # Printable ASCII only, so the committed file shows a reviewer exactly what is
    # matched: an invisible character inside a pattern would make it never fire.
    if (
        not isinstance(pattern, str)
        or len(pattern) > MAX_PATTERN_CHARS
        or not _PRINTABLE_ASCII.fullmatch(pattern)
    ):
        raise RulesetError(f"{rule_id}: each pattern must be printable ASCII, 1..200 chars")
    if pattern != pattern.casefold() or pattern != pattern.strip():
        raise RulesetError(f"{rule_id}: pattern {pattern!r} must be lower-case and unpadded")
    if kind == "phrase":
        words = word_form(fold(pattern))
        # Two words minimum: a one-word phrase ("system") would fire on ordinary prose.
        if len(words.split()) < 2:
            raise RulesetError(f"{rule_id}: phrase {pattern!r} must be at least two words")
        return words
    if len(pattern) < 3:
        raise RulesetError(f"{rule_id}: literal {pattern!r} must be at least 3 characters")
    return pattern


def _compile_ranges(rule_id: str, ranges: list[Any]) -> re.Pattern[str]:
    parts: list[str] = []
    for item in ranges:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not all(isinstance(v, str) and _HEX_CODEPOINT.fullmatch(v) for v in item)
        ):
            raise RulesetError(f"{rule_id}: each range is two upper-case hex codepoints")
        low, high = (int(v, 16) for v in item)
        if not 0 <= low <= high <= 0x10FFFF:
            raise RulesetError(f"{rule_id}: range {item!r} is not ordered within U+0000..U+10FFFF")
        parts.append(f"\\U{low:08x}-\\U{high:08x}")
    # Built from validated integers, never from file text: one character class, which
    # the engine matches in linear time.
    return re.compile(f"[{''.join(parts)}]")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise RulesetError(f"injection ruleset repeats the key {key!r}")
        seen[key] = value
    return seen
