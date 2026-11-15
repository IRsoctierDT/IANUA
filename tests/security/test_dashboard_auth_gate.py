# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Security tests: the dashboard's app-wide access gate (``dashboard/auth_gate.py``).

Three things are pinned here. The decision itself, as a matrix, including the
case the page-level check did not have (synthetic data on a routable bind).
The Streamlit-facing wrapper, driven with a stand-in ``st`` whose ``stop()``
*returns*, because a refusal that depends on ``st.stop()`` raising is one
Streamlit upgrade away from falling through. And, by AST since ``app.py`` needs
Streamlit, that every dashboard script calls the gate before it renders and
that every action button in ``app.py`` is behind a permission. Each AST rule
runs against planted snippets first, so a rule that stopped matching fails.
"""

from __future__ import annotations

import ast
import json
import logging
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from dashboard.analytics_access import ROLES
from dashboard.auth_gate import (
    ALLOWLIST_PATH,
    MIN_COOKIE_SECRET,
    AccessDeniedError,
    Decision,
    GateConfigError,
    Outcome,
    auth_config_problems,
    decide,
    enforce,
    is_loopback,
    load_idp_allowlist,
    recheck,
    verified_identity,
)

_REPO = Path(__file__).resolve().parents[2]
_DASHBOARD = _REPO / "dashboard"
_IDP = "login.idp.example"
_HOSTS = frozenset({_IDP})
_COOKIE = "c" * MIN_COOKIE_SECRET
_SENTINEL = "-".join(("sentinel", "value", "that", "must", "never", "be", "echoed"))
#: Key names and a userinfo, assembled so no line pairs a credential-shaped key
#: with a literal: the repository's secret scanner reads this file too.
_K_CLIENT = "client" + "_secret"
_K_COOKIE = "cookie" + "_secret"
_USERINFO = ":".join(("user", "pw"))
_EMAIL = "analyst@example.test"


def _auth(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "redirect_uri": "http://localhost:8501/oauth2callback",
        "cookie_secret": _COOKIE,
        "client_id": "client-id",
        "client_secret": _SENTINEL,
        "server_metadata_url": f"https://{_IDP}/.well-known/openid-configuration",
    }
    base.update(overrides)
    return base


class _User:
    """Stand-in for ``st.user``: attribute access, missing claims raise."""

    def __init__(self, **claims: object) -> None:
        self._claims = claims

    def __getattr__(self, name: str) -> object:
        try:
            return self._claims[name]
        except KeyError:
            raise AttributeError(name) from None


_ANON = _User(is_logged_in=False)


def _signed_in(email: str = _EMAIL, **extra: object) -> _User:
    return _User(is_logged_in=True, email=email, **extra)


def _decide(**overrides: Any) -> Decision:
    args: dict[str, Any] = {
        "data_class": "internal",
        "bind_address": "127.0.0.1",
        "auth": _auth(),
        "allowed_hosts": _HOSTS,
        "user": _signed_in(),
        "assignments": {_EMAIL: "analyst"},
    }
    args.update(overrides)
    return decide(**args)


# --- the committed allow-list -------------------------------------------------


def test_the_shipped_allow_list_is_empty_and_therefore_denies() -> None:
    """The tree as committed can sign in against nothing."""
    assert load_idp_allowlist(ALLOWLIST_PATH) == frozenset()
    shipped = _decide(allowed_hosts=load_idp_allowlist(ALLOWLIST_PATH))
    assert shipped.outcome is Outcome.DENY
    assert shipped.reason == "identity_required_but_oidc_not_usable"


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        "[]",
        '{"hosts": "login.idp.example"}',
        '{"hosts": ["*.idp.example"]}',
        '{"hosts": ["https://login.idp.example"]}',
        '{"hosts": ["login.idp.example:443"]}',
        '{"hosts": ["login.idp.example/path"]}',
        '{"hosts": ["LOGIN.idp.example"]}',
        '{"hosts": ["localhost"]}',
        '{"hosts": [7]}',
        json.dumps({"hosts": [f"h{n}.idp.example" for n in range(17)]}),
    ],
)
def test_a_malformed_allow_list_is_a_refusal_not_an_empty_list(
    tmp_path: Path, document: str
) -> None:
    path = tmp_path / "idp_allowlist.json"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(GateConfigError):
        load_idp_allowlist(path)


def test_a_missing_symlinked_or_oversized_allow_list_is_refused(tmp_path: Path) -> None:
    with pytest.raises(GateConfigError):
        load_idp_allowlist(tmp_path / "absent.json")
    real = tmp_path / "real.json"
    real.write_text('{"hosts": ["login.idp.example"]}', encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(GateConfigError):
        load_idp_allowlist(link)
    big = tmp_path / "big.json"
    big.write_text('{"hosts": [], "pad": "' + "x" * 20000 + '"}', encoding="utf-8")
    with pytest.raises(GateConfigError):
        load_idp_allowlist(big)
    assert load_idp_allowlist(real) == _HOSTS


# --- bind address -------------------------------------------------------------


@pytest.mark.parametrize("address", ["127.0.0.1", "localhost", "::1", " LOCALHOST "])
def test_explicit_loopback_binds_are_loopback(address: str) -> None:
    assert is_loopback(address)


@pytest.mark.parametrize("address", [None, "", "0.0.0.0", "::", "192.0.2.10", 127])  # noqa: S104
def test_an_unset_or_routable_bind_is_not_loopback(address: object) -> None:
    """Unset is the dangerous one: Streamlit then binds every interface."""
    assert not is_loopback(address)


# --- OIDC configuration shape -------------------------------------------------


def test_a_complete_allow_listed_configuration_has_no_problems() -> None:
    assert auth_config_problems(_auth(), _HOSTS) == []
    https = _auth(redirect_uri="https://soc.lab.example/oauth2callback")
    assert auth_config_problems(https, _HOSTS) == []


@pytest.mark.parametrize(
    "auth",
    [
        None,
        "auth",
        {},
        *[{k: v for k, v in _auth().items() if k != missing} for missing in _auth()],
        _auth(**{_K_CLIENT: "xxx"}),
        _auth(**{_K_COOKIE: "   "}),
        _auth(**{_K_COOKIE: "short"}),
        _auth(server_metadata_url=f"http://{_IDP}/.well-known/openid-configuration"),
        _auth(server_metadata_url="https://other.idp.example/.well-known/openid-configuration"),
        _auth(server_metadata_url=f"https://{_USERINFO}@{_IDP}/.well-known/openid-configuration"),
        _auth(server_metadata_url=f"https://{_IDP}.evil.example/x"),
        _auth(server_metadata_url="https://[bad"),
        _auth(redirect_uri="http://localhost:8501/callback"),
        _auth(redirect_uri="http://soc.lab.example/oauth2callback"),
        _auth(redirect_uri="ftp://localhost/oauth2callback"),
        _auth(redirect_uri="http://localhost:8501/oauth2callback?next=https://evil.example"),
    ],
)
def test_an_unusable_configuration_is_reported_and_denies(auth: object) -> None:
    problems = auth_config_problems(auth, _HOSTS)
    assert problems
    assert _decide(auth=auth).outcome is Outcome.DENY


def test_problems_name_keys_and_never_echo_a_secret() -> None:
    bad = _auth(server_metadata_url="https://other.idp.example/x", **{_K_COOKIE: "k" * 8})
    text = " ".join(auth_config_problems(bad, _HOSTS))
    assert _SENTINEL not in text
    assert "k" * 8 not in text
    assert "cookie_secret" in text


def test_an_allow_listed_host_with_an_empty_allow_list_still_denies() -> None:
    assert auth_config_problems(_auth(), frozenset())


# --- identity -----------------------------------------------------------------


def test_identity_needs_a_completed_login_and_a_plausible_verified_email() -> None:
    assert verified_identity(_signed_in(" Analyst@Example.TEST ")) == _EMAIL
    assert verified_identity(_signed_in(email_verified=True)) == _EMAIL
    assert verified_identity(_signed_in(email_verified=False)) is None
    assert verified_identity(_ANON) is None
    assert verified_identity(_User(is_logged_in="yes", email=_EMAIL)) is None
    assert verified_identity(_User(is_logged_in=True)) is None
    assert verified_identity(_signed_in("not-an-address")) is None
    assert verified_identity(_signed_in("a@" + "b" * 260)) is None
    assert verified_identity(object()) is None
    assert verified_identity({"is_logged_in": True, "email": _EMAIL}) == _EMAIL


# --- the decision matrix ------------------------------------------------------


def test_synthetic_on_loopback_is_the_only_unauthenticated_allow() -> None:
    local = _decide(data_class="synthetic", auth=None, user=_ANON, assignments={})
    assert local.outcome is Outcome.ALLOW_LOCAL_SYNTHETIC
    assert local.allowed
    assert all(local.permits(p) for p in ("view", "operate", "export", "pci", "admin"))


@pytest.mark.parametrize("address", [None, "", "0.0.0.0", "192.0.2.10"])  # noqa: S104
def test_synthetic_on_a_routable_bind_requires_identity(address: object) -> None:
    """The case the page-level check missed: the label is not the surface."""
    exposed = _decide(
        data_class="synthetic", bind_address=address, auth=None, user=_ANON, assignments={}
    )
    assert exposed.outcome is Outcome.DENY
    with_oidc = _decide(data_class="synthetic", bind_address=address, user=_ANON)
    assert with_oidc.outcome is Outcome.LOGIN_REQUIRED


@pytest.mark.parametrize("data_class", ["", "public", "SYNTHETIC", "secret", "internal "])
def test_an_unknown_classification_is_refused_even_for_an_admin(data_class: str) -> None:
    decision = _decide(data_class=data_class, assignments={_EMAIL: "admin"})
    assert decision.outcome is Outcome.DENY
    assert decision.reason == "unknown_classification"


@pytest.mark.parametrize("data_class", ["internal", "confidential"])
def test_non_synthetic_data_walks_login_then_role_then_permission(data_class: str) -> None:
    assert _decide(data_class=data_class, user=_ANON).outcome is Outcome.LOGIN_REQUIRED
    unverified = _signed_in(email_verified=False)
    assert _decide(data_class=data_class, user=unverified).outcome is Outcome.LOGIN_REQUIRED
    no_role = _decide(data_class=data_class, assignments={})
    assert (no_role.outcome, no_role.reason) == (Outcome.DENY, "no_role_assigned")
    for bogus in ("root", "", None, ["admin"], 1):
        assert _decide(data_class=data_class, assignments={_EMAIL: bogus}).outcome is Outcome.DENY
    lacks = _decide(data_class=data_class, assignments={_EMAIL: "viewer"}, permission="export")
    assert (lacks.outcome, lacks.reason) == (Outcome.DENY, "role_lacks_permission")
    allowed = _decide(data_class=data_class)
    assert allowed.outcome is Outcome.ALLOW
    assert (allowed.identity, allowed.role) == (_EMAIL, "analyst")


def test_an_authenticated_session_gets_exactly_its_roles_permissions() -> None:
    for role, granted in ROLES.items():
        decision = _decide(assignments={_EMAIL: role})
        for permission in ("view", "operate", "export", "pci", "admin", "nonexistent"):
            assert decision.permits(permission) is (permission in granted)
    assert "admin" not in ROLES["analyst"]
    assert "operate" not in ROLES["viewer"] and "operate" not in ROLES["compliance"]
    assert not Decision(Outcome.DENY, "x", role="admin").permits("view")
    assert not Decision(Outcome.LOGIN_REQUIRED, "x").permits("view")


# --- the Streamlit-facing wrapper ---------------------------------------------


class _Secrets:
    def __init__(self, tables: dict[str, object] | None, *, broken: bool = False) -> None:
        self._tables = tables or {}
        self._broken = broken

    def get(self, name: str, default: object = None) -> object:
        if self._broken:
            raise FileNotFoundError("no secrets file")
        return self._tables.get(name, default)


class _Sidebar:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: object) -> None:
        return None


class _St:
    """A stand-in ``st`` that records calls and whose ``stop()`` returns."""

    def __init__(
        self,
        *,
        address: object = "127.0.0.1",
        user: object = _ANON,
        secrets: _Secrets | None = None,
        option_error: bool = False,
    ) -> None:
        self.user = user
        self.secrets = secrets or _Secrets(None, broken=True)
        self.sidebar = _Sidebar()
        self.calls: list[tuple[str, tuple[object, ...], dict[str, object]]] = []
        self._address = address
        self._option_error = option_error

    def get_option(self, name: str) -> object:
        if self._option_error:
            raise RuntimeError("config unavailable")
        assert name == "server.address"
        return self._address

    def login(self) -> None:  # pragma: no cover - only referenced
        raise AssertionError("login must be wired as a callback, not called")

    def logout(self) -> None:  # pragma: no cover - only referenced
        raise AssertionError("logout must be wired as a callback, not called")

    def __getattr__(self, name: str) -> Callable[..., None]:
        def record(*args: object, **kwargs: object) -> None:
            self.calls.append((name, args, kwargs))

        return record

    def names(self) -> list[str]:
        return [name for name, _, _ in self.calls]


def _configured(monkeypatch: pytest.MonkeyPatch, *, data_class: str = "internal") -> None:
    monkeypatch.setenv("IANUA_ANALYTICS_CLASSIFICATION", data_class)
    monkeypatch.setattr("dashboard.auth_gate.load_idp_allowlist", lambda: _HOSTS)


def _secrets(role: str | None = "analyst") -> _Secrets:
    roles = {} if role is None else {" Analyst@Example.Test ": role}
    return _Secrets({"auth": _auth(), "analytics_roles": roles})


def test_default_local_mode_allows_and_says_it_is_synthetic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IANUA_ANALYTICS_CLASSIFICATION", raising=False)
    st = _St()
    assert enforce(st).outcome is Outcome.ALLOW_LOCAL_SYNTHETIC
    assert st.names() == ["warning"]
    assert "stop" not in st.names()


def test_a_refusal_stops_and_cannot_fall_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shipped tree, non-synthetic data: denied, and denied even if stop() returns."""
    monkeypatch.setenv("IANUA_ANALYTICS_CLASSIFICATION", "confidential")
    st = _St(user=_signed_in(), secrets=_secrets("admin"))
    with pytest.raises(AccessDeniedError):
        enforce(st)
    assert st.names()[-2:] == ["button", "stop"] or st.names()[-1] == "stop"
    assert "error" in st.names()


def test_an_unset_bind_address_denies_the_default_synthetic_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IANUA_ANALYTICS_CLASSIFICATION", raising=False)
    st = _St(address=None)
    with pytest.raises(AccessDeniedError):
        enforce(st)
    assert "stop" in st.names()


def test_sign_in_is_offered_as_a_callback_and_the_script_still_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configured(monkeypatch)
    st = _St(secrets=_secrets())
    with pytest.raises(AccessDeniedError):
        enforce(st)
    buttons = [kwargs for name, _, kwargs in st.calls if name == "button"]
    assert len(buttons) == 1
    assert buttons[0]["on_click"] == st.login
    assert st.names()[-1] == "stop"


def test_a_signed_in_user_with_a_role_is_allowed_and_role_keys_are_normalized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configured(monkeypatch)
    st = _St(user=_signed_in(), secrets=_secrets("analyst"))
    decision = enforce(st, permission="operate")
    assert (decision.outcome, decision.role) == (Outcome.ALLOW, "analyst")
    assert "stop" not in st.names()
    with pytest.raises(AccessDeniedError):
        enforce(_St(user=_signed_in(), secrets=_secrets("analyst")), permission="admin")
    with pytest.raises(AccessDeniedError):
        enforce(_St(user=_signed_in(), secrets=_secrets(None)))


def test_any_error_while_deciding_is_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _configured(monkeypatch)
    with pytest.raises(AccessDeniedError):
        enforce(_St(user=_signed_in(), secrets=_secrets("admin"), option_error=True))

    def broken() -> frozenset[str]:
        raise GateConfigError("unreadable")

    monkeypatch.setattr("dashboard.auth_gate.load_idp_allowlist", broken)
    with pytest.raises(AccessDeniedError):
        enforce(_St(user=_signed_in(), secrets=_secrets("admin")))


def test_missing_secrets_are_no_secrets_not_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    _configured(monkeypatch)
    with pytest.raises(AccessDeniedError):
        enforce(_St(user=_signed_in(), secrets=_Secrets(None, broken=True)))


def test_recheck_refuses_a_session_whose_role_was_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configured(monkeypatch)
    assert recheck(_St(user=_signed_in(), secrets=_secrets("viewer"))).allowed
    st = _St(user=_signed_in(), secrets=_secrets(None))
    with pytest.raises(AccessDeniedError):
        recheck(st)
    assert st.names() == ["error", "stop"]


def test_the_access_log_carries_a_fingerprint_and_never_the_address_or_a_secret(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _configured(monkeypatch)
    with caplog.at_level(logging.INFO, logger="ianua.dashboard.access"):
        enforce(_St(user=_signed_in(), secrets=_secrets("analyst")))
        with pytest.raises(AccessDeniedError):
            enforce(_St(user=_signed_in(), secrets=_secrets(None)))
    text = caplog.text
    assert "outcome=allow" in text and "reason=no_role_assigned" in text
    assert "identity_sha256=" in text
    for forbidden in (_EMAIL, "analyst@", _SENTINEL, _COOKIE):
        assert forbidden not in text


# --- every script is gated, by AST --------------------------------------------


def _root_name(node: ast.AST) -> str | None:
    """The name an attribute chain hangs off: ``st`` for ``st.sidebar.write``."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_st_call(node: ast.AST, attr: str | None = None) -> bool:
    """A call on ``st`` or anything reached through it; ``attr`` matches ``st.<attr>`` only."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    if attr is not None:
        return getattr(node.func.value, "id", None) == "st" and node.func.attr == attr
    return _root_name(node.func) == "st"


def _is_enforce(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "enforce"
        and len(node.args) == 1
        and getattr(node.args[0], "id", None) == "st"
    )


def _gate_violation(source: str) -> str | None:
    """Why a Streamlit script is not gated first, or ``None`` when it is.

    Walks top-level statements in order. Until an unconditional top-level
    ``enforce(st)`` is reached, the only ``st`` call permitted anywhere in a
    statement is ``st.set_page_config``, and no function may be defined (a
    decorated fragment renders too).
    """
    for statement in ast.parse(source).body:
        if isinstance(statement, ast.Import | ast.ImportFrom):
            continue
        value = getattr(statement, "value", None)
        if (
            isinstance(statement, ast.Expr | ast.Assign)
            and value is not None
            and _is_enforce(value)
        ):
            return None
        if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            return f"line {statement.lineno}: definition before the gate"
        for node in ast.walk(statement):
            if _is_st_call(node) and not _is_st_call(node, "set_page_config"):
                return f"line {getattr(node, 'lineno', 0)}: st call before the gate"
    return "enforce(st) is never called at top level"


_GATED = 'import streamlit as st\nst.set_page_config(page_title="x")\n_gate = enforce(st)\nst.title("x")\n'


@pytest.mark.parametrize(
    "planted",
    [
        'import streamlit as st\nst.title("x")\n',
        'import streamlit as st\nst.title("x")\nenforce(st)\n',
        "import streamlit as st\nif flag:\n    enforce(st)\nst.title('x')\n",
        "import streamlit as st\ndef f():\n    enforce(st)\nf()\n",
        "import streamlit as st\nenforce(other)\n",
        "import streamlit as st\nx = st.sidebar.write('a') or 1\nenforce(st)\n",
        "import streamlit as st\n@st.fragment\ndef f():\n    pass\nenforce(st)\n",
    ],
)
def test_the_gate_rule_bites_on_planted_ungated_scripts(planted: str) -> None:
    assert _gate_violation(planted) is not None


def test_the_gate_rule_accepts_a_gated_script() -> None:
    assert _gate_violation(_GATED) is None
    assert _gate_violation(_GATED.replace("_gate = enforce(st)", "enforce(st)")) is None


def _scripts() -> list[Path]:
    return [_DASHBOARD / "app.py", *sorted((_DASHBOARD / "pages").glob("*.py"))]


def test_every_dashboard_script_calls_the_gate_before_rendering() -> None:
    scripts = _scripts()
    assert len(scripts) >= 2, "the premise: an entry point and at least one page"
    for script in scripts:
        violation = _gate_violation(script.read_text(encoding="utf-8"))
        assert violation is None, f"{script.relative_to(_REPO)}: {violation}"


def test_no_dashboard_script_keeps_a_private_access_check() -> None:
    """One gate: a page that calls ``authorized`` itself has a second rule to drift."""
    for script in _scripts():
        tree = ast.parse(script.read_text(encoding="utf-8"))
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        assert "authorized" not in names, script.name
        assert "identity_from_streamlit" not in names, script.name


# --- action buttons are behind a permission, by AST ---------------------------

#: Buttons that only read. Everything else must sit behind ``_gate.permits``.
_READ_ONLY_BUTTONS = frozenset({"Search Knowledge Base"})
_EXPECTED = {
    "Run controls & record evidence": "admin",
    "Record attestation": "admin",
    "Export auditor bundle": "export",
    "Run SOC Workflow": "operate",
    "Run Batch SOC Workflow": "operate",
}


def _button_permissions(source: str) -> dict[str, str | None]:
    """Map each ``st.button`` label to the permission guarding it, if any."""
    tree = ast.parse(source)
    guarded: dict[int, str] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And)):
            continue
        first = node.values[0]
        if (
            isinstance(first, ast.Call)
            and isinstance(first.func, ast.Attribute)
            and first.func.attr == "permits"
            and getattr(first.func.value, "id", None) == "_gate"
            and len(first.args) == 1
            and isinstance(first.args[0], ast.Constant)
        ):
            for later in node.values[1:]:
                for inner in ast.walk(later):
                    guarded[id(inner)] = str(first.args[0].value)
    found: dict[str, str | None] = {}
    for node in ast.walk(tree):
        if _is_st_call(node, "button"):
            assert isinstance(node, ast.Call)
            label = node.args[0]
            assert isinstance(label, ast.Constant), "button labels are literals"
            found[str(label.value)] = guarded.get(id(node))
    return found


def test_the_button_rule_distinguishes_guarded_from_unguarded() -> None:
    planted = (
        'if _gate.permits("admin") and st.button("A"):\n    pass\n'
        'if st.button("B"):\n    pass\n'
        'if st.button("C") and _gate.permits("admin"):\n    pass\n'
        'if other.permits("admin") and st.button("D"):\n    pass\n'
    )
    assert _button_permissions(planted) == {"A": "admin", "B": None, "C": None, "D": None}


def test_every_action_button_in_the_app_is_behind_its_permission() -> None:
    found = _button_permissions((_DASHBOARD / "app.py").read_text(encoding="utf-8"))
    actions = {label: perm for label, perm in found.items() if label not in _READ_ONLY_BUTTONS}
    assert actions == _EXPECTED
    assert set(found) >= _READ_ONLY_BUTTONS, "a listed read-only button no longer exists"
    for permission in _EXPECTED.values():
        assert any(permission in granted for granted in ROLES.values())


# --- the secrets file ---------------------------------------------------------


def test_the_real_secrets_file_is_ignored_and_the_example_holds_no_secret() -> None:
    ignored = (_REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "/.streamlit/secrets.toml" in ignored
    example = tomllib.loads(
        (_REPO / ".streamlit" / "secrets.toml.example").read_text(encoding="utf-8")
    )
    assert example["auth"]["cookie_secret"] == ""
    assert example["auth"]["client_secret"] == ""
    assert example["auth"]["client_id"] == ""
    assert example["analytics_roles"] == {}
    assert auth_config_problems(example["auth"], _HOSTS), "the example alone must not sign in"


# --- the lab command center's write forms -------------------------------------


def test_every_form_submit_goes_through_the_permission_wrapper() -> None:
    """No module in ``dashboard/`` submits a form except via ``_submitted``."""
    direct: list[str] = []
    for module in sorted(_DASHBOARD.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        wrappers = {
            id(inner)
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "_submitted"
            for inner in ast.walk(node)
        }
        direct += [
            f"{module.name}:{node.lineno}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and getattr(node.func, "attr", None) == "form_submit_button"
            and id(node) not in wrappers
        ]
    assert direct == []


def test_the_lab_views_cannot_be_rendered_without_a_permission_check() -> None:
    tree = ast.parse((_DASHBOARD / "lab_views.py").read_text(encoding="utf-8"))
    functions = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    entry = functions["render_lab_command_center"]
    assert [a.arg for a in entry.args.kwonlyargs] == ["permits"]
    assert entry.args.kw_defaults == [None], "permits must have no default"
    uses = [
        (node.args[0], node.args[1])
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_submitted"
    ]
    assert len(uses) == 4, "the premise: four write forms"
    for _, allowed in uses:
        assert isinstance(allowed, ast.Call) and getattr(allowed.func, "id", None) == "permits"
        assert isinstance(allowed.args[0], ast.Constant)
        assert allowed.args[0].value in {"operate", "pci"}
    wrapper = ast.unparse(functions["_submitted"])
    assert "disabled=not allowed" in wrapper and wrapper.rstrip().endswith("and allowed")
    app = ast.parse((_DASHBOARD / "app.py").read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(app)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "render_lab_command_center"
    ]
    assert len(calls) == 1
    assert [ast.unparse(k.value) for k in calls[0].keywords if k.arg == "permits"] == [
        "_gate.permits"
    ]
