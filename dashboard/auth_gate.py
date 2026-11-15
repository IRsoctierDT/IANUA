# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""App-wide, fail-closed access gate for the Streamlit command center.

Every Streamlit script in ``dashboard/`` (``app.py`` and each file under
``pages/``) calls :func:`enforce` before it renders anything. One gate, so a
new page cannot ship with a weaker rule than the rest, and
``tests/security/test_dashboard_auth_gate.py`` asserts by AST that each script
does call it first.

The decision, in the order it is taken:

1. An unknown data classification is refused.
2. **Identity is required** when the data is not synthetic *or* the server is
   not bound to loopback. The second half is the part the page-level check did
   not have: ``synthetic`` on a routable interface is an unauthenticated
   network surface whatever the data is called, and Streamlit binds every
   interface when ``server.address`` is unset.
3. Where identity is required, the OIDC configuration must be complete and its
   issuer host must be in the committed allow-list ``idp_allowlist.json``,
   which **ships empty and therefore denies**. That is the repository's
   existing shape for egress (AGENTS.md §5): the secrets file names the
   destination, the committed file grants it, and neither alone is enough. A
   reviewer sees the identity provider in a diff.
4. A signed-in user needs a role from the server-side ``[analytics_roles]``
   table. No browser-supplied value is consulted anywhere.

Security considerations:

* This module never reads, stores or logs a credential. ``client_secret`` and
  ``cookie_secret`` are checked for presence and shape only, and the operator
  writes them into the gitignored ``.streamlit/secrets.toml`` (AGENTS.md §5.1,
  "Human performs; agent never stores").
* Decisions are logged with a truncated SHA-256 of the identity, not the
  e-mail address, so the log does not become a list of people.
* Identity is the IdP-asserted e-mail. An IdP that reports
  ``email_verified = false`` is refused; one that omits the claim is accepted,
  because several enterprise IdPs do. Restrict sign-up at the IdP.
* Not a replacement for network isolation, IdP MFA or a deployment review.

Streamlit is not imported here: the module is exercised without it, and the
``st`` object is passed in by the caller.
"""

from __future__ import annotations

import enum
import hashlib
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import urlsplit

from dashboard.analytics_access import ROLES, classification

_LOG = logging.getLogger("ianua.dashboard.access")

#: Committed list of identity-provider hosts this dashboard may sign in against.
ALLOWLIST_PATH = Path(__file__).with_name("idp_allowlist.json")
#: The classifications the platform knows. Anything else is refused.
CLASSIFICATIONS = frozenset({"synthetic", "internal", "confidential"})
#: Bind addresses that do not leave the machine.
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
#: Streamlit signs its identity cookie with this; a short one is guessable.
MIN_COOKIE_SECRET = 32
#: Upper bounds, so a hostile or damaged file cannot make the gate do real work.
MAX_ALLOWLIST_BYTES = 16 * 1024
MAX_ALLOWLIST_HOSTS = 16
_REQUIRED_AUTH_KEYS = (
    "redirect_uri",
    "cookie_secret",
    "client_id",
    "client_secret",
    "server_metadata_url",
)
_PLACEHOLDERS = frozenset({"", "xxx", "changeme", "change-me", "todo", "replace-me"})
_HOST = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$")
_CALLBACK_PATH = "/oauth2callback"


class GateConfigError(ValueError):
    """The committed allow-list is unreadable or malformed. Always a denial."""


class AccessDeniedError(RuntimeError):
    """Raised if a script somehow continues past a refusal. Never caught here."""


class Outcome(enum.Enum):
    """What the gate decided."""

    ALLOW_LOCAL_SYNTHETIC = "allow_local_synthetic"
    ALLOW = "allow"
    LOGIN_REQUIRED = "login_required"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    """A gate decision and what it rests on.

    ``reason`` is a fixed vocabulary for logs and tests; it is never shown to
    a browser, which receives a generic message.
    """

    outcome: Outcome
    reason: str
    identity: str | None = None
    role: str | None = None

    @property
    def allowed(self) -> bool:
        """True only for the two allowing outcomes."""
        return self.outcome in {Outcome.ALLOW, Outcome.ALLOW_LOCAL_SYNTHETIC}

    def permits(self, permission: str) -> bool:
        """Whether this session may use ``permission``.

        The local synthetic operator keeps every action the loopback-only
        dashboard always offered: there is no identity to hang a narrower role
        on, and pretending otherwise would be a control that is not there. An
        authenticated session gets exactly its role's permissions.
        """
        if self.outcome is Outcome.ALLOW_LOCAL_SYNTHETIC:
            return True
        if self.outcome is Outcome.ALLOW and self.role is not None:
            return permission in ROLES.get(self.role, frozenset())
        return False


def load_idp_allowlist(path: Path = ALLOWLIST_PATH) -> frozenset[str]:
    """Return the committed identity-provider hosts, lower-cased.

    Raises :class:`GateConfigError` on anything other than a small regular
    JSON file of the form ``{"hosts": ["login.example.org"]}`` whose entries
    are plain host names. No wildcard, scheme, port or path is accepted: an
    entry names one host or it is refused.
    """
    try:
        if path.is_symlink() or not path.is_file():
            raise GateConfigError("allow-list is missing or not a regular file")
        if path.stat().st_size > MAX_ALLOWLIST_BYTES:
            raise GateConfigError("allow-list is too large")
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateConfigError("allow-list is unreadable") from exc
    hosts = document.get("hosts") if isinstance(document, dict) else None
    if not isinstance(hosts, list) or len(hosts) > MAX_ALLOWLIST_HOSTS:
        raise GateConfigError("allow-list must hold a short 'hosts' list")
    cleaned: set[str] = set()
    for host in hosts:
        if not isinstance(host, str) or not _HOST.fullmatch(host):
            raise GateConfigError("allow-list entry is not a plain lower-case host name")
        cleaned.add(host)
    return frozenset(cleaned)


def is_loopback(address: object) -> bool:
    """True only for an explicit loopback bind.

    ``None`` and the empty string are *not* loopback: Streamlit binds every
    interface when ``server.address`` is unset.
    """
    return isinstance(address, str) and address.strip().lower() in LOOPBACK


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def auth_config_problems(auth: object, allowed_hosts: frozenset[str]) -> list[str]:
    """Return why the OIDC configuration cannot be used; empty when it can.

    Checks shape only. The values are the operator's secrets and are neither
    returned nor logged; each problem names a key, never its content.
    """
    if not isinstance(auth, Mapping):
        return ["no [auth] table is configured"]
    problems = [
        f"[auth] {key} is missing or a placeholder"
        for key in _REQUIRED_AUTH_KEYS
        if _text(auth.get(key)).lower() in _PLACEHOLDERS
    ]
    if problems:
        return problems
    if len(_text(auth.get("cookie_secret"))) < MIN_COOKIE_SECRET:
        problems.append(f"[auth] cookie_secret is shorter than {MIN_COOKIE_SECRET} characters")
    try:
        metadata = urlsplit(_text(auth.get("server_metadata_url")))
        redirect = urlsplit(_text(auth.get("redirect_uri")))
        metadata_host = (metadata.hostname or "").lower()
        redirect_host = (redirect.hostname or "").lower()
    except ValueError:
        return [*problems, "[auth] contains a URL that does not parse"]
    if metadata.scheme != "https" or not metadata_host:
        problems.append("[auth] server_metadata_url must be an https URL")
    elif metadata.username is not None or metadata.password is not None:
        problems.append("[auth] server_metadata_url must not carry credentials")
    elif metadata_host not in allowed_hosts:
        problems.append("[auth] identity-provider host is not in dashboard/idp_allowlist.json")
    if redirect.path != _CALLBACK_PATH or redirect.query or redirect.fragment:
        problems.append(f"[auth] redirect_uri must end in {_CALLBACK_PATH}")
    if redirect.scheme == "http":
        if redirect_host not in LOOPBACK:
            problems.append("[auth] redirect_uri may use http only on loopback")
    elif redirect.scheme != "https" or not redirect_host:
        problems.append("[auth] redirect_uri must be an https URL")
    return problems


def _claim(user: object, name: str) -> object:
    """Read one identity claim from Streamlit's user object, or ``None``."""
    try:
        return getattr(user, name)
    except (AttributeError, KeyError, RuntimeError):
        pass
    try:
        return user[name]  # type: ignore[index]
    except (KeyError, TypeError, IndexError, RuntimeError):
        return None


def verified_identity(user: object) -> str | None:
    """Return the signed-in user's e-mail, lower-cased, or ``None``.

    ``None`` unless Streamlit reports a completed login *and* an e-mail *and*
    the IdP has not marked that e-mail unverified.
    """
    if _claim(user, "is_logged_in") is not True:
        return None
    if _claim(user, "email_verified") is False:
        return None
    email = _text(_claim(user, "email")).lower()
    return email if "@" in email and len(email) <= 254 else None


def decide(
    *,
    data_class: str,
    bind_address: object,
    auth: object,
    allowed_hosts: frozenset[str],
    user: object,
    assignments: Mapping[str, object],
    permission: str = "view",
) -> Decision:
    """Decide access for one script run. Pure: no I/O, no Streamlit."""
    if data_class not in CLASSIFICATIONS:
        return Decision(Outcome.DENY, "unknown_classification")
    loopback = is_loopback(bind_address)
    if data_class == "synthetic" and loopback:
        return Decision(Outcome.ALLOW_LOCAL_SYNTHETIC, "synthetic_on_loopback")
    if auth_config_problems(auth, allowed_hosts):
        return Decision(Outcome.DENY, "identity_required_but_oidc_not_usable")
    identity = verified_identity(user)
    if identity is None:
        return Decision(Outcome.LOGIN_REQUIRED, "not_signed_in")
    role = assignments.get(identity)
    if not isinstance(role, str) or role not in ROLES:
        return Decision(Outcome.DENY, "no_role_assigned", identity=identity)
    if permission not in ROLES[role]:
        return Decision(Outcome.DENY, "role_lacks_permission", identity=identity, role=role)
    return Decision(Outcome.ALLOW, "role_permits", identity=identity, role=role)


def _secret_table(st: Any, name: str) -> object:
    """Read one table from Streamlit secrets; ``None`` when there are none."""
    try:
        return st.secrets.get(name)
    except Exception:
        return None


def _normalized_assignments(table: object) -> dict[str, object]:
    if not isinstance(table, Mapping):
        return {}
    return {str(key).strip().lower(): value for key, value in table.items()}


def _fingerprint(identity: str | None) -> str:
    if identity is None:
        return "-"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]


def _refuse(st: Any, decision: Decision) -> NoReturn:
    st.stop()
    raise AccessDeniedError(decision.reason)


def recheck(st: Any, *, permission: str = "view") -> Decision:
    """Re-decide inside a timed fragment; refuse without rendering controls."""
    decision, _ = evaluate(st, permission=permission)
    if not decision.allowed:
        st.error("Access is no longer permitted. Reload the page to sign in.")
        _refuse(st, decision)
    return decision


def evaluate(st: Any, *, permission: str = "view") -> tuple[Decision, str]:
    """Decide and log, rendering nothing. Returns the decision and classification.

    Used by :func:`enforce`, and directly by a fragment that re-runs on a timer:
    a fragment does not re-execute the script, so a session whose role was
    removed would otherwise keep refreshing until the page was reloaded. Any
    unexpected error while deciding is a refusal.
    """
    try:
        data_class = classification()
        decision = decide(
            data_class=data_class,
            bind_address=st.get_option("server.address"),
            auth=_secret_table(st, "auth"),
            allowed_hosts=load_idp_allowlist(),
            user=st.user,
            assignments=_normalized_assignments(_secret_table(st, "analytics_roles")),
            permission=permission,
        )
    except Exception:
        _LOG.exception("access gate could not decide; refusing")
        data_class = "unknown"
        decision = Decision(Outcome.DENY, "gate_error")
    _LOG.info(
        "access outcome=%s reason=%s classification=%s permission=%s role=%s identity_sha256=%s",
        decision.outcome.value,
        decision.reason,
        data_class,
        permission,
        decision.role or "-",
        _fingerprint(decision.identity),
    )
    return decision, data_class


def enforce(st: Any, *, permission: str = "view") -> Decision:
    """Gate the calling script; return only when access is allowed.

    Call it immediately after ``st.set_page_config`` and before anything else
    renders. On a refusal it shows a generic message, calls ``st.stop()`` and,
    should that ever return, raises :class:`AccessDeniedError` so the script
    cannot fall through.
    """
    decision, data_class = evaluate(st, permission=permission)
    if decision.outcome is Outcome.ALLOW_LOCAL_SYNTHETIC:
        st.warning(
            "SYNTHETIC, LOCAL MODE: no sign-in. Do not view organizational or collected "
            "telemetry in this mode; set IANUA_ANALYTICS_CLASSIFICATION and configure sign-in."
        )
        return decision
    if decision.outcome is Outcome.ALLOW:
        with st.sidebar:
            st.caption(f"Signed in · role: {decision.role} · classification: {data_class}")
            st.button("Sign out", key="ianua_sign_out", on_click=st.logout)
        return decision
    if decision.outcome is Outcome.LOGIN_REQUIRED:
        st.info("Sign-in is required to view this dashboard.")
        st.button("Sign in", key="ianua_sign_in", on_click=st.login)
        _refuse(st, decision)
    st.error("Access denied. This dashboard requires sign-in and an assigned role.")
    if decision.identity is not None:
        st.button("Sign out", key="ianua_sign_out", on_click=st.logout)
    _refuse(st, decision)
