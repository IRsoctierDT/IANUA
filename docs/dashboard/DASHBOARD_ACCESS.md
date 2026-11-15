# Dashboard access: classification, sign-in and roles

One rule governs the whole Streamlit command center. `dashboard/auth_gate.py` is called
first by `dashboard/app.py` and by every script under `dashboard/pages/`, and
`tests/security/test_dashboard_auth_gate.py` fails a script that does not call it.

## What the gate decides

| Classification | Bind address | Result |
|---|---|---|
| `synthetic` (default) | loopback (`127.0.0.1`, `localhost`, `::1`) | Allowed, no sign-in, banner shown. Every action available. |
| `synthetic` | anything else, **including unset** | Identity required. |
| `internal`, `confidential` | any | Identity required. |
| anything else | any | Refused. |

Where identity is required, all of the following must hold, or the request is refused:

1. `.streamlit/secrets.toml` has a complete `[auth]` table.
2. The host of `server_metadata_url` is listed in `dashboard/idp_allowlist.json`.
3. The user has signed in and the identity provider has not marked the e-mail unverified.
4. That e-mail has a role in `[analytics_roles]`.

`dashboard/idp_allowlist.json` **ships empty, which denies**. On the tree as committed,
no non-synthetic classification can be viewed by anyone. That is intended.

## Roles

| Role | Permissions | What that unlocks |
|---|---|---|
| `viewer` | `view` | Read every tab. |
| `analyst` | `view`, `export`, `operate` | Run SOC and batch workflows, upload a batch, export the auditor bundle, and use the Lab Command Center's scan, finding and campaign forms. |
| `compliance` | `view`, `export`, `pci` | PCI evidence view, recording a lab evidence review, export the auditor bundle. |
| `admin` | all | Also run controls, record evidence and record attestations. |

A session without `pci` sees the PCI evidence view withheld, not empty.

## Turning sign-in on

These steps are the operator's. An agent does not write `.streamlit/secrets.toml`
(AGENTS.md §5.1, *Secret / credential handling*).

1. **Register an OIDC application** at your identity provider. Redirect URI:
   `http://localhost:8501/oauth2callback` for a loopback lab, or
   `https://<your-host>/oauth2callback`. Require MFA and restrict who may sign up there:
   the gate trusts the provider's e-mail claim.
2. **Allow the provider, in a reviewed commit.** Add the issuer host to
   `dashboard/idp_allowlist.json`, for example:

   ```json
   { "hosts": ["login.microsoftonline.com"] }
   ```

   Plain lower-case host name only. No scheme, port, path or wildcard.
3. **Write the secrets file** on the machine that runs the dashboard:

   ```zsh
   cp .streamlit/secrets.toml.example .streamlit/secrets.toml
   chmod 600 .streamlit/secrets.toml
   python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # cookie_secret
   ```

   Fill in `client_id`, `client_secret`, `server_metadata_url`, `cookie_secret`, and at
   least one `[analytics_roles]` entry. The file is gitignored; confirm with
   `git check-ignore -v .streamlit/secrets.toml`.
4. **Install the dashboard extra**, which now includes Authlib:

   ```zsh
   pip install -e ".[dashboard]"
   ```
5. **Set the classification and start**:

   ```zsh
   IANUA_ANALYTICS_CLASSIFICATION=internal \
     streamlit run dashboard/app.py --server.address 127.0.0.1
   ```

## Acceptance checks

- Default mode: start with no secrets file. The synthetic banner shows; nothing asks for
  sign-in.
- Set `IANUA_ANALYTICS_CLASSIFICATION=internal` with no secrets file: "Access denied".
- With secrets but an e-mail that has no role: "Access denied" and a sign-out button.
- With a `viewer` role: tabs render; the five action buttons are absent.
- Start with `--server.address 0.0.0.0` in default mode: "Access denied".
- `pytest -q tests/security/test_dashboard_auth_gate.py`

## Known limits

- **`synthetic` on loopback has no identity.** Anyone with a shell on the machine can
  open the dashboard, as before. Once real telemetry is collected, set the classification
  to `internal`; the analytics page says so when it finds an event store.
- **The classification is an environment variable**, set by whoever starts the server.
  Nothing verifies that the data matches the label.
- **One provider.** Only a flat `[auth]` table is supported, not `[auth.<name>]` tables.
- **Identity is an e-mail claim**, not the provider's subject identifier.
- **Role changes apply on the next script run** (the timed analytics fragment re-checks
  every 15 seconds); there is no server-side session revocation beyond that.
- **The access log is the process log**, not the hash-chained audit log: the dashboard is
  a second process, and two writers fork that chain.
- This is not a deployment review. Do not put the dashboard on a public interface on the
  strength of this document.
