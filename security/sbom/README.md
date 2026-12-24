# Software Bill of Materials (SBOM)

> **Purpose:** Machine-readable inventory of every third-party component shipped
> or built into IANUA, with provenance and known
> vulnerability data — for supply-chain transparency, audit, and SCA gating.
> **Risk level:** Low (read-only inventory; contains no secrets or PII).
> **Skill level required:** Intermediate (CycloneDX / SCA familiarity).
> **Deployment complexity:** Low (single script, no services).

---

## Executive Summary

This directory holds a [CycloneDX](https://cyclonedx.org/) SBOM covering the
repository's **two package ecosystems** — Python and npm. The merged document
(`sbom.cdx.json`) inventories **140 components** (140 Python + 0 npm) and, at
generation time, **0 known vulnerabilities** per the public PyPI/OSV advisory
databases.

The canonical SBOM is generated from a **hash-pinned lockfile resolved for the
Linux deployment target on Python 3.12** ([`requirements.lock`](./requirements.lock),
the Linux/3.12 subset of [`uv.lock`](../../uv.lock)). It therefore includes the
NVIDIA CUDA runtime stack that `torch` pulls in on Linux (`nvidia-*`, `triton`) —
real, shipped, security-relevant components a macOS resolution would omit. The
SBOM is generated with `pip-audit --disable-pip`, which reads the pinned file
directly (no resolver), so generation is **deterministic and platform-independent**
and byte-for-byte reproducible for a fixed timestamp. The npm half is currently
**empty**. Its only dependency was the `@google/design.md` dev CLI, which was removed
on 2026-11-24 because it ships with a vulnerable zod compiled into its own bundle,
where no override can reach it (`DESIGN.md` §11). The npm pipeline is kept, so a
dependency added later is inventoried automatically. Declared Python *runtime* deps
are empty.

> A `pip-audit` run against the maintainer's **shared** pyenv environment
> reported 168 vulnerabilities — every one traced to stale/ambient packages
> **not** in this project's declared closure. See [`VULN_TRIAGE.md`](./VULN_TRIAGE.md).

## Objectives

1. Provide an auditor-ready, standards-based component inventory.
2. Attach known-vulnerability data so the SBOM doubles as an SCA snapshot.
3. Keep generation **deterministic, offline (for npm), and reproducible**.

## Artifacts

| File | Format | Scope | Source |
|---|---|---|---|
| `../../uv.lock` | uv lock (TOML) | **source of truth** — universal, hashed, all extras (143 pkgs) | `uv lock` from `pyproject.toml` |
| `requirements.lock` | pip requirements (hashed) | 140 Linux/3.12 deps (every extra: `[dev,dashboard,fuzz]`, incl. CUDA); every hash is one `uv.lock` records | `scripts/refresh_locks.py` (constrained `uv pip compile --no-build`, hashes restricted to `uv.lock`) |
| `requirements-dev.lock` | pip requirements (hashed) | 60 SHA-256 hash-pinned `[dev]` tools | `scripts/refresh_locks.py` (`uv export --extra dev`) |
| `python.cdx.json` | CycloneDX 1.4 | 140 Python components | `pip-audit --disable-pip -r requirements.lock` |
| `npm.cdx.json` | CycloneDX 1.5 | 0 npm components (none declared since 2026-11-24) | `package-lock.json` (offline) |
| `sbom.cdx.json` | CycloneDX 1.5 | **Merged** 140 components | both, via `generate_sbom.py` |

**`uv.lock` (repo root) is the dependency source of truth.** It is the universal,
hashed resolution of `pyproject.toml`; CI fails closed via `uv lock --check` if
`pyproject.toml` changes without re-locking. `requirements-dev.lock` is exported
from it; `requirements.lock` remains a platform-resolved snapshot for the SBOM/SCA
(see [Future Enhancements](#future-enhancements) for migrating it to a uv export).

Every CI job that installs Python tooling installs it from these locks under
`pip install --require-hashes`, so the toolchain that runs with repository access
is tamper-evident, not just version-pinned: the whole of `requirements-dev.lock`
where a job needs the dev tools, and a single block copied out of a lock where it
needs one package (PyYAML for the Navigator drift gate, Atheris for the fuzz job).
The project itself is installed with `--no-deps`; its runtime dependency list is
empty. What stays unpinned is the `[build-system]` backend that an editable install
or `python -m build` fetches into its own isolated environment.

`sbom.cdx.json` is the canonical artifact. **Every** component carries a
[purl](https://github.com/package-url/purl-spec) — `generate_sbom.py` backfills
`pkg:pypi/...` purls that `pip-audit` omits (PEP 503 normalised). For
reproducibility it also rewrites `pip-audit`'s random `bom-ref` values to the
stable purl (remapping vulnerability `affects` refs so linkage is preserved), so
the output is **byte-identical across runs** for a fixed `--timestamp`. npm
components include SHA-512 hashes decoded from lockfile integrity strings for
provenance verification.

## Process / Architecture

```
package-lock.json ─┐                            (offline, deterministic)
                   ├─► scripts/generate_sbom.py ─► npm.cdx.json
pip-audit ─► python.cdx.json ─────────┘         └─► sbom.cdx.json (merged)
   ▲
   └── queries public PyPI/OSV advisory DB (network; sanctioned SCA gate, AGENTS.md §7)
```

The npm half is built **entirely from the committed lockfile** — no network, no
new dependency. The Python half reuses `pip-audit`, already wired into the
required checks (AGENTS.md §7), which is the **only** step that touches the
network (to enrich with advisories).

## Implementation Steps (regeneration)

**On a Dependabot pull request you should not need to do anything:**
`.github/workflows/dependabot-derived.yml` regenerates and commits the derived
files (see [Automated repair](#automated-repair-on-dependabot-prs)). By hand —
after editing `pyproject.toml` yourself, or while the repair App is not set up —
it is one command, from the repository root in an environment with the `[dev]`
toolchain and `uv` installed:

```bash
uv lock                              # only if you changed pyproject.toml
python scripts/refresh_derived.py    # all five derived files; idempotent
```

`refresh_derived.py` runs the three steps below, re-runs `pip-audit` only when
`requirements.lock`'s pins changed, moves the SBOM timestamp only when its
content changed, and finishes with `scripts/check_locks.py`. On a tree that is
already in sync it changes nothing. The steps, for reference:

```bash
# 0. Refresh the exported pip locks from uv.lock (--no-build; hashes restricted
#    to the set uv.lock records; verifies itself with check_locks.py):
python scripts/refresh_locks.py

# 1. Emit the Python SBOM from the pinned lock. --disable-pip reads the hashed
#    file directly (no resolver), so this is platform-independent — the Linux
#    CUDA packages don't need to be installable on the machine generating it:
python -m pip_audit --disable-pip -r security/sbom/requirements.lock \
  -f cyclonedx-json -o security/sbom/python.cdx.json --progress-spinner off

# 2. Build the npm SBOM and merge (offline, deterministic):
python scripts/generate_sbom.py --timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

> `pip-audit` exits non-zero when vulnerabilities are found; this is expected
> and does **not** indicate SBOM generation failure — `python.cdx.json` is still
> written. CI uses the same lock as a **gate** (see `.github/workflows/ci.yml`):
> a non-zero exit there blocks the merge.

> **Why `refresh_locks.py` and not raw `uv pip compile`:** an unconstrained
> compile resolves fresh from PyPI and can pick versions *newer* than
> `uv.lock`'s pins, so the result immediately fails the drift gate. The script
> constrains the resolution to `uv.lock`'s exact pins (selecting the correct
> platform fork for the Linux/3.12 target via PEP 508 marker evaluation),
> preserves each lock's header, and runs `check_locks.py` before returning.

## Risks

- **Fact vs. snapshot:** the 0-vulnerability result reflects advisory data *at
  generation time* against a clean declared-closure install; regenerate to
  refresh. Auditing a stale or shared environment will report more (see
  `VULN_TRIAGE.md`).
- **Network egress:** Step 1 sends installed package names/versions to the
  public advisory service (PyPI/OSV). No secrets or source are transmitted. The
  npm step has no network access.
- **Target platform:** `requirements.lock` and the SBOM represent the **Linux /
  Python 3.12** deployment target (its package+version set is the Linux/3.12
  subset of `uv.lock`). A macOS resolution would drop the ~22 CUDA components; a
  Windows one would swap them for `pywin32`/`colorama`. Regenerate for the chosen
  target if the deployment platform changes.
- **Generation uses `--disable-pip`:** the SBOM/SCA reads the fully-hashed lock
  directly rather than resolving it, so it never tries to install the Linux-only
  CUDA wheels — the audit runs anywhere (including macOS) and is deterministic.
  This *requires* the lock to stay fully pinned **and** hashed; an unhashed entry
  makes `pip-audit --disable-pip` fail closed.

## Cost Considerations

Zero added cost: no new third-party dependency was introduced. `pip-audit` was
already a required SCA gate; the npm path uses only the standard library.

## Automated repair on Dependabot PRs

Dependabot updates `pyproject.toml` / `uv.lock` (or `package-lock.json`) and
nothing else, so before this workflow existed **seven of seven** Python
Dependabot pull requests between #292 and #345 failed the `sbom-sync` gate and
needed a hand-made regeneration commit, the `dev-toolchain` group could never
auto-merge as `.github/dependabot.yml` promises, and #346 then broke
`uv lock --check` when `main` was merged into it by hand.

`.github/workflows/dependabot-derived.yml` closes that loop on every
same-repository `dependabot/uv/` and `dependabot/npm_and_yarn/` pull request,
in two jobs:

| Job | Holds | Does |
|---|---|---|
| `regenerate` | **no** write credential (`contents: read`, no secrets) | Refuses a PR that changes anything but the four manifests; runs `uv lock --check`; installs the toolchain from the **merge base's** hash-pinned lock; runs `scripts/refresh_derived.py`; uploads the diff of the five derived files as the `derived-artifacts` artifact. |
| `commit` | a GitHub **App** token: this repository, `contents: write`, nothing else, revoked at job end | Runs only GitHub's own actions. Refuses a patch touching any other path or creating/deleting/renaming a file; validates with **`main`'s** `scripts/check_locks.py` and a CycloneDX parse; then commits through GraphQL `createCommitOnBranch` with `expectedHeadOid`, so the commit is refused if the branch moved and is signed by GitHub. |

Both jobs run only when the PR author, the run's actor and its triggering actor
are all `dependabot[bot]`. The CI gate is **unchanged and still read-only**: it
re-verifies every file this workflow commits. `tests/security/test_dependabot_derived_workflow.py`
pins the split, the gate, the token's scope and the path allow-lists, and is
driven against twelve planted weakenings.

**Why an App and not `GITHUB_TOKEN`.** A commit made with `GITHUB_TOKEN` does not
trigger workflows, so the required checks would never run on the repaired
commit and the PR would sit blocked. An App installation token's commit is an
ordinary `pull_request: synchronize`.

### One-time setup (owner)

The App's private key is a credential, so this is the owner's to do
(AGENTS.md §5.1). Until it is done the `commit` job fails with instructions and
writes nothing; the `derived-artifacts` patch can be applied by hand
(`git apply derived.patch`) or the command above run locally.

1. **Create the App:** GitHub → *Settings* → *Developer settings* → *GitHub Apps* →
   *New GitHub App*. Any name (for example `ianua-derived-repair`); homepage URL:
   this repository. Clear **Webhook → Active**. Under *Repository permissions*
   set **Contents: Read and write** and nothing else (*Metadata: Read-only* is
   added automatically). *Where can this GitHub App be installed?* → **Only on
   this account**. Create it.
2. **Keys:** on the App's page note the **Client ID**, then *Generate a private
   key* (a `.pem` file downloads).
3. **Install it on this repository only:** *Install App* → your account →
   **Only select repositories** → `IANUA`.
4. **Store both as Dependabot secrets** (not Actions secrets — a
   Dependabot-triggered run can read only Dependabot secrets): repository
   *Settings* → *Secrets and variables* → *Dependabot* → *New repository secret*:
   - `DERIVED_REPAIR_APP_CLIENT_ID` — the Client ID;
   - `DERIVED_REPAIR_APP_PRIVATE_KEY` — the entire contents of the `.pem` file.
5. Delete the downloaded `.pem` (or move it into your password manager). To revoke
   later, uninstall the App or delete either secret; the workflow then stops
   committing and fails closed.

### When a Dependabot PR conflicts with `main`

Once the repair has committed, the PR carries a commit that is not Dependabot's,
and Dependabot no longer rebases it by itself. **Comment `@dependabot recreate`**:
Dependabot rebuilds the branch from current `main` and the workflow repairs it
again. **Never merge `main` into a Dependabot branch by hand** — lockfile
conflicts resolved by text are how #346 kept a stale `ruff` pin in `uv.lock`.

## SBOM attestation & drift prevention

- **Suspended whenever the repository is private, and running again now that it is public.**
  It was private from 2026-11-21 (the owner accepted the suspension on 2026-11-24,
  `docs/HARDENING_ROADMAP.md` §4). GitHub offers artifact attestations on a private
  repository only on GitHub Enterprise Cloud, so both attestation steps below were skipped, on
  `main` and in `release.yml`. The repository is public again (measured 2026-12-24) and both
  steps ran on `main` on 2026-12-23, with no change here. No release has been cut since, so a
  release carrying the two bundles is expected and not yet observed. Commits pushed to `main`
  while it was private carry no attestation.
- **Provenance:** on push to `main` the `build` job binds the built distributions
  to **two** signed, keyless (Sigstore/OIDC) attestations recorded in the GitHub
  attestations store — the **SBOM** (`actions/attest`, CycloneDX predicate
  declared explicitly) and **SLSA build provenance**
  (`actions/attest-build-provenance`). Verify a downloaded artifact:

  ```bash
  # SBOM attestation — the SBOM predicate is CycloneDX, so pass its predicate type
  # (the default looks for SLSA provenance and would 404 against the SBOM):
  gh attestation verify <artifact> --repo <owner>/<repo> \
    --predicate-type https://cyclonedx.org/bom

  # Build-provenance attestation — verifies with the default predicate:
  gh attestation verify <artifact> --repo <owner>/<repo>
  ```

  Every **GitHub Release** additionally ships the wheel + sdist, this SBOM, and
  both Sigstore attestation bundles (`sbom-attestation.intoto.jsonl`,
  `provenance-attestation.intoto.jsonl`) as downloadable assets, so artifacts
  can be verified offline with `gh attestation verify <artifact> --bundle <bundle>`
  — no API access required (`.github/workflows/release.yml`; runs only when a
  maintainer publishes a release).
- **Anti-drift:** the `sbom-sync` CI job fails closed if the derived pip locks
  disagree with `uv.lock` (`scripts/check_locks.py`) or if `sbom.cdx.json` is not
  regenerated from the committed lock. So a Dependabot bump that updates `uv.lock`
  without refreshing the locks/SBOM is **blocked**, not silently merged.
  Where `uv.lock` records a package at more than one version (it resolves `numpy`
  differently below Python 3.12), the checker compares each pin in the environment
  the lock is for: Linux/3.12 for `requirements.lock`, and a sample of Python
  3.11–3.15 across four platforms for `requirements-dev.lock`.
- **`python.cdx.json` components:** the same job compares the committed file's
  `name==version` list with a fresh `pip-audit` run (its serial number is
  random, so the bytes are not compared). Measured at `ae6293f`, a hand merge
  had left it two versions behind the lock, and nothing else could see it.
- **Lock integrity:** `check_locks.py` also allow-lists the shape of every line
  (comment, `name==version [; marker]`, `--hash=sha256:<64 hex>`), requires a
  hash on every pin, and requires each hash to be one `uv.lock` records. A
  requirements file is a small command language — `--extra-index-url`,
  `--find-links`, `-r`, `@ https://` — and the version check alone could see
  none of it. CI's static-analysis job runs the syntax half (`--syntax-only`)
  **before** it installs from `requirements-dev.lock`. The check runs on the
  text **pip** will read: a byte-order mark, an encoding declaration, invalid
  UTF-8 or a control character is refused, since pip honours the first two —
  `# coding: unicode_escape` could otherwise turn a comment into a directive
  (`tests/security/test_lock_pip_parity.py`).

> The **gate stays read-only**: CI never commits. The write lives in a separate
> workflow, `dependabot-derived.yml`, bounded as described in
> [Automated repair](#automated-repair-on-dependabot-prs): no
> `pull_request_target`, no write on `GITHUB_TOKEN`, the write credential only
> in a job that runs GitHub's own code and `main`'s validator, and every file it
> commits re-verified by this gate.

## Future Enhancements

1. **Keep repaired Dependabot PRs current with `main` without a comment.** Today
   a repaired PR that conflicts needs `@dependabot recreate` (see above).

> **Done:** drift *repair* on Dependabot PRs (`dependabot-derived.yml`, one
> regeneration command `scripts/refresh_derived.py`, and lock-integrity checks
> in `check_locks.py`); `uv.lock` as the dependency source of truth (`uv lock --check` gate);
> `requirements.lock` hash-pinned for the **Linux/3.12 deployment target** (SBOM
> includes the CUDA stack); SBOM generated with `pip-audit --disable-pip`
> (platform-independent, byte-reproducible); a CI gate that fails on newly
> introduced advisories; **hash-pinned `[dev]` toolchain** under
> `--require-hashes`; Dependabot (`uv` + `npm` + `github-actions`); **signed
> Sigstore SBOM attestation** (skipped whenever the repository is private, see above); and a
> **drift gate** keeping locks + SBOM in sync.
