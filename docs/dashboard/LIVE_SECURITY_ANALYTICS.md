# IANUA security analytics dashboards — initial integration

This feature adds a native multipage Streamlit view at
`dashboard/pages/1_Security_Analytics.py`. Launch using the existing command:

```bash
pip install -e ".[dashboard]"
streamlit run dashboard/app.py --server.address 127.0.0.1
```

The page refreshes every 15 seconds using Streamlit fragments. **Only the SOC
view reads the existing append-only IANUA event store.** It does not run a
collector or claim new events are being ingested. The other three views read
explicitly configured local CSV snapshots, so they are not live connectors.

## Local snapshot contracts

Publish files into the gitignored `data/analytics/` directory with
`python -m scripts.publish_analytics` (see the runbook). Every snapshot carries
the shared provenance columns `source_timestamp`, `data_owner`, `source_system`,
`reporting_period_start` and `reporting_period_end`, plus:

- `phishing.csv`: `department,month,clicks`
- `vulnerabilities.csv`: `asset_id,cvss,exploitability,exposure,asset_criticality,pci_scope,status`
- `pci_evidence.csv`: `requirement,evidence_id,test_procedure,owner,ticket,status`

`REQUIRED` in `dashboard/analytics_governance.py` is the authoritative list, and
the page's captions are generated from it.

These are input contracts, not completed upstream integrations. Never use
fictional CSV records to imply live audit or PCI compliance status. The
dashboard refuses absent, oversized, or malformed CSV snapshots, and reads each
one through a single descriptor that refuses a symlink, a FIFO or other special
file, and a hard-linked file. Each snapshot is capped at 2 MB / 2000 rows; SOC
queries are capped at 500 events and open the event store read-only
(`EventStore.open_read_only`), so a refresh never creates, migrates or writes it.

## Remaining work before production

1. ~~Add server-side authentication and RBAC.~~ Done app-wide
   (`dashboard/auth_gate.py`); an identity provider still has to be configured, and
   authorization is per role, not per dataset beyond the PCI view. The app must still
   not be exposed publicly without a deployment review.
2. Wire authorized phishing simulation, scanner and PCI evidence producers to
   validated ingestion pipelines with provenance, reporting periods and owners.
3. Add schema validation and quality gates for numeric and date fields.
4. Implement contextual vulnerability scoring and detailed PCI DSS v4.0.1
   sub-requirement evidence mappings using the authoritative standard.
5. Add verified source freshness SLIs and latency measurements.
6. Add CI integration tests with a populated event-store fixture and run
   existing repository quality gates.

## Test

```bash
pytest -q tests/unit/test_live_analytics.py
```

No write operation, network fetch, or automated response action is added.

## Governance and access additions

The dashboard now validates dataset provenance and freshness before calculating
phishing totals, vulnerability priorities or PCI evidence counts. Invalid rows
suppress derived metrics and show an explicit data-quality failure. The
`dashboard/analytics_governance.py` module defines metric semantics, required
columns, numeric ranges and source timestamp checks. A 24-hour freshness target
is illustrative and must be calibrated per source.

Contextual vulnerability priority is a separate **0–100 heuristic**:
35% normalized CVSS, 25% exploitability (1–4), 15% exposure (1–3),
15% asset criticality (1–4), and 10% PCI-scope flag. This is not an official
PCI DSS formula or a substitute for an approved risk analysis.

For PCI evidence, the `requirement` field accepts detailed identifiers such
as `8.3.1`; the `test_procedure`, `owner`, `ticket` and `evidence_id`
columns are mandatory. This is a traceability record, not an official
Requirements and Testing Procedures reproduction.

**Authorization:** this page is behind the same app-wide gate as the rest of the
dashboard. `IANUA_ANALYTICS_CLASSIFICATION` defaults to `synthetic`; `internal` and
`confidential` require OIDC sign-in, an allow-listed identity provider and a server-side
role. The PCI evidence view additionally needs the `pci` permission. See
[`DASHBOARD_ACCESS.md`](./DASHBOARD_ACCESS.md) for the rule, the roles and how to turn
sign-in on. Do not use `synthetic` with non-public records; no application control can
enforce that if an operator deliberately mislabels a dataset.

**Important:** live source integrations for phishing platforms, vulnerability
scanners and PCI evidence systems remain pending. The current views consume
local exported snapshots, and 15-second UI refresh does not make them live.
