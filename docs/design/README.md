# Design references

Static design artifacts that later work is built towards. Nothing here is
imported, served or rendered by the platform, and a panel appearing in a design
does not mean it is implemented or approved.

| File | What it is | Status |
|---|---|---|
| [`IANUA-BrokerUIDesign.pdf`](./IANUA-BrokerUIDesign.pdf) | Two-page export (2026-07-27) of a console mockup for IANUA-Broker, the MCP configuration scanner. | Reference design. Partly implemented; see the table below. |

## IANUA-Broker console mockup

**Purpose.** The reference for how the IANUA-Broker operator view is built
out. It shows a posture grade per check family (exposure, credential, tool
scope, pinning), a findings strip, a finding detail panel with advise-only
remediation and framework citations, a per-server trust matrix, drift against a
baseline, an AI asset inventory, host adapters and scanner timings.

**Two projects, and the mockup spans both.** IANUA-Broker the scanner
(`mcpscan`) is a separate project and is not in this repository. What this
repository holds is the reader: the dashboard's **Scan Reports** tab
(`dashboard/scan_reports.py`, `dashboard/scan_report_view.py`), which imports
the scanner's redacted JSON reports, schema 1.0 or 1.1, and is documented in
[`docs/dashboard/STREAMLIT_DASHBOARD.md`](../dashboard/STREAMLIT_DASHBOARD.md).
A panel can be built here only if a report carries the data for it, and only if
it keeps the tab's standing rule that a report is data: its paths are never
opened and it never launches a scan or runs a command.

| Mockup panel | Data in a schema 1.1 report | State in this repository |
|---|---|---|
| Overall posture and per-family grades | `overall_grade`, `dimension_grades` | Overall grade shown as text; per-family grades are parsed but not displayed |
| Findings strip with family filters | `findings[].dimension`, `severity`, `id`, `title` | Implemented as a filterable table |
| Finding detail: why it matters, remediation | `rationale`, `remediation`, `location` | Implemented |
| Affected server card | `servers[].grade`, `state`, `running`, `bind_addr`, `port` | Partly: server id only; the other fields are not modelled |
| Drift against a baseline | Two reports compared | Implemented as new / unchanged / changed / resolved / not observed |
| Trust per agent (secret, privilege, auto-approve, provenance, score) | Not in the report | Not possible without a scanner change |
| Framework citations (ATT&CK, ATLAS, OWASP, NIST, CIS) | Not in the report | Not possible without a scanner change, or a reviewed mapping kept here |
| Point deductions, sparkline trends, first-seen age | Not in the report | Needs report history, which the tab does not keep |
| Scanner performance, AI asset inventory, host adapters | Not in the report | Scanner-side |
| Re-scan, Apply with `--fix`, Open config | Actions, not data | Out of scope here: each one runs a command or opens a path |

**Data shown.** Every value in the mockup is invented sample data: the server
names, the host name, the masked key fingerprint and the timings. No real scan
output, credential or host is depicted.

**What is deliberately not committed.** The interactive source of this mockup
is a single-file HTML bundle that embeds minified React, IBM Plex Mono font
files and a generated rendering runtime, and that can load a compiler from a
public CDN when opened. Tracking it would add vendored third-party code and a
runtime network fetch to the repository, which is a dependency decision
(`AGENTS.md` §5.1) and a licensing one (`docs/IP_AND_LICENSING.md`), so it
stays out of the tree until the owner makes that decision. The PDF is a flat
export with no executable content.

**Risk level:** none (static document). **Skill level required:** none.
**Deployment complexity:** not deployable.
