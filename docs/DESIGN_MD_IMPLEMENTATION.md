# STICHES / DESIGN.md Implementation

## Purpose

This project uses `DESIGN.md` as the canonical design and documentation identity.

## What DESIGN.md Controls

- Visual identity
- Documentation tone
- Color and typography tokens
- UI and dashboard guidance
- Agent-facing design rationale
- Governance-aware documentation style

## Regenerate Markdown

```bash
python scripts/generate_docs_from_design.py
```

## Validate DESIGN.md and Export Tokens

No validator or token exporter is installed. The `@google/design.md` CLI that
provided `lint` and `export` was removed on 2026-11-24. Its latest release, 0.4.0,
ships with a zod affected by GHSA-mrhx-c7xc-m3w5 compiled into its own bundle,
where an npm override cannot replace it. `DESIGN.md` also no longer has the YAML
token front matter the CLI reads, so `lint` only warned and `export` wrote an
empty theme.

`tailwind.theme.json` and `theme.css` hold the last exported tokens, and no tool
regenerates them now. Re-adding the CLI needs a release built on zod 4.6.6 or
later; see `DESIGN.md` §11.
