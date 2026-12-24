# IP & Licensing Posture

> **Not legal advice.** This document records engineering and business
> decisions and the reasoning behind them, so that future maintainers (and
> future-you) do not have to reconstruct it. Entity, tax, trademark, and patent
> rules vary by jurisdiction and change over time. Anything with money or a
> filing deadline attached warrants a licensed attorney or CPA — the sections
> below flag exactly where.
>
> | | |
> |---|---|
> | **Status** | Visibility corrected 2026-12-24; otherwise current as of 2026-11-23 (v2.4.0). The repository was made private on 2026-11-21 and is public again (measured 2026-12-24); §1, §2 and §5 record what that does and does not change. |
> | **Owner** | Repository maintainer (human) |
> | **Companion docs** | [`LICENSE`](../LICENSE), [`NOTICE`](../NOTICE), [`CONTRIBUTING.md`](../CONTRIBUTING.md) |
> | **Review trigger** | Forming an entity · taking paying work · filing a mark · considering a patent |

---

## 1. Executive Summary

IANUA is released under the **Apache License 2.0**. Copyright is held by the
individual author; there is no entity in the chain today. The IANUA name and
marks are **reserved** and deliberately excluded from the code grant.

The repository was **private from 2026-11-21** and is **public again**: measured
on 2026-12-24, and the change fell between 2026-12-15 and 2026-12-23 (§5). The
owner decided on 2026-11-23 that private was the default; no later decision
reversing that is recorded in this repository, so whether public is the intended
state is the owner's to confirm. The licence is unchanged: anyone who receives a
copy holds it under Apache-2.0, and everything in the history, including what
was committed while it was private, is now disclosed and licensed (§5).

The practical stack for a project like this is **copyright + trademark + trade
secret**, not patents. Patents are largely foreclosed for already-published
work (see §5) and are a poor fit for the economics of a portfolio-grade,
Apache-2.0-licensed platform.

---

## 2. Objectives

1. Let anyone who receives a copy read, run, fork, and build on the code —
   including commercially — because a reviewer who can run the work can verify
   it rather than take it on trust, which is what makes it credible as a
   portfolio artifact.
2. Keep the **IANUA identity** distinct from the code grant, so derivative
   works cannot trade on the name.
3. Preserve future commercial options (consulting, dual-licensing, an entity)
   without paying entity overhead before there is revenue.
4. Attribute honestly and make the provenance of every bundled artifact
   checkable.

**Open only if the repository is made private again (owner decision, not yet
made):** how the work reaches a reviewer who has not been given access: a public
mirror, published release artifacts, or published case studies. While the
repository is public, as it is on 2026-12-24, any reviewer can read it.

---

## 3. Decisions on record

### 3.1 License: Apache-2.0

**Decision.** Apache-2.0, chosen over MIT.

**Reasoning.** Two clauses MIT does not have, both of which this project needs:

- **§3 — express patent grant.** Contributors grant users a patent license to
  their contributions. This is what makes the license safe for enterprise
  adoption, and it removes ambiguity that MIT leaves open.
- **§6 — explicit non-grant of trademark rights.** The license grants no
  permission to use the licensor's names or marks. That is the clause keeping
  IANUA reserved while the code itself is openly licensed. Under MIT the mark
  would rely on trademark law alone, with nothing in the license text.

Apache-2.0 also carries the standard warranty and liability disclaimers
(§§7–8), which matter for security tooling regardless of what entity ships it.

**Consequence to understand.** Publishing under Apache-2.0 means users receive
a royalty-free patent license covering the published contributions. You cannot
publish code under this license and later charge those same users patent
royalties for it. That is the bargain, and it is intentional.

### 3.1.1 Attribution hardening (2026-10-14)

**Decision.** Keep Apache-2.0. Harden attribution instead.

**Reasoning.** The question raised was whether to revise the licence to stop
someone lifting the project, renaming it, and shipping it. That concern splits
in two, and only one half is a licensing problem:

- **Using the IANUA name** was already prevented — §6 plus `NOTICE`, which is
  why Apache was chosen over MIT (§3.1).
- **Renaming and shipping it** is what Apache-2.0 permits by design. Stopping
  that requires a source-available licence (BSL 1.1, FSL, Elastic 2.0), which
  forfeits OSI-approved status — and this project is positioned for "an
  investor, a grantor, or a regulator" (`AGENTS.md` §1), several of whom
  require an OSI licence. The protection would cost the credibility it exists
  to protect.

Since the goal is credit and name rather than blocking commercial use, the
licence was already correct and the gap was elsewhere: attribution did not
**travel**. §4 carries notices through redistributed *source*; nothing carried
them into a generated document, a published page, or a single module copied
into another project.

**Changes made.**

| Surface | Before | After |
|---|---|---|
| Source files | 0 of 249 carried any notice | SPDX short-form on every tracked `.py`, after any shebang |
| Generated incident reports | timestamp only | provenance footer: name, version (from `pyproject.toml`), repo URL, licence, `NOTICE` pointer |
| `docs/status.html`, `docs/trust.html` | no copyright, no link back | attribution emitted **by the builders**, so regeneration cannot drop it |
| `docs/index.html` | already fully attributed | unchanged |
| Drift gate | none | `tests/unit/test_attribution.py` — a new `.py` without a notice fails the build |

**Why SPDX short-form** over the eleven-line Apache appendix boilerplate: two
lines per file instead of eleven, and it is machine-readable, so licence
scanners and SBOM tooling detect it — which matters because this project
publishes CycloneDX SBOMs under `security/sbom/`.

**Consequence to understand.** None of this is retroactive. Every published
release remains under Apache-2.0 for anyone who obtained it, and a fork taken
from those versions carries those terms in perpetuity (§8 already records
this). Attribution hardening changes what *future* copies carry, and makes a
rebranded deployment's own output visibly inconsistent with its branding
rather than silently unattributed.

### 3.2 Copyright holder: the individual author

**Decision.** `Copyright 2026 Ivan Rozenblad` — legal name, not the GitHub
handle, and not an entity.

**Reasoning.**

- Copyright arises automatically on creation and vests in the human author. No
  filing, entity, or notice is required for the right to exist; the notice is
  evidentiary and deterrent.
- A **pseudonym is workable but adds friction.** In the US, pseudonymous works
  are given a different copyright term — 95 years from publication or 120 from
  creation, whichever expires first — unless the author's identity is on
  record with the Copyright Office, in which case the ordinary life + 70 term
  applies (17 U.S.C. §302(c)). Separately, enforcing, registering, assigning,
  or dual-licensing under a handle means first proving you are the handle.
- **Nothing is foreclosed.** Copyright is freely assignable. If an entity is
  formed later, a short written assignment moves ownership and the notice is
  updated going forward. That is why this decision did not need to wait on the
  entity question.

### 3.3 Entity (LLC): deferred, deliberately

**Decision.** No entity today. Revisit when commercial activity begins.

**Reasoning.** An entity is driven by *commercial activity*, not by publishing
code. Forming one changes nothing about whether the copyright exists or whether
the license is valid.

| An entity helps with | It does not help with |
|---|---|
| Liability separation when consulting, deploying for clients, or when others rely on the tooling | Copyright existence or validity — automatic either way |
| Contracting: many clients will not contract with an individual; invoicing and insurance get simpler | The Apache-2.0 warranty/liability disclaimers, which apply regardless of entity |
| A clean IP chain for dual-licensing, acquisition, or adding contributors (work-for-hire and assignment flow to the entity) | Your own negligent or wrongful acts — the liability shield does not cover those |
| Owning the trademark, if the entity is what uses the mark in commerce | Anything at all, if funds are commingled and formalities are skipped |

**Costs to weigh** (verify current figures for your state — they change):
formation fee, registered agent, annual report and/or franchise tax, a separate
business bank account, bookkeeping, and possibly a separate tax return. Some
states levy a minimum annual franchise tax regardless of revenue — California's
is the well-known example — so an entity formed before there is income is
usually pure overhead.

**Trigger to revisit:** first paying client, first dual-license conversation,
first contributor who is not the owner, or a trademark filing (see §4).

---

## 4. Trademark posture — IANUA

**Current state.** The mark is used in commerce-adjacent public materials and
marked **™** (unregistered). `NOTICE` reserves it and states that the license
grants no rights to it.

**Rules that matter here (facts).**

- **™ vs ®.** ® may only be used with a federally registered mark. Until a
  registration issues, ™ is the correct symbol. Do not switch early.
- **File in the name of the owner.** A US application must be filed by the
  party that owns the mark — the one using it in commerce. Naming the wrong
  applicant is a substantive defect, and it is not always freely correctable.

**Sequencing consequence.** This is the one place where the entity decision has
a hard ordering constraint: **if an LLC is going to do business under IANUA,
form it before filing the trademark.** If the mark will stay with the
individual, file as the individual. Deciding after filing is the expensive
path.

**Recommended:** a trademark attorney for the filing. Owner identification,
class selection, and specimen requirements are the three places DIY filings
commonly fail.

---

## 5. Patents — largely foreclosed, and that is fine

**Facts.**

- **Public disclosure starts a clock.** US law provides a one-year grace period
  for disclosures made by the inventor (35 U.S.C. §102(b)(1)). Most other
  jurisdictions — including Europe and China — apply **absolute novelty**: a
  public disclosure before filing generally destroys patentability there
  immediately, with no grace period.
- **This repository was public from its first release until 2026-11-21**, when
  it was made private. Making it private withdraws nothing: everything published
  before then stays disclosed, so foreign patent rights on it should still be
  treated as gone. A US filing may still be possible for material disclosed
  within the past year, measured from first public disclosure — an attorney
  would need to date that precisely.
- **It is public again, and that published the private interval too.** Measured
  on 2026-12-24: the GitHub API reports `visibility: public` and an anonymous
  request reads the repository. `ci.yml`'s attestation steps, which skip on a
  private repository, were skipped on `main` on 2026-12-15 and ran on
  2026-12-23, so the change fell between those dates. Everything committed
  between 2026-11-21 and then was disclosed at that point, not when it was
  written. Treat it as disclosed no later than 2026-12-23; an attorney would
  need the exact date, which GitHub's audit log holds and this repository does
  not.
- **Copies taken while it was public stay licensed.** Apache-2.0's §2 copyright
  grant is "perpetual, worldwide, non-exclusive, no-charge, royalty-free,
  irrevocable", and its §3 patent grant is the same "(except as stated in this
  section)". Anyone who obtained a copy before 2026-11-21 keeps those rights to
  it on the licence's own conditions, as §3.1.1 already records for every
  published release.
- **Inventors must be natural persons** under US law; applications are filed by
  inventors and then assigned to an entity if one exists. An entity is not a
  prerequisite for filing.
- **Apache-2.0 §3 already licenses your patents** to users, for the
  contributions you publish under it (see §3.1).

**Assessment (judgment, not fact).** For this project patents are the wrong
instrument: prosecution through issuance commonly runs into five figures,
software claims face significant subject-matter eligibility risk after
*Alice v. CLS Bank*, and the license already grants users what a patent would
otherwise let you charge for.

**The one rule to remember:** if something is genuinely patent-worthy, it must
be **held back from any public disclosure until it is filed**. Publishing first
is the irreversible step. Keep it out of this repository too, whatever its
visibility: it was private from 2026-11-21 and is public again, which published
its whole history, including everything committed in between.

---

## 6. Contribution terms

Inbound matches outbound: contributions submitted for inclusion are licensed
under Apache-2.0 (§5 of the license), with no separate CLA. See
[`CONTRIBUTING.md`](../CONTRIBUTING.md).

Contributors must have the right to license what they submit. Third-party code
or content must be disclosed in the pull request with its license named;
anything imposing additional restrictions on downstream users requires a
maintainer decision before merge.

---

## 7. Provenance of bundled content

Verified and recorded in [`NOTICE`](../NOTICE):

| Content | Provenance |
|---|---|
| `detections/sigma/` | Original rules authored for this project (`author: IANUA`), expressed in the Sigma format |
| `knowledge-base/` | Original summaries written for this project; each file cites its authoritative source, no source text reproduced |
| `compliance/` | This project's own control-to-framework interpretation — not certification, audit, or advice, and not endorsed by any framework owner |
| `sample-logs/` | Synthetic fixtures; no real hosts, users, addresses, or captured production data |
| `attack/data/`, `attack/pins/` | **Redistributed third-party data**: distilled from the MITRE ATT&CK® Enterprise STIX bundle (release pinned by SHA-256), © The MITRE Corporation, carried under MITRE's Terms of Use (attribution required; not an OSI license). The Apache-2.0 grant does **not** cover this data — see `attack/ATTRIBUTION.md` and the `NOTICE` third-party-data section. Professional legal review is advisable before any *commercial* redistribution of the distilled corpus |
| Dependencies | Third-party, each under its own license; the full set with available license metadata is published as CycloneDX SBOMs in `security/sbom/` |

Third-party marks (MITRE ATT&CK®, NIST, OWASP®, CIS®, CompTIA®, SOC 2®,
ISO/IEC 27001, Sigma) are referenced descriptively only, with no implied
affiliation or endorsement.

---

## 8. Risks

| Risk | Mitigation |
|---|---|
| Publishing under Apache-2.0 is effectively irreversible for released code — the grant stands for what was published | Accepted deliberately; future releases could change license, but already-published versions remain under Apache-2.0 |
| A contributor submits third-party code without disclosure | `CONTRIBUTING.md` requires disclosure; review checks provenance for anything unusual |
| Trademark filed under the wrong owner | Settle the entity question **before** filing (§4) |
| Someone forks and ships under the IANUA name | `NOTICE` + Apache-2.0 §6 reserve the marks; common-law rights exist from use; registration would strengthen enforcement |
| Security tooling misused against systems the operator does not own | `LICENSE` §§7–8 disclaim warranty and liability; `SECURITY.md` and `AGENTS.md` §5 state the lawful-lab scope explicitly |
| ATT&CK data redistributed inside an Apache-2.0 repo implies a grant IANUA cannot make | Demarcated in `NOTICE` (third-party-data section), `attack/ATTRIBUTION.md`, and the provenance table above; the pinned version and source URL are recorded in the pin manifest |

---

## 9. Open items for professional review

1. **Entity choice and state** — attorney and/or CPA. Driven by where you live
   and work, expected revenue, and client contracting requirements.
2. **Trademark filing** — trademark attorney. Blocked on the entity decision
   (§4), not on anything technical.
3. **Any patent question** — patent attorney, and quickly if it applies, given
   the grace-period clock (§5).
4. **US copyright registration** — copyright attorney, and the one item here
   with a clock already running. Copyright exists on creation (§3.2), but
   registration is a *remedies* question:

   - **17 U.S.C. §411(a)** — for a US work, an infringement suit generally
     cannot be filed until the Copyright Office has acted on a registration.
     Unregistered, the first step after discovering infringement is to apply
     and wait.
   - **17 U.S.C. §412** — statutory damages and attorney's fees are
     unavailable unless registration precedes the infringement, **or** occurs
     within **three months of first publication**.

   The published releases are already outside that three-month window, which
   argues for registering now rather than after something happens. This is the
   lever that makes "keep the credit" enforceable rather than merely stated;
   the attribution work above is evidentiary, not remedial. Consult the
   statutes and an attorney — this summary does not govern.

---

## 10. Sources

Consult primary sources; they govern, and this summary does not.

- 17 U.S.C. §411 (registration as a precondition to suit) and §412
  (timing of statutory damages and fees) —
  <https://www.copyright.gov/title17/>
- SPDX license list and short-form identifiers — <https://spdx.org/licenses/>
- Apache License, Version 2.0 — <https://www.apache.org/licenses/LICENSE-2.0>
  (see §3 patent grant, §5 contributions, §6 trademarks, §§7–8 warranty and
  liability)
- 17 U.S.C. §302 — Duration of copyright — <https://www.law.cornell.edu/uscode/text/17/302>
- 35 U.S.C. §102 — Conditions for patentability; novelty —
  <https://www.law.cornell.edu/uscode/text/35/102>
- U.S. Copyright Office — <https://www.copyright.gov/>
- USPTO, trademark basics — <https://www.uspto.gov/trademarks/basics>
- SPDX license list (identifier used in project metadata) —
  <https://spdx.org/licenses/>
