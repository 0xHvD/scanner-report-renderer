# Structure of the report

The report has to answer four questions in this order: **How bad is it? Where is it worst? What do I do first? Is it getting better?**
Only after that does it list every check. This page describes the structure and why it is built this way.

## The two levels

**Management level** (first page, top to bottom)

| Section | Question | Source |
| --- | --- | --- |
| Security posture | How bad is it? The index, its cap and **the first three steps** with what each does to the index | `PostureScoring`, `ActionPlan` |
| Risk areas | Where is it worst? Five areas with an index each, the open findings and the most serious finding | `RiskAreaScores` |
| Severity and effort | What first? Each work package where its worst finding meets its effort | `ActionPlan` |
| Timeline | Is it getting better? | [`TIMELINE.md`](TIMELINE.md) |
| Maturity | How far from the basics? CIS implementation groups IG1 to IG3 | `CisMaturity` |

**Technical level** (below): the filterable **list of findings** (default: only failed checks and warnings), the CIS Controls with their safeguards, the
domain overview, the method and the sources. The pages *Action plan*, *GPOs*, *Coverage* and *Baseline* follow the first page.

## Risk areas

The check categories are an inventory (eleven of them); the areas are a way to **assign work**. Each area is a set of work packages that one team can own:

| Area | Contains |
| --- | --- |
| Privileged accounts and Tier 0 | permissions on Tier 0 objects, privileged groups, administrator accounts, trusts, local administrators |
| Kerberos and authentication | Kerberos delegation and roasting, password and account hygiene, stored secrets, legacy protocols |
| Certificates (PKI) | certificate templates (ESC), CA permissions, CA keys and TLS |
| Policies and hardening | SYSVOL, Group Policy hygiene, domain-wide settings, hardening of clients and servers, the baselines |
| Operations and logging | audit and logging, recovery and replication, unsupported and unused systems |

The area of a check is the area of its **work package** (`Resources/action-plan.json` (of the scanner), field `area`); a check that no package lists gets the area of its
category (`categoryAreas`). The area index uses the same formula and critical gate as the overall index, over the checks of the area; it is shown with
the grade bands of the overall index. The overall index itself is **not** the minimum of the areas: it is still the weighted index with the critical gate
([`SCORING.md`](SCORING.md)), so that figures of earlier runs stay comparable. The report names the weakest area next to it.

The filter *Tier* uses the field `tier` of the work package (0 identity and AD infrastructure, 1 servers, 2 clients). It is an assignment per package,
not per check; correct it in the JSON if your model differs.

## Severity and effort

The grid has the severity of the worst open finding of a package on one axis and its effort on the other (quick: hours to days, medium: days to weeks,
project: weeks to months). The cell at the top left, **critical and quick**, is where to start. The cells next to it (high and quick) are marked as well.

## Status and trend of a finding

Every open finding shows its status ([`TRACKING.md`](TRACKING.md)) and, with a history, its trend ([`TIMELINE.md`](TIMELINE.md)). Both are filters of the
list and columns of the CSV export, so the report can feed a ticket system and a later run can show what happened to the tickets.

## Maturity

The CIS Controls group their safeguards into implementation groups: IG1 is basic cyber hygiene, IG2 adds to it, IG3 completes it. AD-Security Scanner relates its
checks to safeguards ([`CIS-CONTROLS.md`](CIS-CONTROLS.md)); a safeguard is **met** when every assessed check related to it passes (a warning, a failure
or an accepted risk is not met; a check that could not run is not counted). The report shows, per group, how many of the safeguards that the checks can
assess are met, and per CIS Control the share of met safeguards as a radar. It is evidence for the technical part of safeguards that a directory
assessment can see, **not a compliance verdict**.
