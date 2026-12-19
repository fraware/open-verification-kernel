# Execution Program: 19 December 2026 – 19 March 2027

**Authority:** strategic plan proposed in [North Star](NORTH_STAR_AND_PRODUCT_MANDATE.md).  
**Plan status:** targets and gates, not achieved outcomes or permission to release.  
**Existing tracker:** [issue #216](https://github.com/fraware/open-verification-kernel/issues/216). Preserve historical issues/PRs; avoid duplicate backlogs.

## One-quarter objective

Demonstrate that one bounded, source-bound verification commitment changes a real independent engineering review decision, with explicit uncertainty and positive net workflow economics. Establish a scientific path to sound historical evidence transport separately.

**First product hypothesis:** FastAPI route/Protected Effect authorization on naturally occurring AI-assisted code changes. Qualify actual source-profile coverage before promising it to a design partner. Maintain CI-secrets/self-protection as an alternative experimental wedge, not a simultaneous separate product launch.

### Non-negotiable decision policy

1. Research drafts are not production merge/release evidence; main remains unchanged until separately authorized.
2. Never promote advisory verdicts to strict blocking based on internal fixtures, small-sample zero false positives, or source-only AST oracles.
3. No `allow` headline for unsupported, untrusted or incomplete source; a model-level pass must carry source-level limitations.
4. Actual natural PRs, independently adjudicated results and repeat use decide the product roadmap.
5. Native checker evidence and source/claim applicability are separate; historical reuse predictions do not issue certificates.
6. No owner, external user, reviewer, paid customer, workflow success, hardware qualification or release authorization is presumed.

## Workstream P0 — source-bound demonstration and customer experience

**Responsible role:** product engineer + source-semantics engineer (named assignment pending).

**Target demonstration:** the same real source profile and code path accessed through the CLI and composite Action. A single supported guarantee family must exhibit a documented safe/pass case, a true regression/fail case, and an intentionally unsupported/unresolved case.

**Evidence contract:** exact repository/base/head/merge-preview identity; actor or runner identity and limitations; accepted guarantee definition; source/model coverage; extractor and backend version; native evidence, proof/counterexample as applicable; unsupported semantics; required reviewer action; immutable input/output digests.

**Acceptance sequence:**
- Start from an exact, public source SHA in a fresh checkout. Avoid asserting a distributable RC exists.
- Select an ordinary supported FastAPI route and protected operation, including the transitive dependency closure, test positive and negative authorization controls.
- Show a code revision violating the approved policy with a native Z3 check, retaining its exact context and a reproducible counterexample when available.
- Show a benign revision where source identity and semantics are checked and evidence is established by fresh verification, not by an unqualified transport prediction.
- Show a dynamic/unsupported case returning unresolved, preserving the actual unmodeled source census.
- Have an independent security engineer reproduce and interpret the outputs unaided.
- Measure full install/activation effort and end-to-end report latency. No invented user timing.
- Review for the gap in [#178](https://github.com/fraware/open-verification-kernel/issues/178): identical Protected Effect identity does not by itself establish unchanged durable guarantee semantics.

**Exit:** one outside engineer can correctly state the proven property and its limitations and act on the result; exact evidence is archived.

**Related work:** [#221](https://github.com/fraware/open-verification-kernel/issues/221), [#222](https://github.com/fraware/open-verification-kernel/issues/222), [#232](https://github.com/fraware/open-verification-kernel/pull/232).

## Workstream P1 — integrity and distribution readiness

**Responsible role:** release/security maintainer + independent reviewer (named assignment pending).

**Current confirmed blocker:** public GitHub branch metadata reports `main.protected=false`; rulesets collection is empty; `v1.2.1` tag object verification reports `verified=false, reason=unsigned`. The branch protection GET endpoint was inaccessible through the integration in one audit, though the public branch record is explicit. Document the latter distinction.

**Required actions:**
1. Correct present-tense “signed immutable v1.2.1” statements in relevant public release docs. Preserve exact historical records and do not retroactively label a tag signed.
2. Have an authorized repository administrator enable and independently read back effective protection for `main` and the release-tag namespace. Confirm bypass permissions, force-push, delete and branch/tag update behavior.
3. Resolve immutable source-pinning and installation semantics; perform independent clean-checkout readback.
4. Require genuinely independent source/event provenance and usability review. An implementation author's self-review does not substitute.
5. Re-run all required workflows on the exact final candidate; currently PR #232 has a Tier 2 failure, which must stay classified unqualified. A green Tier 1 is not Tier 2 qualification.
6. Only after the published release gate is satisfied consider a new signed, exact-SHA bound release. Never rewrite historical publication facts to match a future candidate.

**Exit:** truthful published status, protected refs, independently reviewed exact-head artifacts, and an authorized release decision. A separate governance gate controls strict enforcement.

**Related work:** [#25](https://github.com/fraware/open-verification-kernel/issues/25), [#21](https://github.com/fraware/open-verification-kernel/issues/21), [#230](https://github.com/fraware/open-verification-kernel/issues/230).

## Workstream P2 — independent customer validation

**Responsible role:** customer discovery / design-partner lead and independent pilot reviewers.

**Recruitment:** identify 10 organizations with a real authorization-sensitive backend and active AI-generated PRs; secure at least five problem interviews and one consenting external advisory partner. Distinguish day-to-day reviewer, implementation maintainer and economic buyer. Record contact evidence privately and respect code/privacy permissions.

**Pilot:** read-only, advisory-only, time-boxed 14-day natural-PR collection; all eligible and unsupported changes in denominators. No unrequested PR submissions or install modifications.

**Acceptance:** pilot reviewer personally inspects the scope, adjudicates actual findings, logs decisions and review minutes, and returns for a second natural PR. A second independent organization is a 60-day target, not a presumption.

**Exit:** observed repeat use, measured tradeoffs and a concrete customer decision. Use [independent evaluation protocol](INDEPENDENT_EVALUATION_PROTOCOL.md), not fixture pass rate, for claims.

**Related work:** [#20](https://github.com/fraware/open-verification-kernel/issues/20), [#216](https://github.com/fraware/open-verification-kernel/issues/216), [#230](https://github.com/fraware/open-verification-kernel/issues/230).

## Workstream R0 — typed historical evidence transport

**Responsible role:** formal methods researcher + source-semantics reviewer.

**Core theorem target:** for a specified program fragment, property class and trusted checker, prove that accepted applicability conditions preserve the desired typed claim under a source revision, assuming the formally stated extractor/refinement relation and authenticated environmental facts.

**Key separation:** a proved abstract read-trace locality lemma does not automatically establish native Lean kernel proof transport or FastAPI extractor faithfulness. A fresh native checker PASS for the target also differs from historical certificate reuse.

**Experiment:**
- Pre-register supported source constructs, soundness assumptions and prospective predictions.
- Preserve #233's three historical stale-PASS controls, fabricated-plan control and transitive-contract invalidation controls as development tests.
- Produce at least one real historical PASS with a sealed, source-bound certificate and a later eligible target revision. Five source cases with zero initial PASS are not a reuse study.
- Score qualified reuse against fresh native checking on untouched cases; report zero-eligible denominators separately.
- Measure solver calls, full wall time, false reuse, conservative unknowns and costs. Do not mask negative timing results.
- Obtain two independently consenting labelers for a frozen confirmatory evaluation and preserve disagreements.

**Exit:** one sound precisely scoped applicability proposition supported by native checks, plus independently assessed evidence where feasible. Experimental transport stays non-controlling pending qualification.

**Related work:** [#177](https://github.com/fraware/open-verification-kernel/issues/177), [#178](https://github.com/fraware/open-verification-kernel/issues/178), [#195](https://github.com/fraware/open-verification-kernel/issues/195), [#205](https://github.com/fraware/open-verification-kernel/issues/205), [draft #233](https://github.com/fraware/open-verification-kernel/pull/233).

## Phased execution gates

| Phase | Dates | Product gate | Research/release gate |
|---|---|---|---|
| Baseline and mandate | Dec 19–Jan 2 | Reproducible pass/fail/unresolved demo; ten leads; at least one outside reviewer engaged | Explicit guarantee scope; accurate signed-tag status; exact-head qualification inventory |
| First independent use | Jan 3–Jan 18 | Five discovery interviews; one consenting natural-PR advisory pilot if interest exists | Source-to-model limitations audited; pilot sample and predictions pre-registered |
| Independent evaluation | Jan 19–Feb 17 | Target two independent sites; reviewer logs and repeat use | First eligible historical PASS transport test; blinded independent adjudication; economics |
| Commercial decision | Feb 18–Mar 19 | Paid pilot or documented budget-owner decision; if rejected, explain why | Decide production gate and next theorem/experiment based on evidence, not release pressure |

The target for natural-PR coverage is all eligible PRs during each pilot, with an aspirational aggregate of 20 eligible PRs by day 60. This sample is a feasibility study, not a statistically adequate security false-negative bound. Production qualification thresholds in [ASSURANCE_PRODUCT_QUALIFICATION.md](ASSURANCE_PRODUCT_QUALIFICATION.md) are separate and must not be silently weakened.

## Weekly review template

| Field | Record |
|---|---|
| Customer use | Active independent organizations, all natural PRs, eligible/unsupported breakdown, repeat users |
| Verification claims | Typed properties checked, native PASS/FAIL/UNKNOWN, accepted source semantics, subject SHAs |
| Safety | False assurance, missed relevant failures, unqualified imports, open trust/provenance findings |
| Economics | Install minutes, reviewer minutes, native solver calls, total execution time, false alarm costs |
| Research | Predictions frozen, reference adjudications, theorem/assumption changes, leaks/invalid holdouts |
| Release | Effective protections, signed provenance, exact-head CI matrix, named independent review |
| Decision | Continue, revise, stop, one accountable owner, one dated next artifact |

Every item carries an owner and an evidence link once assigned. Until verified, record “unassigned” or “unknown,” not a placeholder as an accomplished fact.

## Explicit stop list for this quarter

- New native checker catalog entries or general-language support without demand/coverage evidence.
- A generic hosted verification dashboard or managed GitHub App launch before repeat Action/CLI adoption.
- Refactoring the whole SentinelOps portfolio into one monolithic repository.
- Universal completeness, zero-bug or “entire application formally verified” claims.
- Self-authorizing historical certificate transport, self-issued trusted signing roots or production strictness on project-authored fixtures.
- New theorem-only work whose scope does not resolve a specific customer-relevant assurance decision.
- Marketing benchmark scores as third-party accuracy, using signed-tag claims unsupported by actual GitHub tag verification.

## 90-day decision rubric

**Scale:** at least one organization repeatedly uses a source-qualified workflow; reviewers use evidence for real decisions; independent safety review finds no outstanding critical claim-boundary defect in the proposed deployment scope; a budget owner commits to continuation.

**Repair:** signal is useful but integration, source coverage, reviewer presentation or compute economics is poor. Fix the observed blocker and repeat the controlled evaluation.

**Pivot:** independently observed demand exists but the chosen property family does not deliver enough use. Reassess the CI workflow-security candidate under the same evidence standards.

**Stop commercial expansion:** targeted customer discovery fails to produce willing users or recurring work. Preserve sound research results and stop creating production infrastructure absent demand.

See also [North Star](NORTH_STAR_AND_PRODUCT_MANDATE.md), [assurance qualification](ASSURANCE_PRODUCT_QUALIFICATION.md), [release status](CURRENT_RELEASE_STATUS.md), and [independent evaluation](INDEPENDENT_EVALUATION_PROTOCOL.md).
