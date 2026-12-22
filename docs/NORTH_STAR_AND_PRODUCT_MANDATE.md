# North Star: Continuous Verification of Software and Hardware

**Strategy baseline:** 2026-12-19  
**Status:** proposed strategic mandate; this document does not authorize a release, merge, production enforcement, or a stronger formal claim.  
**Primary implementation vehicle:** Open Verification Kernel (OVK).  
**Cross-project scope:** software, AI-generated code, infrastructure, autonomous agents, and ultimately hardware.

## Mission

Make rigorous, continuously maintained verification a standard property of engineering. Important behavioral commitments should have explicit specifications, mechanically checked evidence where feasible, declared assumptions, source/environment identity, and a defensible decision about whether that evidence still applies after change.

The fundamental product question is:

> What are we justified in believing about this implementation, under which assumptions, and why is that justification still valid for the present revision and intended use?

The objective is **justified continuity of verified commitments**, not a universal proof-generation claim.

## Why now

AI accelerates implementation changes, security-relevant edits, and autonomous code generation. Formal methods remain constrained by specification adequacy, source/model correspondence, supported language semantics, proof search, trusted execution, and maintenance cost. AI-assisted proving is an emerging competitive market; a generic AI-to-Lean translator is not a defensible product thesis on its own.

OVK should integrate the strongest suitable native verification backends, keep source and claim semantics explicit, and make unsupported cases unresolved. Verification evidence must be separately inspectable from the vendor's orchestration software.

## Product thesis

**Long-term category:** continuous verification infrastructure.  
**Near-term form:** an open GitHub-native advisory tool that checks a narrowly declared family of safety/security commitments when code changes.  
**First hypothesis:** Python/FastAPI authorization and Protected Effect integrity for teams regularly merging AI-authored changes. This is a market and technical hypothesis, not a validated customer requirement.  
**Fallback wedge:** CI secret-flow and workflow self-protection commitments if the source profile fails coverage or recurring-use gates. This fallback also needs competitive differentiation and user validation.

A customer-value claim is established only after an independent organization repeatedly uses the tool on natural PRs, its reviewer confirms actionable decisions, and the total review/verification economics are measured.

## The durable guarantee object

A reusable claim is typed and bound to:

1. **Property:** precise machine interpretation and corresponding human-approved intent; a display statement alone is not a theorem.
2. **Scope:** relevant program behavior, supported source language fragment, code and operating envelope.
3. **Assumptions:** dependency and environmental assumptions, explicit preconditions and trust boundaries.
4. **Subject:** authenticated repository, base/head/merge revision identity, code/model/input digests.
5. **Correspondence:** sound source-to-representation interpretation or a documented, conservative conditional boundary.
6. **Evidence:** specific native solver proof, counterexample, or sound bounded result; exact checker, versions and execution facts.
7. **Authority:** trusted checker/signature roots, artifact provenance, approval policy, revocation and validity period where applicable.
8. **Evolution:** a typed applicability/compatibility judgment or new verification obligation when the subject changes.
9. **Decision:** scoped established/refuted/unresolved/unsupported/inapplicable states, with the next action.

A structural JSON validation, a content digest, a successful CI check, a verifier catalogue entry, or a signed untrusted assertion must not be presented as a proof of software security. A machine-checked proof is conditional on its encoded proposition and trusted computing base.

## Trust boundaries and invariants

- No user-controlled or LLM-authored evidence is its own authority.
- Unauthenticated subject identity, missing dependency closure, incomplete source semantics, changed claim meaning, expired/revoked evidence, stale observations, and absent required verifier execution do not establish the target guarantee.
- Source-to-intermediate-representation coverage is distinct from model-level solver success. A claim of source-program security needs an explicit correspondence argument.
- Evidence provenance, source/model correspondence, semantic adequacy, checker correctness, historical transport, and relying policy are distinct obligations.
- Results that cannot be established are recorded as unresolved, not silently counted as safe or as a defect found.
- Conservative uncertainty is a soundness feature but an economic cost; evaluate both independently.
- Native backends are integrated according to declared capabilities. Do not equate catalogue presence with native execution.
- Initial deployment is advisory-only. Strict protection, automatic merge blocking or autonomous approval requires independent qualification for the exact source profile and governing policy.
- Human intent, trust root, release policy and guarantee definitions need independent authority; implementation-generating agents do not self-authorize them.

## Research thesis

The central research program is **sound applicability and transport of verification evidence under semantic change**.

Two distinct obligations:

**(A) Source-to-model correspondence.** For source code C and abstract model M over declared domain Ω, establish a justified over-approximation of relevant behaviors: Traces_Ω(C) ⊆ Traces(M). A solver result about M alone does not establish this inclusion.

**(B) Evidence applicability.** Given a previously established typed claim q under context C₀, prove sufficient conditions to reuse its evidence for a claim q' under context C₁, or output a revalidation obligation. Preserve source/target authority, semantic support, claim compatibility, and the full relevant trust context.

Research should progress from bounded fragments with native checker adjudication and explicit trusted assumptions to sound minimal or low-excess revalidation frontiers. Universal semantic equivalence, all-language completeness, or global least-cost verification is not a credible initial theorem statement.

## Primary success measures (independent denominators)

**Product:** independent repeat users, percentage of all natural eligible PRs covered, independently adjudicated useful findings and missed issues, reviewer minutes, installation effort, total compute/triage cost, willingness to pay.

**Research:** false evidence reuse among *actually eligible certified historical claims*, fresh-verification agreement, qualified source-profile coverage, false revalidation, native solver calls, wall-clock and reviewer cost. Report unsupported and no-PASS cases explicitly; never convert candidate semantic reuse into historical certificate reuse.

**Release/security:** effective ref protection; authenticated source and artifacts; exact-head CI and independent review; release signature/ledger qualification. Release security is independent of commercial success.

## Portfolio and architecture

- **OVK:** product entrypoint, typed claim and evidence interface, first change/revalidation workflow.
- **Provability Fabric:** selected enforcement, trace and policy components after their trust issues have been qualified.
- **Spec-to-Proof / SpecSync:** specification authoring and human review experiments, not automatic authority over the desired semantics.
- **PCS and agent/physical-system projects:** later applicability of the common evidence contract to scientific and runtime observations.
- **Lean, Z3, OPA, CBMC and other native tools:** purpose-selected checkers; OVK is not a replacement theorem prover.

Preserve modularity, transparent evidence, independent verification, reproducibility, and a minimized trusted computing base. Do not combine the entire repository portfolio into one monolith.

## Operating doctrine

One active product claim family. One immediate independently reproducible end-to-end acceptance case. One scientific question with an observable answer. One consenting external pilot. Weekly evidence review.

All new work must identify either a demonstrated customer decision, a falsifiable scientific claim, or a release-integrity obligation. Do not expand source languages, generic backend counts, hosted dashboards, or proof-transport research as a substitute for these milestones.

## Decision horizon

- **30 days:** a qualified advisory path on a genuine external natural-PR workflow.
- **60 days:** independent product and source/claim validity evaluation, with costs and unknown cases included.
- **90 days:** repeat use and an actual buyer decision; continue, repair, pivot, or stop based on evidence.
- **24 months (conditional):** expand supported claims and domains only after soundness, recurring demand and economics are established.

See [90-day execution program](EXECUTION_PROGRAM_2026-12_TO_2027-03.md) and [independent evaluation protocol](INDEPENDENT_EVALUATION_PROTOCOL.md).

## Current evidence snapshot (checked 2026-12-19)

- Main baseline: `79370539ca9b26a0a6b01f6ac6ab6923243f40f4`.
- Product qualification draft: [#232](https://github.com/fraware/open-verification-kernel/pull/232), head `08a1a301ca25db4df82e8ec4c84a104ed92b83e2`. Native Tier 2 failed on that head; other inspected exact-head workflows include passing CI, Repro, Tier 1/1b and qualification.
- Research draft: [#233](https://github.com/fraware/open-verification-kernel/pull/233), stacked on #232, head `69377709cb139833af7ad9d2ac1427ce7a4158a1`. Its cross-source experiments report zero actual certified cache reuses and higher wall time in all six reported paired synthetic cost cohorts.
- Existing [#216](https://github.com/fraware/open-verification-kernel/issues/216) sets product/research separation and 90-day gates; [#20](https://github.com/fraware/open-verification-kernel/issues/20) tracks the first real external advisory pilot.
- The checked pilot registry has no documented independent adopter; project-controlled fixture/dogfood is not independent external calibration.
- Current `main` reports `protected=false` and repository rulesets `[]`. The `v1.2.1` annotated tag object is **unsigned** according to GitHub's verification data. Historical docs describing it as signed/immutable need correction. [#25](https://github.com/fraware/open-verification-kernel/issues/25) is the existing release blocker.
- The current published source profiles remain `executable_advisory`, not `externally_calibrated_strict`.

This document records observed evidence, limitations and proposed direction. It does not claim that subsequent CI, independent pilots or production release qualification occurred.
