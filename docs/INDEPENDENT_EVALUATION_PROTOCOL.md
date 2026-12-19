# Independent Verification-Continuity Evaluation Protocol

**Created:** 2026-12-19  
**Status:** prospective evaluation design; not a completed study.  
**Parent mandate:** [North Star](NORTH_STAR_AND_PRODUCT_MANDATE.md).  
**Related internal evidence:** [assurance qualification](ASSURANCE_PRODUCT_QUALIFICATION.md), [FormalPR-Bench](BENCHMARK.md), [external pilot playbook](EXTERNAL_PILOT_PLAYBOOK.md).

## Research and product questions

**Product question:** On real, independently governed PRs affecting a supported security property, does a source-bound OVK advisory report improve review decisions at an acceptable total cost?

**Research question:** For a previously established, source-bound property, does a predeclared applicability rule soundly admit historical verification evidence for a new code revision, and does it reduce total revalidation cost versus an independent fresh native check?

Separate the primary descriptive product study from the confirmatory research study. They involve distinct eligibility sets, reference standards and permissible conclusions.

## Units of analysis

- **Organization:** independently governed adopter; project-maintained test repositories are not independent.
- **Natural PR:** PR created during ordinary engineering work, prior to evaluation selection; includes unsupported/unknown/error cases in all-PR reporting.
- **Eligible PR:** one satisfying a predeclared language/profile/property/extraction inclusion criterion before inspecting checker outcome.
- **Claim-revision pair:** an approved, typed claim bound to an exact source revision and its successor.
- **Eligible historical certificate:** a prior native proof/checker PASS with authenticated subject identity, approved property, relevant dependency closure and original evidence retained.
- **Candidate reuse:** algorithm predicts historical applicability. This is not an admitted certificate until native/source/authority checks and the applicable policy have been independently qualified.

Report the units separately. Multiple protected effects in one PR are clustered, not independent samples.

## Enrollment and selection

1. Obtain written authorization from the organization before accessing proprietary code, installing Actions, or collecting reports.
2. Establish inclusion criteria by source language, framework, selected endpoints, dependency conventions and declared property, before seeing outcome.
3. Enroll the **consecutive natural-PR stream** over a fixed window (initially 14 days), including all eligible and unsupported changes. Retain the full census.
4. Distinguish automatic/generated PRs from human PRs, but never filter solely for interesting findings after inspection.
5. Freeze source commits, source profiles, OVK version, native verifier version, configuration, declared guarantees and reference reviewer identities in the analysis record.
6. If customers decline participation, record nonparticipation and major reasons; do not infer product-market fit from selected friendly repos.

Do not enter artificial regression fixtures into the natural-PR denominator. Retain them as a separate adversarial test set.

## Reference standard and independent adjudication

For the supported security claim, qualified independent reviewers inspect relevant code, approved policy, actual source semantics, dependencies, and the complete OVK evidence. For confirmatory accuracy assessment, separate prediction collection from reference labeling and blind reviewers to the predicted classification when feasible. Use fresh native verification on eligible historical certificates to test transport correctness. For source-model soundness, do not presume the OVK extractor is its own ground-truth oracle.

Record:
- claim, property scope, revisions, relevant effect identities and exact artifacts;
- reviewer role, independence, conflicts and supplied materials;
- verdict: supported correct, supported incorrect, indeterminate, or outside defined scope;
- disagreements, adjudication procedure, and unresolved limitations;
- whether the claim actually changed an approval, repair or investigation;
- actual reviewer time and all executed solver calls/costs.

Disagreement is data, not a reason to edit the labels until the score improves. If reviewer agreement is insufficient, report the finding as unresolved. Do not state a formal guarantee for arbitrary Python from expert inspection alone.

## Primary safety outcomes

**1. False assurance among evaluated unsafe PRs**

A false assurance occurs when an unsafe, in-profile head is reported as fully established for the governing claim. Report numerator, denominator and uncertainty. Distinguish failures of underlying property selection, extraction coverage, checker execution and report presentation.

**2. Unsafe detection**

Among independently adjudicated unsafe cases, report how many received an actionable non-established verdict. A timeout/UNAVAILABLE/UNKNOWN outcome is not automatically credited as semantic detection.

**3. Unjustified historical reuse**

Among actually eligible prior-PASS claim-revision pairs, count targets that the proposed transport mechanism would admit, even though the established claim does not apply under the actual permitted semantics. Report this numerator over eligible historical-PASS opportunities, **not all changed effects**.

**4. Source coverage**

Report complete supported source/behavioral coverage relative to all natural PRs, all eligible PRs, and relevant protected-effect semantics, with separate figures. Absence of configured sinks is not evidence that an authorization system is safe.

**5. Benign open / unresolved cost**

Among independently adjudicated safe, in-profile PRs, report how many remain non-established and the actual review burden. UNKNOWN is epistemically safer than false PASS but is not a detection victory.

For zero observed unsafe misses in n independent opportunities, explicitly report the uncertainty and avoid claiming zero population risk. For independent Bernoulli observations a rough one-sided 95% upper bound is about 3/n; repository clustering, adaptive case selection and dependence make that bound optimistic unless study design supports its assumptions.

## Primary economic outcomes

- Native checker calls and aggregate solver CPU/wall time.
- End-to-end CLI/Action elapsed time, excluding/including cold install as specified.
- Total per-PR compute and infrastructure cost.
- Review minutes per PR, independently timed.
- Rework triggered by false positives and unsupported reports.
- Historical evidence reuse rate conditioned on a valid prior-PASS certificate.
- Work avoided measured against an executed fresh native checker baseline on the same permitted claim.
- Repeated adoption and willingness to pay, separately from security accuracy.

Report median and tail latency, and uncertainty if the sample supports it. A faster model-level decision does not imply a lower total engineering cost.

## Study arms / baselines

**A. Existing reviewer workflow:** observational baseline; capture ordinary process and limitations. A randomized comparison is preferable when customer workflow and sample size allow, but an uncontrolled before/after study should be labeled observational.

**B. OVK fresh verification:** same source profile and typed claim, execute native verifier on head; preserve all unknown cases.

**C. OVK incremental predicted reuse:** predeclared applicability plan; preserve predicted/candidate status until certified, compare against B. Invalid inputs and unmodeled dependencies must fail closed.

**D. Naive baselines:** file-hash identity, module-hash identity, syntactic diff or semantic similarity, when defined for the same eligibility set. Report matched denominators. Do not claim a method is better because it excludes the cases another baseline attempts.

**E. Independent oracle:** approved source semantics, expert reference adjudication and actual native checker replay, where each is applicable. Maintain a distinct record of which oracle supports each assertion.

## Pre-registration and contamination control

Before confirmatory scoring:
1. Freeze exact input manifests and case/source SHAs.
2. Freeze predicted status and evidence digest in a write-once or independently recorded repository artifact.
3. Record algorithm revision, extractor revision, dependency profiles, solver version, policy and seed.
4. Assign reviewers who have not tuned the evaluated extraction rules.
5. Keep hidden labels inaccessible to predictor execution and to model/prompt development.
6. Preserve all failed attempts and version history. Cases revealed during debugging become development cases, not later holdouts.
7. Make inclusion/exclusion, missing artifacts, evaluator failure and publication scope explicit.
8. Require third-party consent for publishing source excerpts or artifacts; redact secrets before distribution while preserving auditable hash provenance.

Project-maintained AST labels, public repositories already used during feature development, and known bug-control fixtures are **development evidence**. Never relabel them as independent held-out evidence.

## Data contract for every case

| Field | Meaning |
|---|---|
| `study_id`, `organization_id`, `pr_id` | Study and independence grouping, pseudonymized if needed |
| `base_sha`, `head_sha`, `merge_sha` | Actual Git objects and merge-preview identity where applicable |
| `claim_id`, `claim_digest` | Approved typed property and exact definition |
| `input_profile`, `profile_version` | Supported fragment and configured policy |
| `extractor_revision`, `checker_identity` | Relevant trusted tool versions |
| `coverage_result`, `unsupported_constructs` | Auditable source coverage, including unknowns |
| `prior_certificate_id`, `prior_pass_qualified` | Historical evidence identity and eligibility |
| `reuse_prediction`, `prediction_time` | Pre-oracle candidate transport status |
| `fresh_verifier_outcome` | Actual checker result, not fabricated or inferred |
| `reviewer_reference`, `adjudication_status` | Independent reference and unresolved disagreements |
| `elapsed_ms`, `solver_calls`, `review_minutes` | Observed engineering economics |
| `evidence_digest`, `retention_policy` | Artifact integrity and privacy constraints |

Missing required fields should be explicit null/unknown. They must not be silently imputed as success.

## Safety and strict-mode qualification

The current release and source-profile policy remains advisory-only. See [CURRENT_RELEASE_STATUS.md](CURRENT_RELEASE_STATUS.md).

The repository's [assurance-product qualification](ASSURANCE_PRODUCT_QUALIFICATION.md) presently specifies at least **2 independent repositories and at least 30 human-adjudicated PRs per qualifying repository**, zero unsafe false assurance, 100% detection on its labeled unsafe sample, at least 90% complete semantic coverage, and at most 5% benign-open rate. Those are existing policy gates, not achieved measurements or statistical confidence guarantees.

Do not weaken these thresholds merely because this initial 90-day product feasibility program has lower sample targets. Qualifying strict production enforcement also needs sound source assumptions, release integrity, authenticated execution, independent security review and documented relying authority. If the policy later changes, require explicit review and a separate recorded justification.

## Go / revise / stop criteria

**Product GO:** repeated natural-PR use, reviewer-understood bounded results, positive measured workflow value and a budget-owner decision. Evidence scope and safety claims survive independent review.

**Research GO:** nonzero eligible prior-PASS study cases; frozen predictions; accurate independent fresh-check comparison; sound theoretical claim tied to actual verifier boundary; a measurable positive cost result in realistic cohorts, or a separately publishable negative finding.

**REVISE:** qualified verification useful but source profile too narrow, report misleading, verification too costly, or independent reviewers disagree about the property.

**STOP production expansion:** unqualified source-to-model mapping produces misleading PASS, trust provenance is unresolved, historical reuse admits an unsafe case, or real users consistently reject the workflow. Preserve evidence and investigate; do not hide failures by redefining the benchmark.

## Immediate artifact gate

The first evaluation release should contain:
1. One reproducible fresh native PASS, one real counterexample/FAIL, and one explicit unresolved case for the same bounded authorization claim family.
2. A natural-PR reviewer packet from a consenting external organization.
3. A sealed prior-PASS certificate plus actual successor-revision evaluation **if one exists**; otherwise state zero eligible historical certificates.
4. A per-case ledger of source/claim/checker identities and actual costs.
5. An independent sign-off identifying unresolved assumptions.

These outputs are prerequisites for broader empirical claims, not evidence that the program is already qualified.
