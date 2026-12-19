# Independent review protocol for Protected Effect revision reuse

**Status: prospective reviewer workflow; zero external judgments collected.**

## Objective and epistemic scope

Separate three questions that an apparent source-preservation success can hide:

1. **Occurrence census.** Does the source or its authenticated import closure
   contain additional governed effects not represented by the extractor?
2. **Local source continuity.** Did the local handler semantics change across
   the two historical revisions, including effects and routes?
3. **Historical certificate applicability.** Is a prior PASS claim still
   justified under the *current* dependency closure, checker semantics,
   runtime/policy assumptions, evidence validity, and source identity?

The third question is stronger than the second. An unchanged local handler
is insufficient if it imports a changed authorization or persistence service.
Use UNKNOWN when the source under review does not justify a definitive answer.

## Freeze before review

The exploratory corpus is in
`benchmarks/pe_cross_repo_corpus/manifest.v1.json`. All upstream revision
SHA-1 Git object identities are verified byte-for-byte before evaluation.

Generate a packet:

    python -m scripts.prepare_pe_blinded_review --output-dir /tmp/pe-review-packet

The output contains:

- `reviewer_packet.json`: source-only tasks; safe to distribute to reviewers
  with the license-covered source snapshots.
- `reviewer_submission_TEMPLATE.json`: intentionally blank fields for
  independent completion.
- `INTERNAL_mapping_DO_NOT_SEND.json`: source-key and case-ID mapping.
  Keep separate from reviewer materials and all source-only instructions.

The packet digest is fixed and is repeated in every reviewer submission.
Model predictions and source-oracle labels are excluded from reviewer tasks.
Public GitHub repositories still permit reviewers to discover OVK results
independently; this is a procedural blind, not cryptographic isolation.

## Reviewer instructions

Use at least two people with independently obtained expertise and
individually submitted source judgments. Do not copy or coordinate labels.
For each pinned task, submit:

- `local_handler_continuity`: unchanged, changed, introduced, removed, unknown;
- `full_certificate_applicability`: reusable, reverify, not_applicable, unknown;
- `source_coverage`: complete, partial, unknown;
- `rationale`: cited source explanation, explicitly noting uninspected imports.

Reviewer IDs and independence statements are self-attested fields. The
scoring program **cannot verify identities, conflicts, expertise, or review
independence**. Those need independently retained evidence outside the script.
A PASS certificate must not be inferred from a method name or call shape.

Unknown/partial coverage is incompatible with a reusable certificate label.

## Scoring and disagreement

After both reviewer submissions are received, run:

    python -m scripts.score_pe_external_adjudication \
      --packet /path/reviewer_packet.json \
      --mapping /path/INTERNAL_mapping_DO_NOT_SEND.json \
      --corpus-report /path/pe-cross-repo-corpus/report.json \
      --reviewer-a /path/reviewer-a.json \
      --reviewer-b /path/reviewer-b.json \
      --output /path/score.json

The tool checks source identity, packet hash, distinct reviewer IDs, complete
task coverage, explicit allowed values, and nonempty rationales.

Every disagreement is preserved. An independent third reviewer should
adjudicate disagreements with a written rationale before a consensus
security result is reported. The scorer labels neither an unknown nor a
disagreement as proof of reusability. Until independent reviewer identity,
expertise, absence of coordination, and adjudication are externally verified,
the report remains `independently_adjudicated=false`.

The repository's unit tests use **synthetic fake reviewer IDs and labels**
solely to exercise the scoring contract. They are not empirical findings.

## Construct validity and future confirmatory work

These development cases were selected and evaluated by OVK researchers.
They are **not a prospective held-out confirmatory benchmark**. A confirmatory
cohort needs independently selected repositories, frozen reference identities,
a pre-registered source/security property taxonomy, and blinded labels
gathered before exposing planner predictions. Report:

- coverage of every governed effect (including unmodeled sinks);
- model false reuse against externally adjudicated invalidations;
- unknown/abstention rate, not hidden within accuracy;
- unnecessary reverifications only for *eligible historical PASS evidence*;
- native work suppressed and full end-to-end costs separately;
- failures, disagreements, reviewer confidence and source closure limitations.

The proof subject is scoped Python/FastAPI Protected Effects. Production
reliance stays unauthorized; this research protocol is not a repository
governance or deployment gate.
