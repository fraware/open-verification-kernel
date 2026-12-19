# Cross-repository Protected Effect revision corpus

Research scope only. **No production reliance or independent human adjudication.**

This corpus preserves byte-for-byte source snapshots from two independent
upstream projects (not independent evaluators):

- Langflow, MIT license, src/backend/base/langflow/api/v1/users.py
- Prefect, Apache-2.0 license, src/prefect/server/api/deployments.py

Each source copy is pinned to a full upstream commit SHA, original Git blob SHA,
and source path in manifest.v1.json. The runner recomputes Git blob identities
before parsing. Source copies are unmodified; the upstream LICENSE files are
included for attribution.

## Selection and coverage

Five real historical transitions were selected before querying OVK's reuse
output: two Langflow security/identity feature changes, a Prefect bulk-deletion
endpoint addition, a route-dependency refactor, and a PATCH error-handling fix.

The profile explicitly identifies only the calls listed in manifest.v1.json.
Static resource names identify capabilities for *source coverage*, not the
actual user, tenant or deployment authorized at runtime. Imported dependency
functions, permission services, database services and worker semantics are
outside the single-file source universe.

The separate AST oracle enumerates route-local calls of exactly those
configured sinks. It treats an effect as potentially reusable only when the
effect occurrence key and the whole enclosing handler AST are unchanged.
This is conservative and intentionally independent of Assurance IR, semantic
support digests, and the incremental planner.

The evaluation reports:

1. Source-oracle effects requiring re-verification.
2. Effects the OVK planner would reuse and reverify.
3. Unsafe reuse relative to the conservative AST oracle.
4. Excess re-verification relative to that oracle.
5. Every source sink omitted from the compiled IR.
6. Source-extractor coverage, unsupported constructs, and same-checker statuses.

A result with zero unsafe reuse and nonzero unmodeled sinks is **not** a
complete security result. Coverage and reuse correctness must be evaluated
separately. Whole-handler AST identity is an insufficient oracle for
subtle semantic changes in imported modules, configuration, framework
versions or runtime state.

## Blinded evaluation boundary

No external annotator has submitted labels for this corpus. There are no
adjudicated ground-truth security outcomes, independent inter-rater statistics,
or customer adoption results. The runner must always report
independently_adjudicated=false.

For independent evaluation, freeze the source/manifest and model-head
identities first. Give reviewers the *source* and stated security property,
not the planner output, effect IDs, model verdicts, or this run's outcomes.
Require explicit labels for source coverage, semantic-change invalidation,
and unknown/unresolved dependencies with confidence and rationale. Resolve
disagreement by a separate adjudicator and retain every abstention.
Treat such results as a new confirmatory cohort, never retroactively as an
independent validation of these development-selected revisions.

To run this exploratory corpus:

    python -m scripts.run_pe_cross_repo_revisions --output-dir /tmp/ovk-cross-repo

The output directory must be empty. Logs and raw JSON/Markdown are captured by
the research qualification workflow.
