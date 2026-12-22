# Source-coordinate-insensitive Protected Effect reuse (research v4)

Status: **development only; production reliance unauthorized**.
Implementation: `ovk/core/incremental_assurance.py`.
Qualification: `tests/test_protected_effect_semantic_projection.py` and
`benchmarks/pe_reuse_source_corpus/`.

## Objective

Source-line insertions must not invalidate unchanged protected effects. V3
included source coordinates inside `SemanticOrigin` provenance. A frozen
upstream FastAPI revision moved two DELETE route handlers while retaining
identical handler ASTs and identical non-positional semantic support. V3
reverified both despite this evidence.

The correction must preserve route/effect identity, CFG evidence, access-control
declarations, bindings, contract closure, extraction coverage and policy.

## Restricted projection

Let I be a fully compiled Assurance IR and e one protected-effect identity.
Let S3(I,e) denote its complete v3 semantic-support tree. Define
pi_loc recursively:

1. Only a value reached through `origin` or `read_origin` is considered.
2. That value must match the **exact serialized SemanticOrigin shape**, and
   its `source_range` must match the **exact serialized SourceRange shape**.
3. Set `start_line`, `end_line`, `start_column` and `end_column` to null.
4. Preserve source-range path, provenance path, extractor ID/version,
   material digest, all other semantic fields, and list order.
5. For unknown/future origin shapes, preserve the complete value unchanged.

The v4 reuse address is the existing canonical content digest of
pi_loc(S3(I,e)), with `semantic_slice_schema` set to
`ovk.protected_effect_semantic_slice.v4`. The version marker domain-separates
v4 from v3 even when the remaining support is identical. Old cache entries
cannot cross into the new scheme by accident.

The full Assurance IR, source coordinates, and signed evidence continue to
retain their original provenance.

## Conditional preservation argument

Let V(I,e) denote the current Protected Effect evaluator's result for effect e.
Assume:

1. Both IRs are compiled correctly from authenticated source revisions under
   the same trusted compiler semantics and a complete declared source scope.
2. The post-compilation evaluator depends only on non-coordinate fields
   committed to by the semantic-support tree. Source-line-to-CFG binding has
   already been performed by the source extractor.
3. The projection preserves every checker-relevant structural field, including
   graph digest, guard and cut evidence, bindings, transitive contracts,
   interpretation evidence, coverage, assumptions, and unknown markers.
4. The protected-effect identity denotes the same source occurrence.
5. The only omitted differences are the four recognized source coordinates.

Under these assumptions, equality of the v4 support digests (subject to
canonical hashing's collision-resistance assumption) entails equality of
the evaluator's relevant inputs, and hence equality of V(I,e) for the two
revisions.

**This is a conditional engineering argument, not a machine-verified theorem.**
The trusted compiler and the accuracy of source-to-IR mapping remain an
explicit part of the trusted computing base. An incorrectly omitted sink,
guard, or dependency is outside the result.

The projection does not establish a fresh PASS. Reuse still passes
independent evidence-admission checks for sealed prior PASS, signatures,
policy, checker identity, runtime fingerprint, expiry, revocation,
and non-controlling decision provenance.

## Adversarial controls and falsifiers

- Location-only edits preserve the v4 digest while changing the full
  Assurance IR digest. The test exercises signed cache reuse and head reissue.
- Changed `origin.material_digest` must invalidate reuse.
- Changed guard, resource binding, contract support or CFG/cut evidence must
  invalidate reuse; the existing historical mutation replays remain mandatory.
- Unknown provenance shapes must refuse coordinate normalization.
- Frozen FastAPI source pairs must match upstream Git blob identities and a
  separate project-maintained AST oracle's source-sink census.
- The planner and oracle must agree on every reused source occurrence,
  with zero unmodeled governed sinks on the chosen fixtures.

This projection intentionally does **not** normalize CFG graph digests.
Those digests commit to support potentially material for PASS; suppressing
their differences would undermine the preservation argument.

## Empirical and institutional limits

The initial source-derived corpus covers one file from one external repository.
Its second AST implementation was written by the project, not by a blinded
independent evaluator. Import closure and cross-module authorization semantics
are outside its extraction scope. Synthetic native-Z3 equality benchmarks
measure suppressed solver invocations, not production throughput.

This change is restricted to the draft research branch. Independent,
consenting applications, blinded adjudication, broader source coverage,
cross-repository calibration and a defensible production trust-boundary audit
are still necessary before release authorization.
