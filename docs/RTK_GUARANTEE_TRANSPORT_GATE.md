# Predecessor-bound guarantee transport admission

**Status:** research implementation; non-controlling; no independently established
soundness theorem. Implementation: `ovk/core/guarantee_transport.py`.

## Claim boundary

`GuaranteeAssuranceSnapshot.status == established` represents establishment of
the *typed Protected Effect machine assertion* under OVK's extraction/checking
model. `GuaranteeSpec.statement` is descriptive metadata. A snapshot status is
not a formal proof of the entire English declaration.

An additional, different assertion is needed for *guarantee-definition
continuity*: whether a predecessor's durable guarantee and its signed evidence
have been carried into the target context without silently redefining the
guarantee. This is what the new admission function checks.

## Function contract

`evaluate_guarantee_transport_admission(source, target, guarantee_id,
source_spec, target_spec, source_evidence, target_evidence, signature_key)`
returns
`GuaranteeTransportAdmission(eligible, reason_codes, ...)`.

A successful result is conditional on supplied snapshots being authentic
outputs of the OVK evidence-admission machinery. In particular, it checks:

1. Structurally consistent source and target snapshots and the same repository.
2. Exact immediate-predecessor revision linkage.
3. Independently supplied source and target `GuaranteeSpec` declarations
   matching their own snapshot definition digests, typed machine-claim fields,
   descriptive statements, and dependency lists.
4. Identical policy digests and identical full `GuaranteeSpec` definition
   digests for the selected stable guarantee ID.
5. Unique bound Protected Effect identity, identical semantic-support digests,
   and unchanged typed machine claim.
6. A freshly established predecessor and target establishment specifically from
   **reused** evidence. The current v1 admission scope is dependency-free:
   one pair of PE records cannot justify the transitive dependency closure.
   Both evidence records must also match their snapshots' base/head and IR
   identity fields.
7. Supplied evidence digests matching the source and target snapshot records,
   typed PASS claims, supported schemas, complete integrity envelopes,
   expected checker identity/version, complete signed coverage,
   non-controlling decision scope, and signature/input-digest integrity.
8. Exact semantic-artifact identity and signed direct reuse lineage from the
   target reissue artifact to the supplied predecessor evidence digest.

A rejected admission is **neither an INVALID proof nor a counterexample** to
the target claim. Fresh target verification could independently establish the
target machine assertion.

## Important boundaries

This function does not determine whether a prior formal proof remains
semantically admissible under an independently specified target native verifier.
In particular, it does not prove extraction completeness, checker soundness,
the adequacy of human intent, environmental correspondence, or global repair
minimality. It recomputes both supplied `GuaranteeSpec` digests and cross-checks
the recorded claim fields, yet it does not independently establish that these
declarations were selected from the governing repository manifest at the
specified source and target revisions. Both declaration authority and the
snapshot producer remain external trust assumptions; evidence and snapshot
signatures alone are insufficient to authenticate them. The manifest governance,
extractor, snapshot producer, and signer need distinct validity arguments.

The function checks direct source-to-target evidence lineage. A cache returning
an evidence record reissued from an older ancestor is conservatively rejected
unless the caller supplies a directly linked predecessor. General transitive
evidence ancestry is out of scope. In v1, even directly linked reissues of a
previously reused source are conservatively deferred until a separate chain
validation contract exists. Dependencies are likewise deferred even if their
current typed claims are established; a root digest commits to dependency names,
not the definitions and evidence of the entire closure. The result explicitly
sets `production_reliance_authorized=false`.

It does not replay expiry/revocation checks for an arbitrary evaluation time.
The target reuse decision is a signed *historical* admission record. Any future
live authorization must check temporal applicability under a specified
current-time relying policy. The function is not wired to the deployment gate.

**Do not equate `eligible=True` with the abstract RTK theorem
`Applicable(E0, q1, C1, P)`.** That implication is an unproved refinement
obligation depending on the validity of the concrete extractor, verifier,
binding and policy abstractions.

## Positive and negative tests

`tests/test_guarantee_assurance_state.py` exercises direct signed reuse and
conservative rejection on changed guarantee definition or assumptions,
missing signature key, altered evidence digests or reuse lineage, revision
discontinuity, supplied-declaration/snapshot inconsistencies, mismatched signed
semantic artifacts, and conflation of fresh evidence with reused evidence.

The PR guard still evaluates the active base manifest and reviews proposed
changes separately; the new research function preserves that existing
protection. Confirmation on independent repository-native evidence and
paired verifier-cost measurements belong to a prospective experiment
(#177), not to this implementation test.

## Git-backed reviewer demonstration (development only)

Run `python scripts/demo_guarantee_transport.py --output-dir /path/to/empty/output`.
The script creates actual Git commits with a supported FastAPI route and an
explicit committed guarantee declaration, then compares three independent child
revisions and a revoked-evidence control. It preserves a Git bundle, full
source and target IR/snapshots/evidence, reuse decisions and a concise reviewer
report. The expected positive case is an unrelated documentation change; a
changed declaration with the same PE slice retains the current typed PASS but
rejects historical definition transport. A removed guard requires fresh
verification and yields a modeled violation. Revocation of the source record
requires fresh evaluation even for the otherwise reusable target.

This is a fixed, disclosed development fixture. The guard, sink and loader
semantics are profile assumptions, the HMAC key is public, runtime fingerprints
are synthetic, and fresh target evaluation uses the same checker. It is not
independent external adoption, a historical certificate oracle, or evidence of
production soundness. Exclude these cases from any confirmatory partition.

The dedicated Assurance Product Qualification workflow executes the transport regression tests directly on the recorded PR head, in addition to the demonstration. Full CI on this older research base is still a separate gate; no recovery-branch fixes are implicitly imported.

## Paired incremental verification cost experiment

Run `python -m scripts.benchmark_pe_reuse_cost --output-dir /path/to/empty/output --sizes 4 16 32 --repeats 3`. Generated source is committed in real Git histories. For each size, unchanged, one/half/all guard removals and a one-record revocation are compared with fresh full PE evaluation plus sealed evidence on the identical target IR. Order alternates; each incremental trial starts from the same copied seed cache. Count actual requested fresh effect IDs, require agreement of all typed statuses and the expected partition, and report raw paired elapsed times including planning/cache validation/reissue/fresh cache writes. Record compilation and initial seed costs separately. No speed threshold is asserted. The fixture uses trivial resource identity, no synthetic latency or native solver claim. Agreement with the same checker is a regression oracle only, not historical certificate validity or external correctness. Do not mix with the independent evaluation partition.

## Semantic-support v2 correction

The v1 slice omitted CFG dominance/cut/control-point records, bypass claims, interpretation compatibility evidence, and resource-pair candidates not explicitly listed in a path. These inputs affect the current checker. The v2 domain separator invalidates all historical v1 slice identities; checker version 0.6.6 also prevents old evidence admission. Bypass and interpretation collections are conservatively global; localized closure is future research. This is a bounded checker-support correction, not a proof of complete extractor semantics. Regression fixtures compare fresh target outcomes to actual cached execution and direct cache admission. Existing product candidate remains unchanged pending isolated qualification.

## Scoped execution optimization

The evaluator now compiles only requested effect obligations, preserving exact full-projection results. Repeated whole-IR content hashing is collapsed within a single synchronous built-in evaluation or evidence-construction call; no cross-call, identity-keyed or mutable-model cache is introduced. Custom binding callbacks retain the previous per-result digest calculation. Full and incremental execution both receive the optimization, so compare against the support-v2 corrected baseline rather than attributing all speed changes to reuse. This does not change the admissibility policy or reuse identity.

The paired optimization workflow retains the original v1 historical mutation baseline (3d36022), the support-v2 corrected baseline (a391956), and the current exact optimized head separately. Four identical mutation regressions are replayed against the historical code, where failure must specifically demonstrate stale PASS, and against current code, where the tests must pass. ABBA execution blocks on one runner compare 40 matched trials per version at 16/32 effects; require identical IR identities, statuses, reuse sets and actual fresh evaluator requests. Profile both implementations separately with cProfile; do not compare instrumented times as ordinary latency.

Historical replay refinement: three mutation controls actually returned stale PASS; interpretation compatibility was independently refused by the existing runtime checker policy. Its regression checks that v2 also detects the semantic change, preserving that refusal. Do not count it as a fourth stale PASS or enable reuse of this engine as an experimental convenience.

## Caller-supplied plan integrity

The executor and standalone selective evaluator validate caller-supplied
re-verification plans against a fresh canonical semantic partition, including
the transitive contract-impact graph. Matching base/head IR digests alone
authenticate neither effect sets nor reason codes. The standalone selective
evaluator now explicitly takes the base IR as a required keyword argument.
Automatic execution plans are already constructed internally and are not
recomputed redundantly. This change is an in-process caller-input boundary;
it does not authenticate the provenance of the supplied IR or governing source.
A paired regression holds the local semantic slice constant while an indirect
repository contract changes, demonstrating why merely validating cache
signatures and direct semantic slices does not justify skipping re-verification.

## Transitive cache-support identity (v3)

The direct cache API receives a target Assurance IR but no predecessor plan.
Consequently, semantic reuse identity must include the complete named
transitive closure of every referenced function contract. The previous v2
slice included only directly referenced contract IDs; a changed lower-level
dependency could leave its digest unchanged even though the incremental planner
would invalidate the protected effect. V3 hashes all matching declarations
reachable by depends_on, records unresolved names, handles cycles and duplicate
stable names conservatively, and isolates unrelated contract changes. The
Protected Effect checker version is now 0.6.7, invalidating v2 evidence
for cross-revision reuse. This addresses IR-level support applicability,
not the independently unproven soundness of source extraction.

The hosted qualification additionally checks out the pre-v3 research head
`a034eb2` and runs the same directly invoked cache-admission experiment at
both revisions. The v2 test is expected to accept a sealed PASS after changing
the lower-level `Repository.load` contract, while v3 rejects it by semantic
digest. This is a bounded IR-level evidence-applicability counterexample; it
does not demonstrate a source-level authorization violation.

The forged-plan regression compares unchanged direct call-site/path metadata rather than asserting an unchanged digest: the v3 transitive-closure correction now invalidates that digest. Plan-partition authentication remains a separate input boundary, and historical v1 still accepts the forged partition. Tests distinguish these two defenses rather than conflating them.
