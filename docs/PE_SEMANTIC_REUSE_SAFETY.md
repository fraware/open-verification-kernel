# Protected Effect semantic reuse: current development safety contract

This document describes the IR-level advisory checker only. It neither
authorizes deployment nor asserts complete source-extraction soundness.

## Reuse identity

`protected_effect_semantic_slice.v3` binds each protected effect's direct
support and the complete named transitive closure of referenced
`FunctionContract.depends_on` declarations. Unresolved dependency names,
duplicate stable names, CFG dominance, control-point/cut evidence,
resource-pair binding candidates, bypass and interpretation evidence are
conservatively represented. Cycles terminate by visited stable name.

The Protected Effect checker is `0.6.7`: prior 0.6.5/0.6.6 cache entries
are ineligible for v3 cross-revision reuse. Version changes are intentional
invalidation, not a proof of semantic correctness.

## Caller-supplied plans

`execute_incremental_protected_effect_assurance` recomputes and compares a
caller-supplied plan against the canonical semantic partition, including
transitive contract impact, before attempting reuse. Internally constructed
plans do not incur duplicate validation work.

The standalone `evaluate_incremental_reverification` API now requires
`base=base_ir` as a keyword argument in addition to `head` and `plan`.
This is an intentional compatibility change: the head digest alone does not
authenticate a claim about a predecessor's changed obligations.

## Reproduced controls

- Historical v1 reused PASS when CFG dominance was refuted, an unlisted
  resource binding changed, or a collective authorization cut disappeared.
- Historical v2 directly admitted sealed PASS after an indirect function
  contract changed, because its slice omitted that dependency.
- Historical executor accepted a SHA-bound fabricated plan that omitted a
  transitive re-verification obligation.
- New controls preserve unrelated changes as valid reuse candidates and
  reject stale dependencies, tampered plans and unsupported checker identities.

The exact historical regressions and v2/v3 cache replay live on stacked
research PR #233; product CI tests the corrected code. These controlled
IR-level results do not prove source-level attack reachability or historical
certificate soundness in general. Tier 2 native adapters are unqualified.
