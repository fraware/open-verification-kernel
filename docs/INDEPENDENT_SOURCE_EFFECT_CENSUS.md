# Independent configured-effect census: first source-to-IR correspondence gate

**Status:** research-only, advisory, stacked on draft PR #237. This does **not** prove unrestricted Python behavior or authorize production reliance.

## Question

When a source-derived Protected Effect model says that it has checked every configured sensitive operation, have any of the **syntactically direct calls to those declared operations** been omitted from the model?

This is a narrower question than program correctness and a necessary diagnostic for the long-term source-to-model soundness problem. Missing a configured sensitive call permits an apparently valid model proof about the wrong behavioral scope. The additional scanner is deliberately independent of the FastAPI extractor's route summary, semantic support, and incremental planner.

## Method

The reviewer supplies exact Git base/head commit identities independently, and the verifier:
1. Reads the **base-governed** Protected Effect profile and its declared `sink_effects` mapping from Git.
2. Enumerates the entire Git Python-file tree at the source revision, not merely `profile.source_paths`.
3. Reads and parses exact Git blob bytes; limits the census to 500 Python files and 8 MB (larger source sets remain unqualified).
4. Enumerates direct `ast.Call` occurrences whose callee is syntactically identical to a declared sink name, including calls inside unexpected files.
5. Rejects ambiguous same-line occurrences, non-call references/aliases to declared sinks, dynamic dispatch constructs, non-route placement, syntax failures, and unsupported route shapes as unresolved.
6. Compares every observed `(path, line, effect_name)` occurrence with the source origin of the corresponding modeled Protected Effect, then checks the exact literal route method/path against the IR's associated entrypoint.
7. Runs the census independently against both base and head IR, and refuses the opt-in original-evidence packet verification when either is anything other than `matched`.

A match establishes only a **literal configured-sink occurrence and route-attribution census** relative to the independently selected Git tree and a base-governed profile; GitHub event provenance is not independently authenticated here. It does not establish that the configured sink list is complete, that imports/aliases/dynamic dispatch cannot invoke additional operations, that all framework routes behave as modeled, that a dependency is effective, or that a machine claim matches human requirements.

## Failure classes

| Observation | Result | Interpretation |
|---|---|---|
| One directly called configured sink represented once in the IR with matching path, source line and effect name | `matched` | Syntax-level configured-call census satisfied |
| New configured sink in an unmodeled Python file | `mismatch` | Source effect omitted |
| IR effect lacking a corresponding direct source call | `mismatch` | Model assertion not explained by this bounded syntax |
| Source route method/path differs from its modeled entrypoint, even when the sink call's source line is unchanged | `unresolved` | Route correspondence not established |
| `getattr`, `eval`, aliases, unsupported placement, parse failure, ambiguous duplicate source line | `unresolved` or `mismatch` | No claim of complete correspondence |
| Empty profile/source universe or no qualified source calls | `unresolved` or `no_governed_calls` | No positive security result |

Cases exceeding the file/byte limits or missing exact Git material are rejected, not silently truncated.

## Proof obligations still open

The following implications are **not established** by this census:

```text
DirectConfiguredSourceCallCensusMatches(IR)
  DOES NOT IMPLY
AllRuntimeEffectsAreRepresented(IR)

AllRuntimeEffectsAreRepresented(IR) AND ModelSatisfies(φ)
  REQUIRES additional source semantics, refinement, environment,
  dependency closure and trusted-checker obligations
  TO IMPLY ProgramSatisfies(φ)
```

A future formal theorem must define a bounded operational semantics for actual source-program behavior, prove that all relevant concrete transitions are conservatively represented by the extracted model under explicit assumptions, and separately establish verifier soundness. A count of AST calls is useful diagnostic evidence, not that theorem.

The initial corpus is project-authored development evidence, not a held-out independent accuracy estimate. Tests include matching source/IR, omitted sink calls, aliases and `getattr`, malformed files, non-route calls, and ambiguous same-line effects. These cases are fully reproducible through the scoped GitHub Actions qualification workflow.

## Production implication

This new gate only constrains opt-in source model evidence verification. It does not alter ordinary `ovk check` merge decisions, source-profile strictness, historical-certificate reuse, or released artifacts. The original source-to-model and external adopter qualification obligations remain open under issues #177, #178, #195, #216 and #230.
