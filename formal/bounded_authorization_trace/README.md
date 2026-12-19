# Bounded authorization trace calculus (Lean)

**Status:** independent formal research artifact, not a proof about arbitrary
Python, a released OVK backend, or a controlling security gate.

This Lean development defines a small abstract language with five commands:
`skip`, a fail-closed authorization `check`, a sensitive `effect`,
sequential composition, and nondeterministic binary choice.

For an **unauthorized** principal, `check` aborts execution. The inductive
operational semantics count effects on any reachable prefix, including effects
that precede a later abort. The compositional analyzer tracks whether execution
can continue and whether any unauthorized effect can occur.

The key machine-level propositions are:

- `finishes_sound`: a terminating unauthorized execution implies the
  analyzer permits a continuation.
- `emits_sound`: if an unauthorized effect is operationally reachable,
  the analyzer marks it possible.
- `negative_result_sound`: an analyzer result of `false` rules out an
  unauthorized effect in this exact abstract language.
- `conditional_source_safety`: extends that conclusion to a source domain
  **only under an externally supplied trace-refinement premise**.

The last theorem does **not** prove the refinement premise. No actual Python
parser, FastAPI source extractor, framework runtime, middleware, imported
dependency, or source-to-Assurance-IR correspondence is formally linked
to this calculus yet. This is the abstract side of [the actual refinement
obligation](https://github.com/fraware/open-verification-kernel/issues/239),
not its discharge.

## Reproduce

Lean is pinned to official, patched `leanprover/lean4:v4.35.0`.
From this directory:

```bash
lake build
lake check --paranoid
```

The CI workflow runs these on Linux and records exact-head status. The
`--paranoid` check invokes the independently bundled checkers available in
that pinned release. Success means these exact abstract propositions were
checked by the selected toolchain; it does not prove the toolchain itself
infallible.

## Scope of the next proof

The real scientific milestone is a concrete, source-derived trace refinement:

```text
Concrete source semantics from a documented Python/FastAPI subset
         | proved conservative correspondence
         v
Explicit abstract command/event semantics checked in Lean
         | proved analyzer soundness
         v
Conditional claim about the concrete program in the documented envelope
```

The first arrow is **not** established here. It must include byte-identified
source files, imports/callee identity, route attachment, guard fail-closed
semantics, resource equality, effect closure, exceptions, and the intended
operating environment. Unsupported constructs must be rejected, never
treated as a successful proof.

The independent Git-source sink census in draft PR #238 is a syntactic
necessary-condition check: it does not establish that first arrow either.

A theorem about a toy calculus alone is not product validation. This
artifact exists to make the soundness claim exact and to facilitate a
subsequent correspondence theorem and adversarial evaluation.
