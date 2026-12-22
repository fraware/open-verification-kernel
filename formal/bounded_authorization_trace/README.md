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


## Concrete source-to-abstract trace simulation

This research extension introduces Source.Stmt, a separate restricted source
language with skip, fail-closed tenant check, protected write, sequential
composition and nondeterministic binary branching. It has an inductively
defined execution relation with concrete trace events and separate normal /
denied outcomes. It counts effects produced before a subsequent denial.

The Lean theorem executes_refines shows that every unauthorized concrete-model
execution giving a write event has the matching abstract effect-reachability
witness; successful execution has abstract continuation. The theorem
no_unauthorized_source_write derives the bounded source-model safety result
from a negative abstract checker decision. These theorems are about the
formally defined restricted language, and their correctness is assessed by
the pinned Lean 4.35.0 checker.

The Python AST recognizer in source_subset.py accepts one precise real
FastAPI-like shape: a fixed APIRouter/Depends import, an explicit import
of require_authenticated_tenant from reviewed_auth, one router construction,
one statically decorated synchronous POST handler, a requested tenant and
Boolean flag, and an authenticated tenant supplied through
Depends(require_authenticated_tenant). Its body supports only direct tenant
inequality checks
that raise PermissionError, direct calls to protected_write on the requested
tenant, pass, sequence, and explicit two-sided conditionals on the flag.

For each supported source, the frontend emits a Source.Stmt term, an exact
source SHA-256, a normalized AST SHA-256 and a generated Lean theorem
obligation. CI binds the input to a separately supplied full Git commit,
compares the checked-out source with the committed Git blob, and then checks
the generated Lean proposition. Local developer mode lacking that Git check
is explicitly marked git_subject_bound=false. Unsupported Python constructs
and changed worktree bytes are rejected.

The trusted binding assumptions are material. The requested and authenticated
tenant identities must be exact built-in nonnegative integers, and the
reviewed_auth.require_authenticated_tenant dependency must actually deliver
a server-authenticated tenant rather than a value controlled by the request.
The frontend verifies the syntactic Depends binding only; it does not verify
that imported authentication provider's implementation or that FastAPI
resolves it correctly. The feature flag must be an exact Boolean, the built-in
exception must not be redefined, the direct
protected_write callable must have the reviewed effect semantics, and
middleware, dependency injection, aliases, monkeypatching and dynamic dispatch
must not change the execution. Python type annotations do not enforce these
conditions at runtime.

The tests include an independent empirical reference run of pinned Python
fixture code under primitive trusted stubs. The proof does not establish
correctness of the Python frontend, actual CPython execution, the installed
FastAPI runtime, the environment bindings, or correspondence with OVK's
full Assurance IR. See issue #239 for the still-open theorem obligations.

### Reproduce

From the formal/bounded_authorization_trace directory:

    lake build
    lake check --paranoid
    python3 -m unittest -v test_source_subset
    python3 source_subset.py --source fixtures/safe_handler.py \
      --lean-output /tmp/SafeCertificate.lean \
      --json-output /tmp/safe-obligation.json \
      --repo-root "$(git rev-parse --show-toplevel)" \
      --git-head "$(git rev-parse HEAD)" --expect safe
    lake env lean /tmp/SafeCertificate.lean

The emitted JSON has checked_by_lean=false because the frontend itself cannot
know or attest whether a trusted kernel check was executed. The Lean-generated
claim concerns the translated model, not an unrestricted Python program. A
later independent program/source refinement theorem is essential before any
application-wide formal safety claim.

## Python-core refinement and nonnegative HTTP tenant domain

The latest research fragment adds a distinct Lean PythonCore statement language,
a universally quantified forward simulation into Source.Stmt for unauthorized
contexts, and an exact-Git AST frontend that emits proof obligations for the
richer statement structure. The safe fixture additionally produces a specific
Lean theorem that all executions in the defined PythonCore semantics exclude
unauthorized protected-write events. Unsafe fixtures produce positive mayEmit
results, not a safety theorem.

The requested path tenant is explicitly declared using the exact syntax
Annotated[int, Path(ge=0)]. The source recognizer refuses missing or altered
numeric bounds, and pinned FastAPI tests check negative path values are
rejected before effect execution. The imported Depends authentication provider
must independently produce an exact nonnegative trusted tenant. Both that
provider's implementation and actual CPython/FastAPI-to-PythonCore refinement
remain unproved. See PYTHON_CORE_REFINEMENT.md and issue #239.

## Canonical Lean-owned generated source

A new experimental [Lean-owned FastAPI source generator](CANONICAL_FASTAPI_SOURCE.md) takes a fixed typed PythonCore command term as authoritative input, emits exact Python bytes, and proves a universal unauthorized-write exclusion theorem for the canonical guarded-write model. CI checks the generator's exact bytes against both committed fixtures and exact Git blobs, then validates actual runtime behavior separately. This establishes source-byte provenance, not general CPython/FastAPI interpreter soundness, imported authentication provider security, or OVK Assurance IR correspondence. Normal production/release authority is unchanged.

## Interpreting the integrated experiments

| Evidence | Scope |
| --- | --- |
| [Temporal model](TEMPORAL_EFFECT_SOUNDNESS.md) | Lean checks the transition system and its authorization predicate. |
| [Transactional reference](TRANSACTIONAL_EFFECT_CONTRACT.md) | Differential schedules compare observed SQLite effects with an executable model. |
| [Linux isolation](OS_EFFECT_ISOLATION.md) | Separate identities restrict direct database access under the tested permissions. |
| [Administrative control](AUTHENTICATED_ADMIN_CONTRACT.md) | Test authorities exercise signed provisioning, revocation and dispatch ordering. |

For a capability subject to revocation, the relevant ordering is the
serialization of the revocation and protected write. Sending a revocation
request alone establishes no ordering. A later revocation leaves earlier
committed effects intact.

Treat the Python implementation, SQLite transaction semantics, cryptographic
libraries, clock, supervisor, key custody and operating system as trusted
components. The runtime-to-Lean and source-to-OVK correspondence obligations
are open in [#239](https://github.com/fraware/open-verification-kernel/issues/239).
Independent review, external key governance and deployment evidence are
separate from these tests. See [#246](https://github.com/fraware/open-verification-kernel/issues/246).
