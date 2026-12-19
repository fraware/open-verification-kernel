# Python-core trace refinement: proof boundary and source-to-model obligations

**Research status:** draft, scoped formal verification. The results are about a
restricted, explicit source-like language and a versioned, separately tested
Python AST frontend. They are **not** unrestricted FastAPI or CPython proofs.

## Why this step matters

The earlier frontend in source_subset.py recognizes Python AST and immediately
emits Source.Stmt values such as checkTenant and protectedWrite. Checking a
theorem about those values does not establish that the translation preserved
the original Python program. An incorrectly classified source-level sensitive
call could produce a valid negative proof about the wrong model.

The new workflow has independent stages:

1. Exact committed Git Python bytes are read under a reviewer-supplied commit.
2. The existing Python AST recognizer admits one fixed, narrow FastAPI route
   syntax and records source and normalized AST digests.
3. A separately implemented AST reader preserves literal inequality branches,
   raised denial, calls to the configured protected operation, sequences and
   Boolean conditions as distinct PythonCore.Stmt constructors.
4. The Python-core AST and original source-model parser must agree in structure;
   disagreement fails closed.
5. The generated richer Lean term is lowered by Lean's own
   PythonCore.lowerUnauthorized. The kernel checks the resulting effect status.
6. PythonCore.executes_refines_source proves trace-preserving simulation for
   every execution in the **defined Python-core operational semantics** in an
   unauthorized context. This includes effects before denied termination.
7. PythonCore.no_unauthorized_write composes this simulation with the already
   proved abstract checker soundness.

In the admitted language a tenant mismatch executes the guarded branch;
raising PermissionError terminates denied; protected_write emits an effect;
the feature flag chooses its Boolean branch; and a sequence preserves effects
from prefixes even when a later operation aborts.

Lean's lowering is explicitly unauthorized-context-specific. It does not claim
authorized-state simulation or correctness for arbitrary Python operations.

## Reproduce

From formal/bounded_authorization_trace:

    lake build
    lake check --paranoid
    root="$(git rev-parse --show-toplevel)"
    sha="$(git rev-parse HEAD)"

    python python_core_bridge.py --source fixtures/safe_handler.py \
      --lean-output /tmp/PythonCoreSafe.lean \
      --json-output /tmp/PythonCoreSafe.json \
      --repo-root "$root" --git-head "$sha" --expect safe

    lake env lean /tmp/PythonCoreSafe.lean

The expected Git commit must come from the reviewer-controlled checkout or
trusted CI event, not solely from a producer-supplied report. The generated
certificate is not a signed attestation. Its report records all critical
unproved authority conditions as false, including Python frontend correctness,
CPython semantics, imported authentication provider, the current OVK
Assurance IR correspondence and production relying authorization.

The CI also generates obligations for an effect-before-denial fixture and an
unsafe feature branch, each with a positive mayEmit result. All three are
checked by Lean, not just printed. For the admitted safe term, the generated
Lean file additionally proves a universally quantified theorem excluding
protected-write events in every unauthorized PythonCore execution. Unsafe
terms receive no such safety theorem.

The supported source now requires a concrete HTTP domain check:
requested_tenant: Annotated[int, Path(ge=0)] using exact import syntax.
The AST checker refuses a plain int annotation, changed lower bounds, or a
different Path validation predicate. The pinned real FastAPI runtime tests
also check that a negative tenant path is rejected with HTTP 422 before
any protected effect. This narrows the mismatch with the Lean Nat domain;
it is an empirical framework validation, not a proof of all deployment
parsing behavior. Authenticated tenant identity remains the responsibility
of an independently qualified imported dependency.

## Empirical differential controls

Tests cover guard polarity changes, altered sink arguments, aliases, dynamic
calls, unreviewed authentication imports and declarations, unsupported syntax,
exact Git/dirty-workspace refusal, stale-certificate invalidation and
unsafe-as-safe expectation refusal.

Actual pinned FastAPI/HTTPX runtime executions are compared with an independently
written Python-core reference interpreter for all 54 combinations of requested
tenant, server-supplied tenant and feature flag across three fixture programs.
The comparisons cover complete sensitive-effect traces and normal/denied
outcomes. An intentionally untrusted dependency override demonstrates that a
syntactically valid Depends binding can be insecure if the provider is
untrustworthy. This negative control is not a claim about FastAPI vulnerabilities.

The tests are internal development evidence, not independent generalization
or a machine proof of Python runtime behavior.

## Verified versus assumed

| Component | Evidence status |
| --- | --- |
| Abstract unauthorized-event soundness | Previously checked in patched Lean |
| PythonCore-to-Source.Stmt trace simulation | New Lean theorem, pending exact-head qualification |
| Negative event result for formal PythonCore executions | Derived Lean theorem, pending exact-head qualification |
| Python AST frontend preserving input meaning | Tested; not machine-proved |
| Exact source bytes and Git subject | Local Git identity checks, not external event authentication |
| CPython, imports, FastAPI route semantics and global bindings | Unproved |
| Authenticity and correctness of reviewed_auth provider and real sink | Unproved environmental contract |
| PythonCore-to-OVK Assurance IR refinement and effect closure | Unproved |
| Publicly verifiable issuer proof and production relying authority | Not authorized |

## Exact remaining theorem

The critical missing implication is:

    Actual CPython/FastAPI execution of accepted source bytes
       -> PythonCore.Executes source-model trace under identical inputs

A formal concrete semantics must account for the admitted Python fragment,
parsing, imports, decorator registration, HTTP type conversion, dependency
resolution, exceptions, global bindings and protected effects. Proving the
Python-core lowering alone does not establish this premise.

A separate theorem must link the result to OVK Assurance IR and durable
guarantee definitions. Independent review, externally adjudicated examples
and release trust remain necessary: issue #239.
