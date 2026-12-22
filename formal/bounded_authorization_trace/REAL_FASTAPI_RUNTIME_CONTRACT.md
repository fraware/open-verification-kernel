# Real FastAPI dependency-injection differential validation

**Status:** experimental, development-only runtime validation stacked on the bounded
source-language Lean research. It neither certifies deployed authentication nor
proves correspondence of unrestricted CPython execution to Lean source semantics.

## Motivation

The first proposed source fixture had a fundamental authentication ambiguity:
an ordinary FastAPI parameter annotated as an integer is request-controlled
under normal FastAPI dependency interpretation. Merely naming it an
authenticated tenant would have created a false security premise.

The corrected source fragment imports an explicitly named authentication
dependency and declares:

    authenticated_tenant: int = Depends(require_authenticated_tenant)

The bounded AST frontend rejects ordinary request parameters, changed dependency
providers and unsupported handler signatures. The imported provider's
implementation is an *external trusted obligation*, not something the
frontend certifies.

## Runtime test setup

Pin Python 3.11, FastAPI 0.168.3 (released 17 December 2026) and
HTTPX 0.29.0 (released 26 November 2026). The GitHub Actions workflow prints
the actually resolved transitive dependencies.

Use the actual FastAPI router, dependency-injection machinery, request
parsing and TestClient against three full source snapshots:

1. A direct tenant check followed by one protected write.
2. A protected write followed by a check that aborts.
3. A conditional with one safe and one unsafe branch.

The test-only reviewed_auth provider reads an explicit *server-side fixture*
value; it does not read client query parameters, arbitrary headers or user
supplied tenant IDs. The source module is loaded with one controlled
protected_write stub that records the effect. This permits testing whether
FastAPI actually resolves the declared dependency and whether a query
parameter named authenticated_tenant is ignored.

The finite differential enumeration covers requested tenants {0,1,2},
server-authenticated tenants {0,1,2}, and both Boolean flag values on all
three snippets. A denied request that writes before raising still counts as
a sensitive effect. No runtime test interprets an HTTP 500 response as a
satisfactory user-facing denial policy: this study's narrow predicate concerns
protected side effects.

## What success demonstrates

The pinned FastAPI implementation, under these controlled fixture bindings,
does not allow caller query parameters to override the imported dependency,
and the observed sensitive writes agree with the anticipated small-subset
source behavior for the enumerated inputs.

A successful empirical test does NOT prove:

- correctness of the real reviewed_auth implementation in any deployment;
- absence of any unmodeled middleware, request hooks, monkeypatching, runtime
  import substitutions or side effects from external dependencies;
- completeness of the AST frontend's admitted source semantics;
- a Lean theorem about CPython source-to-model simulation;
- general FastAPI authorization correctness or production release authority.

The Lean proofs apply to Source.Stmt's explicitly defined operational
semantics. The binding from the actual FastAPI runtime and imported trusted
provider to those semantics requires independent qualification. The tests
are an independent behavioral falsification opportunity, not a proof of
that binding.

## Reproduce

From formal/bounded_authorization_trace:

    python3 -m pip install "fastapi==0.168.3" "httpx==0.29.0"
    python3 -m unittest -v test_source_subset test_real_fastapi_runtime

The GitHub workflow executes these in a fresh pinned Python 3.11 environment.
Exact installed transitive versions are recorded by pip freeze, but a complete
hash-locked Python dependency closure is still outstanding.

## Next step

Replace the test-only reviewed_auth provider with a separately verified
authentication source and pin the full imported dependency closure. Prove a
concrete-to-Source.Stmt relation for a restricted typed Python semantics in
Lean, with explicit module resolution, exception propagation, route attachment
and side-effect preservation. Until that is done, the result must remain a
conditional empirical check, not a certificate for any external production
program.

## Enforcing the modeled Nat request domain

A plain Python int annotation permits negative HTTP path values, while the
Lean source semantics uses natural-number tenants. The new admitted handler
therefore requires Annotated[int, Path(ge=0)] with an exact import and fixed
ge=0 bound. The pinned real FastAPI test asserts that /protected/-1 is
rejected with HTTP 422 and no new sensitive-write event. The annotated
nonnegative request is not sufficient to authenticate the tenant: the
reviewed_auth dependency remains a separate external trust obligation.

The adversarial test intentionally replaces the dependency provider with
one that accepts a request-controlled authenticated_tenant parameter.
Its successful bypass under this deliberately malicious override demonstrates
the assumption's necessity; it does not demonstrate a vulnerability in the
original reviewed provider or establish real-world authentication quality.

The independent PythonCore reference interpreter now compares complete
protected-event sequences and termination outcomes, not only Boolean write
presence, for all 54 enumerated fixture/input combinations. This is finite
differential testing, not a machine proof of CPython-to-Lean correspondence.
