# Canonical runtime binding closure: audited Git source to live FastAPI objects

**Status:** development-only point-in-time runtime inspection. Not an authenticated
signer, production runtime monitor, CPython proof or release authorization.

## Problem

The Lean-owned canonical generator in draft #244 constructs exact Python source
bytes from a typed program and checks the corresponding abstract-model theorem.
A correct kernel theorem and source blob identity are insufficient to establish
that Python subsequently resolves the expected authenticated provider and
protected-write callable, or that FastAPI registered the expected endpoint.

The standalone runtime_binding_contract.py checks this additional boundary
against actual CPython 3.11 and FastAPI 0.168.3 objects. Expected identities
must come from a separate reviewer-controlled source, not from an untrusted
producer report.

## Admitted evidence and checks

The reviewer supplies exact Git HEAD, source file, repository root, an
independently expected canonical source SHA-256, expected authentication and
sensitive-effect function objects, separately pinned SHA-256 digests of those
objects' Python code objects, and a live application/handler identity. These
expected values require authentication outside the process under review;
the test fixture snapshots them at construction only for adversarial tests.

The verifier binds the source bytes to the checked-out Git object, independently
reparses the supported safe Python AST, and recompiles the exact source with
explicit Python compiler flags. It compares the complete handler code object
with the actual loaded function, inspects the actual global symbol resolution,
checks the exception builtins and framework constructors, and verifies the
FastAPI APIRoute method, path, endpoint, direct authentication dependency and
empty dependency-overrides map.

The test harness itself now compiles with explicit dont_inherit=True and
optimize=0 so ambient future flags from the calling test module do not silently
modify the compiled Python program.

## Negative controls

Pinned actual FastAPI/HTTPX runtime tests use ephemeral genuine Git repositories
and deliberately perturb:
- the expected Git SHA and canonical source digest, and the workspace bytes;
- the sensitive-effect global and PermissionError lookup;
- the imported authentication provider and FastAPI dependency overrides,
  including the effective route's own provider object and the module export;
- in-place mutation of the authentication provider's or sensitive sink's
  code object while their Python function identities stay unchanged;
- the registered route endpoint and the handler code object;
- global bindings after a previous successful inspection.

Every case is refused on reinspection. The first snapshot expressly reports
that it is not valid after runtime mutation.

## Boundaries

An independently pinned code-object hash still does not authenticate any
mutable closure state, global dictionary, external service configuration,
provider secret, or future function replacement. Python marshal identity is
versioned interpreter metadata, not a proof of semantic correctness.

A successful report means only that, at that instant, source and the actual
runtime route/bytecode/bindings are consistent under these local checks.

It does NOT authenticate the reviewer-supplied expected functions, prove that
the authentication provider rejects attacker-controlled identities, prove the
sink's complete effects, qualify dynamic imports or middleware, prevent
subsequent process mutation, or prove CPython-to-PythonCore operational
correspondence. A malicious in-process actor could modify both the runtime and
the checker; a snapshot is not a continuous reference monitor.

A production-grade security result still needs independently authenticated
provider/sink implementation identities and explicit time-valid mediation
at protected-effect dispatch. The source-to-OVK Assurance IR refinement,
proof-term transport, trust policies and independent external reviewer
qualification remain open under issue #239. Ordinary OVK merge/release behavior
is unchanged.

## Reproduce

The exact-head Real FastAPI Source Contract Validation workflow installs
Python 3.11, FastAPI 0.168.3 and HTTPX 0.29.0, then runs the existing AST/core
and runtime corpus plus test_runtime_binding_contract.py. The independent
Lean/canonical-source workflows remain separate gates.

No production activation or external credential is needed for this test-only
research artifact.
