# Transactional signed-effect reference: a bounded P0 trust experiment

**Status:** development-only source/effect security research, stacked on draft PR
#245. No production authorization, public issuer trust, OS-protected storage,
general source soundness theorem, or historical certificate reuse is claimed.

## Why this project exists

The prior Lean-verified program excludes unauthorized protected-write events
under the explicitly defined PythonCore semantics, and the runtime inspector
checks that the canonical source, handler, imported authenticator and sink are
loaded at a particular instant. Neither check guarantees that credentials are
authentic, current, bound to the exact effect being attempted, or that a
revocation cannot occur after a preliminary authorization check but before
the actual persistent write.

This experiment introduces a *real protected effect* and a different
authorization boundary:

- An external test issuer owns an Ed25519 **private** key and signs a
  structured, short-lived, single-write capability.
- The effect service receives only the issuer's **public** key, provisioned
  through a distinct administrative interface in this reference design.
- The capability binds the issuer, audience, issuer key ID, tenant, exact
  operation, exact resource, distinct token ID, issuance time, not-before
  and expiry. Encoding is canonical, exact-fields-only, versioned and
  domain-separated before signing.
- A SQLite BEGIN IMMEDIATE transaction verifies the signature, active key,
  time bounds, revocation, unconsumed token ID and requested tenant, then
  inserts an **actual persistent effect row in the same transaction**.
- Administrative key provisioning, key deactivation and token revocation
  are exposed on a separate RegistryAdministrator interface, not on the
  request-facing ReferenceStore. Both reference classes still run under
  the test process's OS identity and share database privileges; the API
  separation is not an OS-enforced security boundary.
- A second request with the same capability fails because the token ID is
  consumed. Admin key deactivation and token revocation serialize with
  protected writes through SQLite's writer lock.

### Serial order

The relevant reference state transition is:

    Signed credential presented
           |
           v
    Advisory inspection (no authority)
           |
           v
    BEGIN IMMEDIATE        <- serializes revocation and write
           |
           + verify public-key signature
           + verify issuer/audience/operation/resource
           + verify now in [nbf, exp)
           + verify key active and jti not revoked/consumed
           + verify capability.tenant == requested_effect.tenant
           |
           v
    INSERT persistent protected effect, UNIQUE(jti)
           |
           v
    COMMIT                 <- durable result under SQLite assumptions

A revocation *serialized before* an effect commit prevents that effect.
A revocation *after* the commit does not undo the committed effect. No
claim is made that a prior advisory authorization remains valid. The SQL
transaction creates an explicit linearization order **inside this database**.
Initial schema bootstrap is executed in one explicit SQLite script
transaction so a partial table setup is not treated as an initialized service.

## Reference FastAPI integration

The test-only adapter loads the exact previously Lean-generated canonical
FastAPI handler, whose requested path tenant uses the exact nonnegative
Annotated[int, Path(ge=0)] declaration. The dependency verifies an
Authorization: Bearer capability, extracts its signed tenant and holds the
*opaque credential* in a per-request ContextVar. The synchronous
protected_write callback uses this opaque credential and performs the
**independent transactional validation again at effect dispatch**, including
the requested tenant and current revocation state.

A forged authenticated_tenant query argument does not substitute for the
signed tenant. Replacing the FastAPI dependency with an untrusted constant
cannot create a signed token in the request ContextVar; the effect service
still refuses the write. A mutable ContextVar is NOT itself a security
principal, nor is the adapter a deployed authentication solution.

## Reproducible development controls

The pinned workflow runs CPython 3.11, cryptography 51.0.1, FastAPI 0.168.3
and HTTPX 0.29.0. It tests and prints the actual installed dependency
versions and lints the reference implementation. The two test files check:

- expected same-tenant signed capability creates exactly one durable row;
- a wrong tenant, wrong signing key, unprovisioned key, corrupted signature,
  wrong issuer, audience, operation, resource or protocol version refuses;
- malformed/noncanonical/oversized tokens, wrong claim types, negative or
  oversized tenant, excessive TTL, expired and not-yet-valid tokens refuse;
- revocation and deactivation after advisory inspection prevent the write;
- key rotation cannot reuse an already-consumed token ID;
- eight simultaneous attempts with one capability create one row;
- revocation holding the SQLite write lock is serialized before dispatch;
- actual pinned FastAPI requests create database effects, with separate
  negative tests for forged user tenant, expired/revoked credential,
  dependency overrides, negative tenant path and replay.

## Explicit nonclaim: same-UID SQLite bypass

The most important adversarial test intentionally opens the SQLite database
using a **direct connection from the same OS identity** and inserts a
protected-effect row. This succeeds. It demonstrates that a process capable
of raw database writes can bypass the service entirely. The same test-only
Python process can also mutate the store's key registry. An application
using these classes in the same trust domain has **not** established a
security-complete reference monitor.

A production effect guarantee would require separate OS-level privileges
and credential isolation, or a separately governed remote storage service
that refuses raw writes from the application. The capability issuer's
private signing key must be restricted to a distinct identity. The
verification service requires independently authenticated provisioning of
public keys and revocation input. The system needs a trusted clock,
deployment identity, dependency-closure pin, status of runtime mutable code,
and a genuine independent source-to-semantics proof or audited trusted
implementation boundary.

This work provides *research evidence for a transactional design*, not
independent issuer certification, full effect mediation, formal cryptographic
security of an application or production operation.

## Correctness premises and failure modes

- **Cryptography:** Ed25519 implementation and correctly provisioned public
  key are trusted; this project does not machine-prove cryptography.
- **Clock:** The service reads a clock from its configured provider inside
  the transaction. Fake clocks are used only for tests. A malicious/rewinding
  system clock invalidates expiry guarantees.
- **SQLite:** Single database, locally supported SQLite locking/transaction
  semantics, enforced uniqueness constraints and filesystem durability are
  assumed. The reference does not defend against rogue raw SQL access or
  hostile SQLite process-level modifications.
- **Time and concurrency:** BEGIN IMMEDIATE orders concurrent writers.
  Simultaneous requests, revocation and duplicate token use are tested;
  this is not exhaustive model checking of arbitrary threads.
- **Fail closed:** Invalid/unavailable evidence must refuse the protected
  action; the untrusted dependency's initial check is advisory.
- **Certificate semantics:** The existing Lean program concerns an explicit
  PythonCore trace model. This reference service's transactional semantics
  have not been formally refined to that model or to OVK Assurance IR.
- **Source authenticity:** The canonical source and its Git exact-byte
  proof are qualified separately. These newly introduced Python reference
  modules lack an independent externally authenticated release root.

## Next critical proof and deployment boundary

Issue #246 remains open until the trusted service and database are actually
isolated from the application, source/build/key identity is externally
governed, revocation reaches the enforcement boundary, and source/effect
correspondence is independently checked. Document a concrete operating
system or cloud service principal separation and a failed raw-write attempt.
Then establish a precise Lean refinement statement for the authenticated,
time-valid protected effect transition and connect it to the existing
guarantee specification.

A green internal workflow must not be presented as a general security
assurance or permission to rely on deployed software.
