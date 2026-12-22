# Lean temporal-effect transition semantics

**Status:** formal research model, stacked on draft PR #247. A kernel-checked
theorem here is a property of the defined transition system, not a proof of
the Ed25519 verifier, SQLite implementation, operating-system isolation, the
actual FastAPI server or the OVK Assurance IR extraction.

## Formal state and transition

The Lean module TemporalEffect.lean defines a typed capability with a tenant,
key identity, nonce, issuance/not-before/expiry values, and two explicit
external-validation bits: signatureValid and contextValid.

The state comprises active issuer keys, revoked nonces, spent nonces, and an
ordered list of protected effect events. The authorized predicate requires
both external validation bits, an active key, an unrevoked/unspent nonce,
a bounded time interval and equality of the signed tenant with the requested
effect tenant.

The commit function atomically appends one event and marks the nonce spent
only when the entire predicate is true. Revoke and deactivate change the
corresponding authority state as separate atomic transitions.

## Exact theorem obligations

- committed_implies_authorized: every successful modeled transition had the
  full authorization predicate true at the linearization point.
- refused_has_no_successor: failed authorization generates no successful
  transition.
- revoke_before_dispatch: if token revocation precedes the attempted commit
  in this serial ordering, no effect is committed.
- deactivate_before_dispatch: deactivation of the issuer key precedes and
  blocks the attempt.
- consumed_before_dispatch and no_replay_after_commit: a consumed token
  cannot produce a second effect, even at another requested tenant or time.
- successful_commit_appends_event: one successful transition appends exactly
  the corresponding tenant/token event.
- invalid_signature_blocks: negative signature verification prohibits the
  modeled commit.
- revoke_does_not_remove_history: revocation is prospective, not a rollback
  of previously committed effects.

These are safety properties of one abstract transactional state machine.
They do not establish atomicity of actual SQLite operations, cryptographic
unforgeability, the persistence/durability of a database, or runtime clock
correctness.

## Reproducible checks

The standalone formal directory pins Lean 4.35.0. The Lake default build
now includes both CanonicalFastApi and TemporalEffect:

    cd formal/bounded_authorization_trace
    lake build
    lake check --paranoid

Separate generated source/FastAPI and signed transactional SQLite workflows
qualify the corresponding reference implementations.

A 64-schedule development differential corpus enumerates three actions over
{commit, revoke_token, deactivate_key, expire_clock} against an independently
written Python state oracle and actual durable SQLite effect rows. The
reference implementation also tests concurrent one-time replay, signing-key
rotation and a revocation transaction holding the write lock before dispatch.

The corpus is finite, self-authored and empirical. It does not machine-verify
implementation refinement, general concurrency schedules or all CPython
execution behavior. The abstract nonce and key identifiers are natural numbers
while the concrete service uses validated strings. The relation between these
representations still needs a definition and proof.

## Critical remaining trusted components

- Ed25519 algorithm and concrete cryptography backend; the abstract
  signatureValid bit is only meaningful if the external verifier is sound.
- Issuer private-key isolation, externally authenticated key provisioning,
  correct issuer/audience resource bindings and revocation input.
- Trusted monotonic-enough time source; the Python reference presently permits
  test-controlled clocks.
- SQLite transactions and lock acquisition as assumed, correct schema and
  effect mediation for **every** protected write.
- Separate operating-system identities and storage credentials. The test
  suite explicitly demonstrates that a same-UID attacker can insert a row
  directly and bypass this in-process reference design.
- Source-to-PythonCore runtime correspondence and a sound transport into
  OVK Assurance IR, along with complete effect discovery and reviewed policy.

**Release implication:** none. A verified abstract state machine plus sampled
SQLite schedules is not an end-to-end software verification guarantee.
Issues #239 and #246 remain open until the source, runtime, authentication,
storage and trust boundaries are independently qualified.
