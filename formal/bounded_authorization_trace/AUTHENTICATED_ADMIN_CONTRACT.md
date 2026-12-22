# Authenticated administration of an OS-isolated protected-effect worker

**Status:** development-only, draft research experiment stacked on #249, #248,
#247, #245 and #244. No production authorization or source-to-semantics
refinement is claimed.

## Exact question

Can a distinct nonroot administrator OS identity send short-lived, explicitly
signed key install/deactivate and token-revocation commands to an isolated
worker, such that a revocation *serialized before* an attempted effect commit
prevents an actual persistent SQLite write, while a revocation after a committed
effect preserves the historical write?

The acceptance property is:

For an individual capability ID j, if the transaction containing a valid
revocation of j precedes the transaction attempting the guarded effect for j
in the SQLite single-writer serial order, the guarded INSERT for j does not
occur. If the guarded INSERT committed first, a subsequent revocation does
not erase that historical effect. These are properties of the defined
transactional implementation under its environment assumptions, not a
general proof of a deployed application.

## Explicit boundary

1. **Worker UID:** a nonroot Linux service account holds mode-0700 database
   directory, mode-0600 SQLite database and no signing private key. The
   ordinary nonroot application account lacks direct database access.
2. **Effect IPC:** the worker admits only bounded JSON `{token, tenant}`
   requests from the configured application Linux SO_PEERCRED UID. Each
   authorized effect checks the Ed25519 issuer signature, static claims,
   current key, expiration, revocation, tenant and one-time consumption
   under `BEGIN IMMEDIATE` before the real `effects` INSERT.
3. **Admin IPC:** a second Unix-domain socket accepts bounded canonical
   commands only from a third, distinct nonroot Linux peer UID. The worker
   verifies an Ed25519 signature under a separately supplied public key,
   checks the signed audience, operation, subject, short validity interval
   and strictly increasing durable sequence number, then performs exactly
   one admin mutation in the SQLite writer transaction.
4. **No shared administration authority:** the unprivileged effect channel
   contains no SQL/admin request type. The admin public key is independent
   from the issuer's public keys. An app-UID connection to the admin channel
   is rejected before its contents are processed.
5. **Root-controlled bootstrap:** in CI, a privileged provisioning harness
   stages worker source and public bootstrap keys, initializes three UIDs
   (app, `nobody` worker, `daemon` admin) and assigns filesystem owners.
   The administrator's ephemeral raw signing key is written mode 0600
   inside a mode-0700 administrator directory and never supplied to either
   the app or the worker. **The sudo-capable CI runner could compromise
   all identities.** This is a tested separation against the unprivileged
   app principal, not independently authenticated external key custody.

## Signed admin protocol

The canonical body has exactly:
`v=1`, audience `ovk-isolated-effect-administration`, strict positive
`sequence`, one of `revoke`/`deactivate`/`install`, a constrained subject,
an optional 32-byte lowercase hex public key (mandatory for install, null
otherwise), and integer `issued_at` / `expires_at`. Lifetime is at most
60 seconds. The command is signed using Ed25519 over
`OVK-ISOLATED-ADMIN-V1\\0 || canonical_json(body)`.

The entire wire packet, including signature, is itself canonical JSON with
one LF delimiter. Duplicate JSON keys, malformed signatures, unknown
commands, mismatched subjects, expired commands and out-of-order sequences
are rejected. On successful admin actions, `admin_sequence.last_sequence`
and issuer-key/revocation state change together in one `BEGIN IMMEDIATE`
transaction. Failed actions do not consume the sequence.

Key installation is append-only for new key IDs. A deactivated key ID is
not silently reactivated through an overwrite. A fresh key ID can be
installed by a valid separately authenticated administrator.

## Observable linearization

At worker initialization, the administrator provisions a
`boundary_journal(serial, kind, subject)` table and an `AFTER INSERT`
trigger on the actual `effects` table. Each actual effect INSERT adds
an `effect` journal row *inside that same SQLite transaction*. Every
accepted administrative mutation adds an `admin-*` journal row inside
its own transaction. `BEGIN IMMEDIATE` serializes writers in this database.

The journal is therefore a witness of **observed** serial order under
SQLite transaction/trigger semantics. It is not a trusted external audit
record: a malicious worker or privileged database writer could modify it.
Gaps in its sequences or database failure do not certify system security.
The Lean `TemporalEffect.lean` theorems assume atomic transitions.
The relation from this implementation to those transitions is still
tested, not machine-verified.

## Adversarial acceptance tests

`test_authenticated_admin_control.py` executes real SQLite operations
with valid/invalid Ed25519 admin signatures, replay and sequence gaps,
stale/future commands, key deactivation and installation, before/after
revocation, and 16 concurrent effect/revocation schedules.

The separate Linux workflow `.github/workflows/os-isolated-admin.yml`
uses three nonroot identities and checks:
- application cannot access the administrator signing key;
- revocation acknowledged before dispatch prevents a persisted effect;
- effect acknowledged before revocation persists and precedes it in journal;
- eight live effect/admin socket races reconcile against the SQL log;
- issuer key deactivation blocks an unused signed capability;
- signed new-key installation enables only the separately issued key;
- repeated admin sequence and wrong-UID administrative requests refuse;
- protected effect rows and transaction log correspond exactly on privileged
  readback by the worker UID.

An `event_id` in an IPC response is not accepted as effect evidence
without independently reading the worker-owned persistent database.

## Environment assumptions and explicit nonclaims

- Linux `SO_PEERCRED`, ordinary UID/file permission semantics and absence
  of privilege escalation for the tested app identity.
- Root-controlled provisioning, installed source/module identity, externally
  authentic public keys, trustworthy issuer/admin private-key custody and
  system clock are **assumed**, not proved.
- All administrative clients share one signed, sequential stream. Operator
  failover, key compromise recovery and multiple-authority quorum rules
  are out of scope.
- The worker is an intentionally finite-lived experiment, lacking production
  supervision, secure deployment attestation, cryptographic key custody,
  HSM integration, rate limiting, database backup/recovery and tamper-evident
  external audit.
- SQLite durability under crashes or malicious storage is not certified.
  The internal database journal is not a third-party attestation.
- User-facing signed bearer tokens are still vulnerable to theft and reuse
  before first consumption/revocation. Compromising the worker UID permits
  raw SQLite writes.
- These tests are neither an independent formal proof of CPython/SQLite,
  nor an OVK Assurance IR refinement, nor customer validation.

**Next release blockers:** independently sourced signer/admin key roots and
attested worker source/build; actual source-to-Lean/Assurance-IR inclusion
for the supported fragment (#239); independent reviewer evaluation; correct
repository-wide CI; and at least one natural, independently governed
advisory customer pilot (#216). Preserve the draft state and issue #246 open.
