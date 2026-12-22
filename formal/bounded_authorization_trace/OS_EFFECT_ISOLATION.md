# Linux separate-UID protected-effect mediation experiment

**Status:** development-only OS confinement experiment, draft PR #249
stacked on #248 and #247. No production service, trust-root certification,
general code-soundness theorem, or independent customer qualification.

## Question

PR #247's deliberately successful raw SQLite bypass proves that an
application sharing the SQLite file's operating-system write permissions
could insert protected effects around the transaction monitor. Can a
separate service process enforce a *real file-permission boundary* so a
normal unprivileged application identity cannot directly write or
inspect the protected SQLite database?

This experiment answers that narrow question on one pinned Linux GitHub
Actions runner, rather than describing an unexecuted architecture.

## Isolated worker

The worker program runs under an OS UID distinct from the caller and from
root, uses a private directory with mode 0700, and a protected SQLite file
with mode 0600. The unprivileged app process cannot traverse the private
directory. The worker's separate Unix-domain socket remains accessible
to the app for deliberately bounded dispatch requests. The outer parent
directory and worker source files are owned by root in the test setup,
preventing a client from renaming the socket directory or modifying the
worker's executable source via writable parent directories. The public
issuer key is also root-owned/read-only before worker launch.

The worker accepts a single operation: a JSON record containing the
requested integer tenant and an opaque signed capability. It checks the
client's Linux SO_PEERCRED UID and rejects all other request shapes.
The client independently checks the server-side SO_PEERCRED UID against
the known nobody account, preventing acceptance of a same-UID replacement
socket process in this exact runner environment.
There is no SQL, key-administration, revocation or arbitrary code execution
command in the socket protocol.

At dispatch, the worker invokes the same ReferenceStore transactional
effect monitor as #247: Ed25519 verification under a stored public key,
current expiry/issuer-key/revocation/replay/tenant checks, and an actual
persistent SQL INSERT in the same BEGIN IMMEDIATE transaction.

The signing key belongs to a distinct *test issuer* process. The issuer
creates a fresh key in memory, passes only the public key for worker
bootstrap, and never stores the private key in the server or on disk.

## Tested security properties

The Linux workflow provisions a worker account under the standard
nobody UID; it creates a private owner-only SQLite directory and a separate
socket directory. It starts the worker with a finite request budget and
sends four requests from the unprivileged app identity:

1. Valid signed token for tenant A requests an effect on B: refused.
2. Same token requests the matching tenant A: one effect committed.
3. Identical token reused: refused.
4. Corrupted token: refused.

Before making requests the client independently attempts to list the
private directory, connect to the SQLite file, rename the service socket
directory, modify the staged worker source, and overwrite the root-owned
public-key file. All accesses must fail under its current nonroot OS identity.
After the worker exits, the
**privileged test harness**, acting as the worker UID, directly inspects
the SQLite file and confirms exactly one matching persistent row.

This checks the difference between HTTP/IPC response status and actual
database effects. The normal application account is not permitted to
modify revocation keys or the protected database.

## Important limits

- The GitHub CI runner has passwordless sudo *for test provisioning* and
  privileged readback. This is not a demonstration of resistance to a
  privileged attacker or root compromise. The unprivileged client does
  not invoke sudo during dispatch.
- The worker is an intentionally bounded, unsupervised test process.
  It is not a hardened public daemon, sandbox, container image,
  production network endpoint or high-availability storage service.
- A stolen signed capability from the permitted client UID could be
  presented before expiry or revocation; it is one-time and tenant bound.
- Credentials and issuer-key public provisioning are controlled by
  the test harness. They lack an external trust chain and real
  operational key management.
- The worker is capable of writing its own database. Arbitrary code
  execution under the worker's UID bypasses the intended monitor.
- Linux SO_PEERCRED and Unix domain socket mode/ownership are trusted OS
  mechanisms; this experiment does not formally verify the Linux kernel,
  filesystem, Python interpreter, cryptographic backend or SQLite.
- The socket protocol lacks production rate limits, key lifecycle admin
  channels, backpressure, health management and full deployed import
  dependency closure.
- The state-machine Lean proof in #248 states properties of abstract
  atomic transitions. The correspondence between that calculus and the
  concrete worker execution, and the complete OVK Assurance IR coverage,
  remain unproved.

## Reproduction

The least-privilege GitHub workflow
.github/workflows/os-isolated-effect.yml runs on an Ubuntu runner with
pinned CPython 3.11 and cryptography 51.0.1. It installs scoped test
dependencies, provisions separate UID-owned storage, executes the
four bounded IPC requests and checks the resulting stored rows.

Do not deploy the code until an independent reviewer authenticates
the binary/source/key trust roots, validates OS separation and
the implementation in a restricted environment, proves or independently
assesses the effect semantics, and integrates it with the source
and guarantee contracts in issues #239 and #246.
