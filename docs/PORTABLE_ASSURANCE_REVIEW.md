# Portable durable-guarantee diagnostics (development)

**Status:** proposed product preview, not released, not strict-mode qualified. This surface is based on the integrated advisory product candidate [#232](https://github.com/fraware/open-verification-kernel/pull/232).

## Why it exists

The ordinary `ovk check` path computes a source-derived Code Diff / Guarantee Diff / Assurance Diff using Git base and head revisions. Previously, it kept the typed guarantee review inside the in-memory `CheckResult.plan` and printed the review to stdout, while the standard generated artifacts carried only generic lane evidence. A reviewer downloading the Action artifact could not inspect the structured durable-claim model states.

The new output `ovk-assurance-review.json` is an explicit **read-only, conditional diagnostic**, linked to the exact local `ovk-evidence.json` bytes and subject. The Action's existing source-scoped job summary includes a concise count of source-derived model states when they exist. This changes presentation and local integrity checks only, not the merge decision, the formal proof system, or authorization.

## Ordinary usage

```bash
ovk check --diff path/to/changed-files-or-unified.diff \
  --repo example/consumer \
  --base-sha FULL_GIT_BASE_SHA \
  --head-sha FULL_GIT_HEAD_SHA \
  --output-dir ./ovk-review \
  --advisory
```

The exact base and head Git objects, a valid base-approved `.verification/guarantees.json`, a base-approved `.verification/protected-effects.fastapi.json`, a configured local evidence signing key and a supported source profile are prerequisites for a complete automatic assurance result. A normal caller-supplied run is labeled `caller_or_event_supplied`: it is **not** authenticated as a GitHub event.

For the bounded default PR Action path, the CLI first validates the Git merge-preview receipt with the existing source-binding mechanism and records `structurally_checked_merge_preview`. The report still does not establish independent event authenticity, signing-root trust, or source-to-model fidelity. Custom diff and manifest routes are excluded from the source-bound summary path.

```bash
cat ovk-review/ovk-assurance-review.json
```

A second reviewer may check the local artifact bytes against the exact
retained lane-evidence file:

```bash
ovk verify-assurance-review ovk-review/ovk-assurance-review.json \
  --evidence ovk-review/ovk-evidence.json
```

Successful local integrity validation exits zero; malformed, mismatched,
or authority-forging artifacts fail with exit status 2. This only tests local
consistency and does not authenticate the producing party or establish
source-program correctness.

The report includes the repository and revisions, the exact lane-evidence file SHA-256, the typed PR-review digest when present, model-level guarantee status transitions, accepted specification/profile digests, effective coverage information, reason codes and an explicit next-review action. It excludes original source files and underlying Protected Effect evidence objects. Guarantee identifiers and digests can still reveal policy metadata: artifact publication needs repository-owner consent.

## What the status means

- `typed_review_available=false`: no complete typed guarantee decision. Missing trusted declarations, signing key, unsupported/failed extraction or other unresolved state must not become an affirmative result.
- `typed_review_available=true`: the recorded typed review has a consistent local structure and applies to the documented model/extractor boundary. A guarantee may have model state `established`, `violated`, `unknown`, `unbound`, `invalid_evidence`, or `dependency_unestablished`.
- `head_evidence_origin=reused` is a historical optimization label inside the current Protected Effect evidence machinery, **not** independent native Lean kernel proof transport or general source-program verification.
- `artifact_digest` is a deterministic self-digest; it does not authenticate the file against an attacker able to replace the entire artifact. `lane_evidence_file_sha256` binds to the local bytes only when the expected digest is trusted separately.
- `production_reliance_authorized=false`, `authenticated_verifier_or_signer_provenance=false`, `original_effect_evidence_embedded=false`, and `independent_source_semantics_verified=false` are mandatory.

The generated `ovk-assurance-review.json` is deliberately separate from the existing signed/attested *lane* release manifest. No release verifier should interpret this preview as a signed proof certificate.

## Qualification

The regression suite includes tampered source subjects and review digests, altered evidence bytes, forged authority flags, malformed source receipts, model-level failure and uncertainty states, first-run unavailability, and source-bound Action summary linkage.

The existing full product qualification suite still measures actual `run_check` behavior in ephemeral Git repositories. Internal fixtures do **not** authorize strict production mode or establish external false-negative rates. External pilot and independent-review requirements remain [#20](https://github.com/fraware/open-verification-kernel/issues/20), [#230](https://github.com/fraware/open-verification-kernel/issues/230), and [#216](https://github.com/fraware/open-verification-kernel/issues/216).

**Next integration priority:** provide independently verifiable underlying effect evidence and trusted signer identity where appropriate, then perform natural-PR adjudication and measure whether the structured guarantee artifact reduces reviewer work. Preserve the difference between authenticated provenance and verified semantics.
