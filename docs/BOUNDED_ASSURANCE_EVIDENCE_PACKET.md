# Bounded proof-evidence packet for reviewer-controlled verification

**Status:** development-only opt-in local workflow stacked on [#236](https://github.com/fraware/open-verification-kernel/pull/236) and [#235](https://github.com/fraware/open-verification-kernel/pull/235). Production certificate, public trust, automated merging and strict enforcement are **not** authorized.

## Goal

The ordinary OVK reviewer packet is a digest-bound diagnostic. Fresh source-model replay strengthens it by rerunning the currently installed extractor/checker against independently selected Git revisions. The next step is to carry the **actual original Protected Effect evidence objects and IR** so that a second verifier is not forced to trust the producer's summarized statuses.

The opt-in bounded evidence packet contains:

- Approved source-revision identity and exact changed-file set.
- Base and head Assurance IR objects, with their typed source/semantic provenance.
- Typed guarantee definitions governed by the base revision.
- Every fresh base/head Protected Effect evidence record, including the checker evaluation, integrity fields, and HMAC signature.
- Base and head guarantee-state snapshots with their actual evidence digests and dependency conditions.
- Policy, guarantee-manifest and source-profile identities, plus a content digest of the packet itself.
- Explicit negative authority flags for general source soundness, historical transport, public signatures, independent signer authorization, and production reliance.

All effects are freshly evaluated with cache disabled. Historical reissued evidence is refused; no old-certificate transport claim enters this packet.

## Two-party usage

Run from the *target repository root* checked out at the exact target Git HEAD. Provision a high-entropy shared HMAC key in a protected file **outside the repository**. This file must never be committed or uploaded. The test/fixture keys used within this repository are not trusted production signing roots.

**Producer:**

```bash
ovk export-assurance-evidence \
  --repo your-org/your-repo \
  --base-sha FULL_40_HEX_BASE_COMMIT \
  --head-sha FULL_40_HEX_TARGET_COMMIT \
  --signer-key-file /secure/path/issuer-shared-key.bin \
  --output /secure/private-ovk-review/evidence-packet.json
```

**Reviewer (separate checkout and separately provisioned identical key):**

```bash
ovk verify-assurance-evidence /secure/private-ovk-review/evidence-packet.json \
  --trusted-key-file /secure/path/approved-shared-key.bin \
  --expected-repo your-org/your-repo \
  --expected-base FULL_40_HEX_BASE_COMMIT \
  --expected-head FULL_40_HEX_TARGET_COMMIT
```

The expected repository and source revisions must come from the reviewer's external trusted source. The verifier checks the actual Git objects, current HEAD, configured policy identity, base-governed specification/profile, signed original evidence records and their exact hashes, source IR and effect coverage, fresh checker result parity, reconstructed guarantee snapshots, and review digest.

Failed consistency, missing checker dependencies, unsupported semantics, missing source, wrong key, forged evidence, or changing the source target produce a failure. Missing evidence is never promoted to established.

The verifier uses the current installed OVK verifier and whatever native tools it legitimately invokes. Pin and independently audit those binaries before relying on model-level checker results; matching version strings alone do not authenticate code identity.

## What verification establishes

The independent *process* reconstructs the original model and original bounded checker evidence, checks HMAC validity **relative to an explicitly supplied shared secret**, and reproduces the model-level verification result from exact source revisions. This is stronger than accepting the producer's summarized status or a self-digest.

It does **not** establish unconditional security of arbitrary Python, completeness of the source profile, absence of malicious or omitted dependencies, formal verification of the extractor itself, trustworthiness of a compromised verifier binary, historical-certificate reuse, or authenticated GitHub event identity.

HMAC is a **symmetric** primitive. A recipient holding the shared key can also forge messages under that key. Consequently, this workflow provides *shared-secret authentication* and local reproduction; it is **not publicly verifiable non-repudiation**. A future independent external certificate standard should use qualified asymmetric attestations or an independently governed transparency/issuer mechanism, with formally scoped semantics and revocation policy.

The packet itself can contain sensitive code-derived resource names, policy facts, source paths and traces. The exporter requires an explicit output path outside the checked-out Git repository and does not add the packet to the composite Action's default artifact upload. Share only following code-owner authorization and appropriate redaction and retention policies.

## Verification levels

| Level | Mechanism | What it establishes |
|---|---|---|
| 0 | Self-digested reviewer report | Local content consistency with independently trusted expected digest, not issuer identity |
| 1 | Fresh Git-source replay (#236) | Current checker reproduces bounded model state under specified Git source |
| 2 | Bounded original-evidence packet (this branch) | Original effect records, source IR, HMAC and typed states rechecked under reviewer key and fresh model execution |
| 3 | Independent source/model and checker qualification | Still open: independently verified extraction semantics and suitable checker/TCB trust |
| 4 | Historical proof transport and relying policy | Still open: actual prior-certificate applicability theorem, trust and decision authority |

A successful Level 2 result must not be relabeled Level 3 or Level 4.

## Adversarial acceptance controls

The development test creates real Git revisions with a governed FastAPI authorization property, exports fresh evidence, verifies it using the separately provisioned test key, changes a checker claim while recomputing the enclosing self-digest, and confirms that the original evidence digest/HMAC rejects the forgery. A wrong shared key is likewise rejected.

Additional independent qualification is still necessary for actual external source coverage, tamper-resistance of all source closures, HMAC key management, source-program semantics, and reviewer usability. Relevant trackers: [#20](https://github.com/fraware/open-verification-kernel/issues/20), [#177](https://github.com/fraware/open-verification-kernel/issues/177), [#178](https://github.com/fraware/open-verification-kernel/issues/178), [#195](https://github.com/fraware/open-verification-kernel/issues/195), and [#230](https://github.com/fraware/open-verification-kernel/issues/230).
