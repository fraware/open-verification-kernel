# OVK Documentation

Documentation for Open Verification Kernel (**v1.3.0-rc.1** engineering candidate in this tree; historical published tag `v1.2.1` is unsigned according to the 2026-12-19 GitHub readback; see release status).

Use this index as the canonical entry point. Each guide covers one topic; cross-links replace duplicated content across files.

**Honesty defaults:** FormalPR-Bench is regression, not external calibration. Local dogfood is not independent consumer validation. `verified_source_sha` requires the release ledger. `externally_calibrated_strict` is not claimed. Internal engineering handoffs live under [internal/](internal/README.md) and are not public product claims.

## By role

| Role | Start here |
|---|---|
| **Adopting in CI** | [CURRENT_RELEASE_STATUS.md](CURRENT_RELEASE_STATUS.md) → [INTEGRATION.md](INTEGRATION.md) → [EXTERNAL_PILOT_PLAYBOOK.md](EXTERNAL_PILOT_PLAYBOOK.md) |
| **Contributing code** | [CONTRIBUTING.md](CONTRIBUTING.md) → [ARCHITECTURE.md](ARCHITECTURE.md) → [ADAPTER_CONTRACT.md](ADAPTER_CONTRACT.md) |
| **Maintainers** | [CURRENT_RELEASE_STATUS.md](CURRENT_RELEASE_STATUS.md) → [RELEASE.md](RELEASE.md) → `ovk release-preflight` (release readiness checks) |
| **Spec / security review** | [SYSTEM_SPEC.md](SYSTEM_SPEC.md) → [FORMAL_SPEC.md](FORMAL_SPEC.md) → [THREAT_MODEL.md](THREAT_MODEL.md) → [DEEP_AUDIT_2026-07-23_R2.md](DEEP_AUDIT_2026-07-23_R2.md) |

## Strategic direction

| Document | Purpose |
|---|---|
| [NORTH_STAR_AND_PRODUCT_MANDATE.md](NORTH_STAR_AND_PRODUCT_MANDATE.md) | Mission, verified-commitment semantics, product thesis and nonclaims |
| [EXECUTION_PROGRAM_2026-12_TO_2027-03.md](EXECUTION_PROGRAM_2026-12_TO_2027-03.md) | 90-day product, science and integrity milestones |
| [INDEPENDENT_EVALUATION_PROTOCOL.md](INDEPENDENT_EVALUATION_PROTOCOL.md) | Prospective external validation, eligibility and metrics |

## Start here

| Document | Purpose |
|---|---|
| [CURRENT_RELEASE_STATUS.md](CURRENT_RELEASE_STATUS.md) | Adoption dashboard — can I pin strict mode today? |
| [DEEP_AUDIT_2026-07-23_R2.md](DEEP_AUDIT_2026-07-23_R2.md) | Authoritative R2 deep audit (supersedes day-to-day VISION_AUDIT) |
| [ENGINEERING_PROGRAM_2026-07-23_R2.md](ENGINEERING_PROGRAM_2026-07-23_R2.md) | R2 sprint/PR execution program |
| [RELEASE_AUDIT.md](RELEASE_AUDIT.md) | Engineering audit responses and metric provenance |
| [STATUS.md](STATUS.md) | Generated maturity / profile inventory (from project-status) |
| [EXPERIMENTAL_PATHS.md](EXPERIMENTAL_PATHS.md) | Honest limits for non-strict compiler/backend paths |
| [INTEGRATION.md](INTEGRATION.md) | Install locally or in GitHub Actions |
| [RELEASE.md](RELEASE.md) | Maintainer release guide and known limitations |
| [MIGRATION.md](MIGRATION.md) | Upgrade paths between versions |

## Operations

| Document | Purpose |
|---|---|
| [BENCHMARK.md](BENCHMARK.md) | FormalPR-Bench regression suite, real-diff corpus, leaderboard artifacts |
| [BACKENDS.md](BACKENDS.md) | Backend requirements in CI, install matrix, fallback semantics |
| [POLICY.md](POLICY.md) | Verification routing configuration for `.verification/config.yml` |
| [EXTERNAL_VALIDATION.md](EXTERNAL_VALIDATION.md) | Weekly external validation matrix |
| [EXTERNAL_ASSURANCE_CANDIDATES.md](EXTERNAL_ASSURANCE_CANDIDATES.md) | External candidate triage registry and related semantics |
| [EXTERNAL_ASSURANCE_REPLAY.md](EXTERNAL_ASSURANCE_REPLAY.md) | Pinned public-repo assurance replay harness |
| [CONSUMER_VALIDATION_CHECKLIST.md](CONSUMER_VALIDATION_CHECKLIST.md) | Immutable-pin consumer validation checklist (scaffolding) |
| [FORMALPR_HOLDOUT_GOVERNANCE.md](FORMALPR_HOLDOUT_GOVERNANCE.md) | Private FormalPR-Holdout governance stub (no corpus) |
| [HOLDOUT_LABEL_SEPARATION.md](HOLDOUT_LABEL_SEPARATION.md) | Sprint 8 label-separated prediction/eval checklist |
| [SOURCE_PROFILE_HARDENING.md](SOURCE_PROFILE_HARDENING.md) | Sprint 6 source-profile hardening scaffolding |
| [ATTRIBUTABLE_PUBLICATION.md](ATTRIBUTABLE_PUBLICATION.md) | Sprint 10 rc.1 / v1.3.0 publication gate |
| [TRUSTED_COMPUTING_BASE.md](TRUSTED_COMPUTING_BASE.md) | Reviewer TCB inventory (registry + Action/App) |
| [EXTERNAL_PILOT_PLAYBOOK.md](EXTERNAL_PILOT_PLAYBOOK.md) | Advisory→strict rollout on external OSS repos |
| [PILOT_CASE_STUDIES.md](PILOT_CASE_STUDIES.md) | In-repo pilot metrics and external pilot reporting |
| [PORTABLE_ASSURANCE_REVIEW.md](PORTABLE_ASSURANCE_REVIEW.md) | Source-revision-bound durable-guarantee diagnostics and limits |
| [SOURCE_MODEL_REPLAY.md](SOURCE_MODEL_REPLAY.md) | Fresh exact-Git source-model verification of portable guarantee states |
| [BOUNDED_ASSURANCE_EVIDENCE_PACKET.md](BOUNDED_ASSURANCE_EVIDENCE_PACKET.md) | Opt-in original signed-effect packet and bounded independent replay |
| [INDEPENDENT_SOURCE_EFFECT_CENSUS.md](INDEPENDENT_SOURCE_EFFECT_CENSUS.md) | Conservative exact-Git sensitive-call census compared with source IR |
| [pilots/README.md](pilots/README.md) | Published advisory pilot reports (Python, JS/TS, infra) |
| [AGENT_REPAIR_LOOP.md](AGENT_REPAIR_LOOP.md) | Counterexample-to-repair workflow for MCP agents |
| [benchmarks/adoption-summary.json](benchmarks/adoption-summary.json) | Machine-readable adoption metrics (see [BENCHMARK.md](BENCHMARK.md) for field-name notes) |

## Design and specification

| Document | Purpose |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture and runner flows |
| [SYSTEM_SPEC.md](SYSTEM_SPEC.md) | System specification |
| [FORMAL_SPEC.md](FORMAL_SPEC.md) | Formal properties and security rules |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threat model |
| [ADAPTER_CONTRACT.md](ADAPTER_CONTRACT.md) | Backend adapter contract |
| [ROADMAP.md](ROADMAP.md) | Release history and planned work |
| [RTK_CONCRETE_REFINEMENT.md](RTK_CONCRETE_REFINEMENT.md) | Research bridge from abstract evidence transport to OVK guarantee/evidence reuse |
| [RTK_CONFIRMATORY_EVALUATION.md](RTK_CONFIRMATORY_EVALUATION.md) | Independent-oracle protocol for a real evidence-transport test |
| [RTK_ECONOMIC_MEASUREMENT.md](RTK_ECONOMIC_MEASUREMENT.md) | Paired cost measurement for reuse, revalidation, and repair |

## Reference

| Document | Purpose |
|---|---|
| [LANES.md](LANES.md) | Check types, inputs, and semantics |
| [ARTIFACTS.md](ARTIFACTS.md) | Release bundle layout and artifact formats |
| [SCHEMA_INDEX.md](SCHEMA_INDEX.md) | JSON schema index |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Contributor guide |

## Release history

| Document | Purpose |
|---|---|
| [RELEASE_NOTES_v1.3.0-rc.1.md](RELEASE_NOTES_v1.3.0-rc.1.md) | v1.3.0-rc.1 candidate changelog |
| [RELEASE_NOTES_v1.2.0.md](RELEASE_NOTES_v1.2.0.md) | v1.2.0 changelog |
| [RELEASE_NOTES_v1.1.0.md](RELEASE_NOTES_v1.1.0.md) | v1.1.0 changelog |
| [RELEASE_NOTES_v1.0.0.md](RELEASE_NOTES_v1.0.0.md) | v1.0.0 changelog |

## Folder layout

```text
docs/
  README.md                 # this index
  CURRENT_RELEASE_STATUS.md # living adoption dashboard
  TRUSTED_COMPUTING_BASE.md # reviewer TCB inventory (OVK-PR9)
  STATUS.md                 # generated maturity / profile inventory
  RELEASE.md                # maintainer guide + known limitations
  RELEASE_NOTES_v*.md       # immutable per-version changelogs
  INTEGRATION.md            # install and GitHub Actions
  LANES.md, BACKENDS.md, …  # reference and operations guides
  ARCHITECTURE.md, …        # design and specification
  pilots/                   # published advisory pilot reports (OVK-PR8)
  benchmarks/               # committed leaderboard and adoption JSON
  templates/                # external pilot manifest template
  internal/                 # engineering handoffs (not public claims)
```
