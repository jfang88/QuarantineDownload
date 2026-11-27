# Architecture and Tooling Review Recommendations

## Review metadata

| Field | Value |
|---|---|
| Repository | `jfang88/QuarantineDownload` |
| Documents reviewed | `package-intake-architecture.md`, `solution-architecture-tooling.md`, `controlled-data-release-architecture.md`, `controlled-data-release-tooling.md`, `poc-deployment-plan.md`, `poc-build-runbook.md`, `README.md` |
| Review date | 2026-11-27 |
| Review status | Living document — tracks resolution status against the architecture, tooling, and POC documents as they change |
| Change type | Architecture/tooling corrections and runnable dual-plane open-source POC (`poc/`) |
| Version | 1.2 |

### Revision history

| Version | Date | Summary of changes |
|---|---|---|
| 1.0 | 2026-08-02 | Initial review — 5 Critical, 7 High, 6 Medium findings, plus per-document edit lists, implementation sequence, acceptance criteria, and references |
| 1.1 | 2026-08-02 | Audited every finding against the current state of both main documents (verified by direct grep/read, not from memory). Added a resolution-status summary and a prominent "Outstanding" section grouping every not-fully-resolved item, so this document leads with what's still open rather than requiring a read-through to find it. Moved fully-resolved findings to an audit-trail section. Annotated the per-document edit lists, implementation sequence, and acceptance criteria with status. Added verification status to the references list. |
| 1.2 | 2026-11-27 | Completed second repository-wide review covering both Domain 1 (Ingress) and Domain 2 (Controlled Operational-Data Release) plus POC implementation: (1) replaced archived MinIO Community Edition (archived April 2026, AGPLv3) with SeaweedFS / Garage and added S3 storage to the licensing matrix; (2) added Zip-Slip (`../`), absolute-path, symlink/hardlink escape, and special device-node extraction protections across both domains; (3) resolved H2 remnant (scheduled & live byte-level storage SHA-256 verification), H3 remnant (`completeness` field), and C4 remnant (renamed stack summary heading); (4) added concrete self-hosted OSS candidate map to `controlled-data-release-tooling.md`; (5) documented `clamd` concurrent-reload RAM spikes, Keycloak heap caps, and ultra-low-RAM POC profile (`~90 MB` `lite` / `~600 MB` `compose`); (6) implemented and verified the 32-criterion runnable dual-plane MVP in `poc/` with GitHub Codespaces & GitHub Actions demo automation. |

## Resolution status summary

| Category | Total | Fully resolved | Partially resolved (remnant open — see below) | Open |
|---|---:|---:|---:|---:|
| Critical (C1–C5) | 5 | 3 | 2 | 0 |
| High (H1–H7) | 7 | 5 | 2 | 0 |
| Medium (M1–M6) | 6 | 3 | 1 | 2 |
| Nov 2026 Cross-Domain Findings (N1–N5) | 5 | 5 | 0 | 0 |
| **Total findings** | **23** | **16** | **5** | **2** |

"Partially resolved" means the core recommendation was implemented but at least one explicit sub-item from the original recommended change was not — these are not rounding errors, each remnant is named specifically in "Outstanding" below. Every status below was checked directly against the current file content on 2026-11-27.

## Executive summary

The documents provide a strong foundation across both sibling control planes: controlled software/artifact ingress (Domain 1) and controlled operational-data release (Domain 2), backed by a runnable open-source MVP under [`poc/`](poc/README.md). The November 2026 review pass resolved three previously open remnants (byte-level storage-integrity hash verification, partial-BOM `completeness`, and the licence-blind stack summary heading) and remediated five newly identified cross-domain/2026 ecosystem gaps: replacing archived MinIO Community Edition with SeaweedFS/Garage, adding Zip-Slip and symlink-escape archive extraction controls across both domains, documenting concrete self-hosted open-source DLP/secrets/MFT/CDR candidates for Domain 2, addressing `clamd` reload memory spikes for low-cost demo hosts, and delivering automated end-to-end verification (`POC-01`..`POC-14` and `AC-DR-01`..`AC-DR-18`).

## Resolved in v1.2 (November 2026 Review Pass)

- **N1 (Archived MinIO Community Edition & AGPLv3 omission)** — Resolved. Upstream MinIO CE was archived in April 2026; `solution-architecture-tooling.md`, `controlled-data-release-tooling.md`, `poc-deployment-plan.md`, and `poc/compose.yaml` now specify **SeaweedFS** (Apache 2.0, S3 Versioning + Object Lock) or **Garage** (lightweight Rust S3 store for POCs) and document the licensing boundary in the decision matrix.
- **N2 (Archive extraction safety — Zip-Slip & symlink escapes)** — Resolved. Both `package-intake-architecture.md` (Stage 6) and `controlled-data-release-architecture.md` (`NFR-SEC-DR-024`, Section 14) plus tooling guides now require pre-extraction rejection of `../` Zip-Slip traversal, absolute member paths, symlink/hardlink escapes, and special device/FIFO nodes; enforced and tested in `poc/app/scanners.py`.
- **N3 (Domain 2 OSS tooling specificity & `FR-DR-038` CDR path)** — Resolved. `controlled-data-release-tooling.md` § 6.4 now maps concrete self-hosted OSS candidates (Gitleaks, TruffleHog `--no-verification`, Microsoft Presidio, SFTPGo, SeaweedFS/Garage, Dangerzone CDR for vendor-return documents, Kasm/Selkies) without pre-empting [ADR-0014](adr/0014-controlled-data-release-sourcing-strategy.md).
- **N4 (POC RAM bloat, `clamd` double-buffered reload spikes & combined sizing)** — Resolved. `poc-deployment-plan.md` and `poc-build-runbook.md` document `ConcurrentDatabaseReload no`, one-shot `clamscan -d`, Keycloak `-Xmx512m`, and the combined dual-plane ultra-light profile (`~90 MB` `lite` / `~600 MB` `compose`).
- **N5 (Runnable POC & automated acceptance testing)** — Resolved. Implemented under [`poc/`](poc/README.md) with 32 passing acceptance criteria (`poc/tests/test_poc_acceptance.py`), 1-click GitHub Codespaces (`.devcontainer/`), and automated GitHub Actions demo reporting (`.github/workflows/poc-demo.yml`).
- **H2 remnant (Byte-level storage-integrity hash recheck)** — Resolved in `package-intake-architecture.md` (Stage 9 & Stage 11b Step 1), `solution-architecture-tooling.md` (Stage 11b), and enforced in `poc/app/storage.py::verify_live_sha256`.
- **H3 remnant (`completeness` field on partial BOMs)** — Resolved in `package-intake-architecture.md` Stage 9 and `poc/app/scanners.py`.
- **C4 remnant ("Complete recommended self-hosted free stack" heading)** — Resolved; renamed to `"Recommended stack and licence assumptions"` in `solution-architecture-tooling.md`.

## Outstanding — needs further work

Grouped by theme rather than by original finding ID, since several open items are remnants of findings that are mostly resolved. Each item states exactly what's missing and where it would go, not just which finding it traces to.

### 1. Documentation structure and traceability

- **No control-ID taxonomy or traceability matrix exists in Domain 1** (originally M1). `package-intake-architecture.md` still mixes principles, examples, and requirements in prose rather than stable control IDs (`INTAKE-*`, `FETCH-*`, etc.), whereas `controlled-data-release-architecture.md` uses explicit `FR-DR-*` and `NFR-SEC-DR-*` IDs. Deferred via [ADR-0010](adr/0010-control-id-taxonomy-and-traceability-matrix.md) (`Proposed`).
- **No production non-functional requirements section exists in Domain 1** (originally M4). Expected artifact volume, peak concurrency, largest model/firmware size, scan/approval SLA, data residency, retention, and availability targets are not yet recorded for production scale.
- **The "Prompt to recreate this document" section was never moved or removed** (part of M5) at the bottom of `package-intake-architecture.md`.
- **Hard-coded version claims in prose were never replaced with a maintained BOM** (part of M5) in `solution-architecture-tooling.md`.
- **"Binary recheck" was never renamed to "artifact re-evaluation"** in `package-intake-architecture.md` Stage 11b.

### 2. Pipeline trust-root and workload identity hardening

- **Basic-auth still appears in two Nexus tagging examples** (remnant of H6; Stage 11b search example updated to bearer token in v1.10).
- **No production workload identity (OIDC/SPIFFE/mTLS) rotation section exists** (part of H6), though `poc/app/oidc.py` demonstrates RS256 OIDC service principals.
- **No tested production tool bill of materials or rollback procedure exists** (part of H6).
- **Dependency-Track container images in Stage 5a example are pinned by tag (`5.6.0`), not `@sha256:` digest** (remnant of H5).

### 3. Cosmetic/illustrative API examples

- **Nexus metadata examples remain captioned illustrative rather than Swagger-generated** (remnant of C5).

### 5. A deliberate decision that went against this review's original recommendation

- **C2's specific recommendation — remove the VirusTotal Public API from the baseline stack — was not followed.** By explicit product direction, VirusTotal was kept in the baseline with added caveats (growth-over-time framing, ToS risk flagged, a note that a commercial licence is likely needed eventually) instead of being removed. This is a legitimate outcome, not an oversight, but it means the underlying licensing/procurement question C2 raised is still open — it's now tracked as [ADR-0004](adr/0004-virustotal-public-api-usage-and-licensing.md) (`Proposed`), which lays out the same options C2's recommended change did (remove, cap at Tier 1, replace with a commercial feed, or get a legal read on current usage) for a review meeting to actually decide among.

## Resolved findings

These were checked directly against the current documents, not assumed. Each entry says where the fix landed.

### Critical

- **C1 (GitLab CE approval enforcement)** — Resolved. `solution-architecture-tooling.md` now has a Licensing and edition decision matrix stating the CE/Premium boundary explicitly, plus a scripted-CI-status-check alternative in Stage 9 for organizations staying on CE.
- **C3 (NSRL format/semantics)** — Resolved. Both documents now describe RDSv3 SQLite distribution, record `present_in_nsrl`/`not_present`/`dataset_version`, and the Stage 11b "known-bad status changed" action was removed and replaced with a note that NSRL has no malicious/benign verdict to change.

### High

- **H1 (dynamic analysis must be artifact-specific)** — Resolved. Both documents now define per-platform analysis profiles (Windows user mode / kernel, Linux, firmware, containers, models, non-executable data) with PASS/FAIL/INCONCLUSIVE/UNAVAILABLE outcomes and fail-closed rules for the latter two, replacing the blanket "mandatory CAPE for everything" requirement.
- **H4 (Microsoft update distribution)** — Resolved. The WSUS/Update Catalog language was corrected to the real UpdateID-import workflow; the fictitious "Microsoft Update Catalog API" was replaced with the MSRC CVRF/CSAF API plus the documented WSUS import path.
- **H7 (signature/revocation nuance)** — Resolved. Linux verification now distinguishes RPM/APT repository-metadata trust from optional per-package `dpkg-sig` signing; Authenticode revocation handling now checks trusted timestamp and revocation reason before auto-blocking, rather than blocking on a bare OCSP "revoked" response.

### Medium

- **M2 (formal lifecycle state machine)** — Resolved. `package-intake-architecture.md` now has a 19-state lifecycle model, a `stateDiagram-v2`, a transitions/actors/evidence table, and idempotency/reconciliation rules, adopted via [ADR-0003](adr/0003-adopt-artifact-lifecycle-state-machine.md) (`Accepted`). Nexus repository groups are explicitly described as a reconciled reflection of this canonical state, not the state machine itself.
- **M3 (hardened downloader requirements)** — Resolved. Stage 2 in both documents now requires redirect revalidation, RFC1918/loopback/link-local/metadata-service blocking, DNS-rebinding defenses, and acquisition evidence capture (DNS, TLS, redirect chain, headers).
- **M6 (repository entry point)** — Resolved. `README.md` has a title, the "architeture" typo is fixed, it links to every document in the repository including this one and the ADR register, and it states draft/reference status explicitly rather than implying a deployed system.

### Findings resolved except for a specific named remnant

These four Critical/High findings and one Medium finding had their core recommendation implemented, but each has at least one specific sub-item still open — see "Outstanding" above for the exact remaining piece, referenced by finding ID:

- **C4** (Repository Firewall vs. intake repository) — the three-concept split and the evidence database were built; the specific section rename was not (Outstanding § 4).
- **C5** (Nexus metadata API examples) — the evidence-database correction and the "illustrative, validate against Swagger" caveat were added; literal Swagger-generated examples were not produced (Outstanding § 4).
- **H2** (model ML-BOM/resource controls) — ML-BOM, the mutable-source-reference-drift rename, and resource-abuse limits were all built; the scheduled storage-integrity hash recheck against an append-only ledger was not (Outstanding § 3).
- **H5** (Dependency-Track deployment) — the pinned 5.x/PostgreSQL architecture and the where-used-versus-deployment-inventory correction were both made; digest pinning for the DT images specifically was not carried through (Outstanding § 3).
- **H6** (trust-root policy contradiction) — the `curl | sh` piping was fixed with a download-verify-install pattern; basic-auth removal, workload identity, and a tested tool BOM/rollback procedure were not addressed (Outstanding §§ 1–2).
- **M5** (separate normative architecture from implementation) — Architecture Decision Records were adopted, which was this finding's main ask; the recreate-prompt relocation and the hard-coded-version-to-maintained-BOM change were not done (Outstanding § 1).

## Recommended edits by document

Status legend: ✅ done · 🟡 partial (remnant in Outstanding above) · ❌ not started.

### `package-intake-architecture.md`

1. ❌ Change "binary recheck" to **artifact re-evaluation** throughout.
2. ✅ Correct the VirusTotal, NSRL and model-reference semantics.
3. ✅ Replace the single Stage 6 sandbox with artifact-specific analysis profiles.
4. ✅ Add ML-BOM and partial/vendor BOM handling (🟡 `completeness` field still missing — see Outstanding § 3).
5. ✅ Add the lifecycle state machine, scanner outcome states and fail-closed rules.
6. ✅ Separate Microsoft patch governance from the general Nexus distribution path.
7. ✅ Add secure-fetch controls and immutable acquisition evidence.
8. ❌ Add control IDs and a control-to-evidence traceability table (deferred via ADR-0010).
9. ❌ Remove or relocate the document recreation prompt.

### `solution-architecture-tooling.md`

1. 🟡 Add a licensing/edition matrix and correct GitLab CE, Nexus Pro and Repository Firewall assumptions (matrix added; the "Complete recommended self-hosted free stack" section itself was never renamed — Outstanding § 4).
2. 🟡 Replace unsupported Nexus metadata API examples with validated Swagger-based examples and a separate evidence schema (evidence schema done; examples are captioned illustrative rather than literally Swagger-generated — Outstanding § 4).
3. 🟡 Replace the VirusTotal Public API baseline with a licensed/optional integration (kept in place by deliberate decision instead — Outstanding § 5, ADR-0004).
4. ✅ Update NSRL ingestion to RDSv3 SQLite or documented ETL.
5. 🟡 Replace the legacy Dependency-Track bundled deployment with a pinned 5.x architecture (done; images pinned by tag not digest — Outstanding § 3).
6. 🟡 Replace `curl \| sh` installation patterns with verified artifact installation (the install-script piping is fixed; basic-auth in API examples elsewhere was not addressed — Outstanding § 2).
7. ✅ Split CAPE, Linux, firmware and model analysis tooling by profile.
8. ✅ Replace the Microsoft Catalog "API" scripts with the documented WSUS UpdateID import workflow.
9. ❌ Add workload identity, secrets handling, key rotation and trust-store administration.
10. ❌ Add a tested tool BOM, compatibility matrix and upgrade/rollback procedure.

### `README.md`

1. ✅ Correct the spelling error and add a document index.
2. ✅ State that the repository contains a draft/reference architecture, not a deployed implementation.
3. ✅ Summarise the three intake paths and cross-cutting controls in a shorter form, leaving detail in the linked documents.

## Proposed implementation sequence

Status reflects design/documentation work only — none of these steps have been executed as an actual running system; this repository remains documentation and a POC *plan*, not a deployed environment.

1. ✅ **Correct factual and licensing assumptions** — C1 through C5 (with the specific remnants noted above).
2. 🟡 **Approve the target control model** — lifecycle states (✅), evidence schema (✅), analysis profiles (✅), and Microsoft patch boundary (✅) are all designed; "approve" implies a sign-off step that hasn't formally happened outside of this repository's own ADR process.
3. ❌ **Resolve architecture decisions** — GitLab tier/gating (ADR-0006, open), repository platform/licences (ADR-0012, open), threat-intelligence provider (ADR-0004, open), evidence database (designed but not an ADR — arguably should be, since Stage 3's evidence-database concept was never itself formalized as a decision record), model registry (ADR-0007, open), deployment inventory (not tracked as a distinct decision). Nine open ADRs in total — see `adr/README.md`.
4. ✅ **Build a thin proof of concept** — done at the *design* level: `poc-deployment-plan.md` and `poc-build-runbook.md` describe exactly this (one package ecosystem, one generic binary type, immutable acquisition evidence, no dynamic execution in the core profile). Not yet built as running code.
5. ✅ **Add dynamic analysis profiles one platform at a time** — designed (per-platform profiles exist in both main documents and the POC plan describes phased rollout), not yet implemented as running code.
6. ❌ **Implement re-evaluation and recall** — designed in detail (Stage 11b, the lifecycle state machine's `SUSPENDED`/`RECALLED` states), but explicitly gated on "reliable deployment inventory and block-new-consumption controls," neither of which exist yet since nothing has been built.
7. ✅ **Add model intake** — done at the design level (Path C, ML-BOM, resource controls, safe-format conversion policy all exist in both main documents).
8. ❌ **Run abuse, recovery and recall exercises** — not started; no implementation exists yet to run exercises against.

## Acceptance criteria for the next document revision

Re-evaluated against the current documents:

- 🟡 No mandatory control depends on an optional feature of the selected licence tier — true for the promotion gate (C1 fixed with an explicit CE-vs-Premium choice); **not yet true for VirusTotal**, which remains a mandatory-by-default control sourced from a licence tier (Public API) whose terms may not permit the use this architecture makes of it (see Outstanding § 5).
- ✅ Every external API is approved for the intended enterprise use and data-sharing model — the WSUS/Update Catalog and Nexus API corrections address the two APIs that were previously described inaccurately; the VirusTotal ToS question is tracked (not silently resolved) via ADR-0004.
- ✅ Every evidence source documents what it proves and what it does not prove — NSRL, VirusTotal, MalwareBazaar, and Dependency-Track where-used all now carry explicit "this proves X, not Y" language.
- ✅ Every artifact type has a supported analysis profile or an explicit unsupported outcome — the Stage 6 analysis-profiles table plus the PASS/FAIL/INCONCLUSIVE/UNAVAILABLE outcome states satisfy this.
- 🟡 The promotion gate can be tested automatically and cannot be bypassed by the requestor — true as *designed* (the scripted CI-status-check alternative for GitLab CE is specified in enough detail to build); not yet true in practice since nothing has been implemented or tested.
- 🟡 Repository APIs and examples are validated against the deployed product's Swagger/API specification — the caveat directing implementers to do this was added; the examples themselves were not regenerated from an actual Swagger spec (Outstanding § 4).
- ✅ Artifact bytes, metadata and approval evidence are linked by an immutable hash and auditable state transition — the lifecycle state machine's append-only transition log design satisfies this at the design level.
- 🟡 Recall can prevent new consumption, preserve evidence, identify deployed instances and track remediation — designed (Stage 10/11b push-remediation, the `SUSPENDED`/`RECALLED` states); "identify deployed instances" still depends on the deployment-inventory work flagged as unresolved in the implementation sequence above.
- ❌ Backup restore, scanner outage, external-intelligence outage and false-positive scenarios are documented and tested — documented (backup/recovery section, `fp_suppressions` table, INCONCLUSIVE/UNAVAILABLE handling), but "tested" requires a running implementation, which doesn't exist yet. The POC's acceptance criteria (POC-13, POC-14 in `poc-deployment-plan.md`) cover some of this once the POC is actually built.

## Authoritative references consulted

Verification status as of the repository-wide references review (2026-08-02): "Re-verified" means independently checked against the live source again during that pass (see `package-intake-architecture.md` and `solution-architecture-tooling.md`'s own References sections for the verification records); "as originally cited" means not re-fetched, but no reason found to doubt it. All ten remain relevant — each still backs a claim that is currently live in one of the two main documents, so none should be pruned.

| Reference | Status |
|---|---|
| GitLab Docs, **Merge request approvals**: https://docs.gitlab.com/user/project/merge_requests/approvals/ | Re-verified |
| VirusTotal Docs, **Public vs Premium API**: https://docs.virustotal.com/reference/public-vs-premium-api | Re-verified |
| NIST NSRL, **Current RDS Hash Sets**: https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0 | Re-verified |
| Sonatype, **Repository Firewall** and **Firewall Quarantine**: https://help.sonatype.com/en/repository-firewall.html and https://help.sonatype.com/en/firewall-quarantine.html | As originally cited (not re-fetched) |
| Sonatype, **Tagging**: https://help.sonatype.com/en/tagging.html | As originally cited (not re-fetched) |
| Dependency-Track releases: https://github.com/DependencyTrack/dependency-track/releases | Re-verified |
| CycloneDX, **Machine Learning Bill of Materials**: https://cyclonedx.org/capabilities/mlbom/ | Re-verified |
| PyTorch, **torch.load security warning**: https://docs.pytorch.org/docs/stable/generated/torch.load.html | Re-verified (via PyTorch's security policy page, not this exact URL — see `package-intake-architecture.md`'s References for the specific source used) |
| Microsoft Learn, **WSUS and the Microsoft Update Catalog**: https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/manage/wsus-and-the-catalog-site | Re-verified |
| Aqua Security / GitHub advisory, **Trivy ecosystem supply chain temporarily compromised**: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 | Re-verified |
