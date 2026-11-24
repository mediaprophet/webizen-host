# Updated source and HMC integration review

**Date:** 15 November 2026, Australia/Sydney. **Evidence:** Read-only source and existing upstream record inspection; no fresh runtime qualification.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Baseline and changes

| Repository | Observed commit prefix | Review consequence |
|---|---|---|
| Webizen Host | `436cd68e`, rechecked | Planning changes are uncommitted. Existing host security findings below were rechecked in working files. |
| QualiaDB | `4ec9ab3df`, 15 November | Updated during this review from `91a4c3746`; 0.0.41.2 workspace/Vibe/biological calibration work follows EMF v4/QAC v1/DICOM/sensing and HMC integration. Git status was clean at the final snapshot; this is not a test receipt. |
| Etalon | `057545f`, 15 November | CI branch update follows `97568cf` biological skeletal solvers, HAL/inference work and earlier EMF/QAC changes. One changed status entry remained at the snapshot. |
| hypermedia-production | `a01384e`, 15 November | 0.0.41.2 source includes the 150-morphism catalog and updated engine pins, following EMF/QAC/anatomy adapters. Git status was clean at the snapshot. |
| Synth | `2d611387`, 15 November | 150-morphism alignment, atlas cache, dedicated MCP binary and 0.0.41.2 pins follow QAC/preview work. Working-tree changes remain; inspect actual overrides and do not replace a running service binary. |
| Ecopunk | `f282351`, 30 October, returned by Git | Still a useful source consumer; this revision alone does not establish the identity of all working files or compatibility with the new engine. |

These are observations, not a release lock. The [source review snapshot](SOURCE-REVIEW-SNAPSHOT-2026-11-15.json) records selected file hashes and repository observations. Capture a complete relevant source/dependency closure at IP-01 start. Do not reset dirty sibling repositories, pin only HEAD while using unrecorded patches, or turn active upstream work into host-owned forks.

The final snapshot supersedes the earlier dirty-state observations made while the upstream commits were being prepared. The current hypermedia catalogue source asserts 150 operations; discover the actual running service's exposed catalogue rather than copying the older 148-operation description or assuming a rebuilt executable is already running.

A targeted diff from the prior Qualia revision `afbe431195167fde0fadc233ed79fd2fe85f73f0` showed no changes in `query/ingest_job`, core `nlp`, client `wellfair/cml_context` or `core-ontologies/cml.n3` at inspection. This is a narrow path comparison, not proof that their dependencies or behavior are unchanged. The ontology/NLP/CML renewal remains required.

## 2. HMC findings reconciled

| Previous finding | Current source evidence | Implementation instruction |
|---|---|---|
| Legacy header/index loader is insufficient for secure bounded range delivery | New [stream index](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/index/mod.rs) exports `admit_header`, `measure_index`, `admit_index`, limits and caller scratch. | Use this admission boundary and qualify it; do not write a competing parser in the host. |
| Partial entries need stronger integrity than CRC or a full-entry hash alone | [Stream proofs](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/proof/mod.rs) implement entry-relative SHA-384 tree/leaf/span verification; descriptor and policy modules are separate. | Reuse proofs and authenticated descriptors. A supplied root is not publisher authority and a valid proof is not permission to disclose. Keep QBDL's existing full-entry SHA-256 field unchanged. |
| Transfer budgets, cancellation and recovery need an owner | [Transfer runtime](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/runtime/mod.rs), [native storage](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/storage/native/mod.rs) and policy/protection modules now exist. | Adapt host job/project quotas and lifecycle to these owners; do not parallel-maintain credit, ticket or recovery logic. Verify cancellation, stale-generation and restart behavior in the host. |
| Actual network adapters and mixed-media scheduling were unqualified | [HTTP adapter](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/http/mod.rs), [mixed HMC](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/mixed/mod.rs) and [QBDL service](../../../qualiaDB/crates/qualia-core-db/src/net/peer/replication/qbdl/service/mod.rs) now expose range, mixed-family, protected session and multiplexing code. | Select and integrate supported profiles; independently qualify HTTP, WSS, process, physical network and browser consumers. Module presence closes discovery, not acceptance. |
| Inner format compatibility required explicit versions | [Format views](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/formats/mod.rs) include authenticated Q42 ranges, 10D, M64/georaster, EMF v2/v3/v4, QAC and P64 paths. | Build the mixed corpus from real producer bytes and record exact profiles. Some paths use complete-entry admission; do not advertise universal fine-grained streaming. |
| Legacy hydration can ignore semantic admission failure | [streaming_hydration.rs](../../../qualiaDB/crates/qualia-core-db/src/bundle/streaming_hydration.rs) still discards `admit_q42_slice`'s result at the inspected call. | Do not use this counter as a readiness receipt. Trace whether each selected client uses it; migrate or repair the actual consumer and test malformed semantic admission. |
| Render streaming can retain full bundle copies | [volumetric_hmc_stream.rs](../../../qualiaDB/crates/webizen-render/src/volumetric_hmc_stream.rs) still has owned `bundle_bytes` and `asset_bytes`. | This remains a CPU-memory/client integration concern. New server streaming alone does not fix it. Qualify whole-package small fixtures separately from large selective delivery. |
| Producer may assemble a whole HMC in memory | [Synth package builder](../../../synth/src/production/package.rs) still clones resources and builds an output `Vec`, with admission reservations. New canonical [publication modules](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/publish/mod.rs) also exist. | Inspect actual writer ownership before implementing large builds. Integrate bounded canonical production or admitted smaller packages; measure peak memory rather than assuming a new module proves out-of-core construction. |

The [current HMC specification](../../../qualiaDB/docs/manuals/standards/hmc-container-format.md) preserves QBDL v1 and distinguishes the legacy ZIP document archive. The inspected bounded whole-file reader accepts the 64-byte alignment profile but rejects the writer's valid 4096-aligned flag profile. Use a documented bounded compatible profile; never silently fall back to an unbounded parser. Streaming profiles must be checked independently against their own admission contracts.

The product is selective, governed streaming of heterogeneous HMC over the existing network system. Many entries of the same family are allowed. Multiplexing belongs in transfer/session planning; it is not a new HMC magic, HLS/DASH conversion or a rewrite of inner files. Legacy ZIP streaming is excluded from this implementation programme; preserve/import legacy content through an explicit migration path when needed.

## 3. Upstream evidence boundary

Read the latest [QBDL progress log](../../../qualiaDB/docs/manuals/standards/qualia-decentralized-network-fabric/qdnf-imp/qbdl-streaming/progress-log.md), [continuation record](../../../qualiaDB/docs/manuals/standards/qualia-decentralized-network-fabric/qdnf-imp/qbdl-streaming/continuation-2026-11-13.md) and its linked reviews before changing these seams. The final inspected progress entries on 15 November describe additional source integration and pending compilation/review. The inspected `swarm-wave3-cargo-source-complete-2026-11-15.log` ended at compilation, without a final successful test summary at that read. This may change while another session works.

Earlier component/process receipts are useful baseline evidence but do not qualify the current entire source closure. In particular, process fixtures are not physical two-host evidence, HTTP helpers are not browser execution, and declarations are not a playable-world result. Committing the source does not turn an incomplete build log into a passing receipt. No builds were launched or existing processes stopped during this planning refresh.

The old `6ace6cc...` Etalon pin observation was superseded during this review: QualiaDB now declares Etalon `057545fc...`. Synth declares QualiaDB `4ec9ab3d...` and hypermedia-production `a01384e...`, while also retaining local path patches. Record the effective resolution, not just the declared Git pins. Core default features still include GPU runtime/DX12 and other capabilities inappropriate to assume for a generic Linux VPS. Select a minimal supported profile after dependency inspection, rather than passing an invented feature name or simply enabling all features.

## 4. Host findings that remain actionable

| Finding | Rechecked source | IP-01 action |
|---|---|---|
| Authentication is entered only when the caller supplies `x-webizen-require-auth: 1` | [http_daemon.rs](../../crates/webizen-host-workbench/src/http_daemon.rs), `handle_http_connection` | Mandatory server-owned route classification and authentication before dispatch, including reads, aliases and indirect handlers. |
| Predictable session secret; missing passphrase verifier returns success | [auth_and_session.rs](../../crates/webizen-host-workbench/src/auth_and_session.rs), `load_or_create` / `verify_passphrase` | OS-random secrets, fail-closed verifier handling, explicit bootstrap state, atomic custody and migration. |
| Fixed TLS seed and ACME bootstrap material are provisioned by the daemon | [http_daemon.rs](../../crates/webizen-host-workbench/src/http_daemon.rs), `new` | Separate test fixtures from deployable configuration; use qualified crypto/certificate components and first-install ceremony. |
| Guard time is clamped; cookies lack a production Secure attribute in the inspected issue function | Same daemon and session source | Injectable test clock with truthful production time and fail-closed clock errors; scoped secure cookies and rotation/revocation tests. |
| Host workspace declares Vibe but lacks a direct canonical engine boundary | [Cargo.toml](../../Cargo.toml) | Minimal canonical adapter with locked source/features and independent ABI/format/crypto evidence. Do not build more security atop unchecked duplicate primitives. |

These are source observations, not a fresh exploit run or full security audit. IP-01 must produce isolated reproductions and repair the actual listener behavior. It must also inventory project/tenant routing, body/parser limits, setup races and every alternate artifact path before accepting the foundation.

## 5. Consequence for the implementation order

Start with a secure canonical foundation, not a replacement HMC implementation. IP-01 takes a small native HMC/Q42 compatibility fixture alongside route/auth repair. IP-07 completes governed HMC production/distribution, IP-08 qualifies browser/native streaming and static economics, and IP-10 qualifies interactive worlds and session recovery. Upstream readiness can block a particular receipt without blocking host route repair, app lifecycle design or the broader VPS work.
