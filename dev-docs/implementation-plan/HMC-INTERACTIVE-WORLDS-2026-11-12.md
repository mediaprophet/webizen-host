# HMC assets and interactive world hosting

**Status:** Source-informed planning baseline; WORLD-01–05 remain planned.  
**Date:** 2026-11-12, Australia/Sydney.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

**Reviewed 15 November:** Read the [updated source findings](UPSTREAM-REVIEW-2026-11-15.md) and [implementation handover](GROK-HANDOVER-2026-11-15.md) before implementation. QualiaDB now has canonical `bundle::stream` admission, range proofs, runtime/storage recovery, publication/protection, mixed-family scheduling and HTTP/WSS/native service adapters. Integrate and qualify these components; do not implement their earlier identified gaps again in the host. The legacy reader/hydration and renderer-buffer observations below still apply to those specific paths, not to every new streaming interface. Assets remain HMC; current streaming targets QBDL, with ZIP retained only as legacy import/migration context.

## 1. Product requirement

Webizen Host must support the interactive 3D world and gaming environment built through Etalon, hypermedia-production and QualiaDB. **Assets must be stored in HMC containers.** This applies to retained asset masters and published runtime assets: geometry, materials, textures, audio, animation, procedural definitions and associated semantic/provenance resources. Native payload formats remain intact inside HMC entries. External imports and derived exports are interchange surfaces; loose exported files do not become the canonical asset store.

This extends the [complete VPS renewal](VPS-PRODUCT-RENEWAL-2026-11-12.md) and its [delivery tracker](VPS-RENEWAL-DELIVERY-TRACKER-2026-11-12.md). Hosting includes asset production jobs, publication, browser/native consumption and live world services. An HMC download endpoint alone does not meet the requirement.

Use client rendering and admitted local simulation as the default economical profile. The VPS runs administration, durable jobs, authorized state services and any required authoritative simulation. GPU production workers and remotely rendered sessions are separately budgeted deployment profiles; a GPU VPS is not a prerequisite for static HMC hosting.

## 2. Existing components and actual ownership

| Component and source | Existing role | Host integration consequence |
|---|---|---|
| [Etalon render](../../../etalon/crates/etalon-render/src/lib.rs) and [Etalon simulation](../../../etalon/crates/etalon-sim/src/lib.rs) | Rendering, texture residency, skeletal/vegetation/water capabilities; simulation clocks, ECS, navigation, rigid-body physics, characters and environmental simulation. | Qualify device/backend profiles and headless simulation separately. Reuse engine implementations. |
| [Hypermedia asset production](../../../hypermedia-production/crates/asset-production-vibe/src/lib.rs) and [operation catalogue](../../../hypermedia-production/crates/asset-production-vibe/src/operations_catalog.rs) | Authoring operations and bounded resource/workspace adapters across geometry, images, audio and other media. | Schedule isolated, versioned authoring/build jobs with explicit inputs, budgets and retained outputs. |
| [Qualia render integration](../../../qualiaDB/crates/qualia-core-db/src/render/mod.rs), [webizen-render](../../../qualiaDB/crates/webizen-render/src/lib.rs) and [scene contract](../../../qualiaDB/crates/webizen-render/src/scene_contract.rs) | Semantic asset compilation, authoring/policy integration, HMC playback and native/WASM rendering integration. The scene contract is re-exported from Etalon. | Preserve one scene/asset contract across production, preview and runtime. |
| [qualia-sim](../../../qualiaDB/crates/qualia-sim/src/lib.rs) | Compatibility re-exports of Etalon simulation and rendering-coupled modules. | Simulation ownership has moved into Etalon; do not plan a second host physics engine or treat the compatibility crate as a separate implementation. |
| [Canonical asset packaging](../../../qualiaDB/crates/qualia-core-db/src/render/asset_package.rs) | Builds HMC containing `.10d` assets and digest-verified texture dependencies, with texture keys under `textures/sha256/`. | Reuse and qualify this producer/consumer contract, including dependency resolution and rejection of mismatched resources. |
| [Synth production packaging](../../../synth/src/production/package.rs) | Concrete HMC producer/reopener using canonical bundle readers/writers; retains source/input/output information and applies admission limits. | Useful authoring-to-package fixture. Account for cloned resources and full output buffers in peak memory. |
| [Ecopunk WASM consumer](../../../ecopunk/crates/ecopunk-wasm/src/lib.rs) | World exploration session, terrain/sector rendering and a declared `ecopunk-east-coast.hmc` pack manifest. | Use a representative Ecopunk world as an integration fixture. A manifest or conformance-report field alone does not prove the declared pack is complete or playable. |

Record actual commits and dirty-file digests in WORLD-01. The source review observed differing dependency revisions and local path/patch overrides across consumers, so a working local checkout cannot establish a reproducible release dependency closure. Qualify the actual lockfiles, patches, features and target backends together.

## 3. Canonical HMC asset contract

Use QualiaDB's [QBDL HMC format](../../../qualiaDB/crates/qualia-core-db/src/bundle/format.rs), with its 64-byte header, entry payloads and CBOR footer index. Preserve native entry bytes and offsets. The HMC header is distinct from the `.q42` volume header. Identify formats by magic, version and reader profile; a `.hmc` suffix alone is insufficient to accept historical packages.

| Asset content | Required packaging and relationship |
|---|---|
| Mesh, terrain and other spatial data | Canonical compiled payloads such as `.10d` and applicable `.m64`/`.emf` entries, using the producer's supported profile. |
| Materials and textures | Material references and texture entries resolve within a validated package or an explicitly declared, digest-bound HMC dependency. Preserve existing texture key conventions. |
| Rigging, animation, audio and procedural behavior | Typed entries or canonical sections with reader/version declarations; executable behavior also requires capability admission. Download permission is not execution permission. |
| Semantics and CML | Applicable `.q42` entries and references bind asset meaning, source spans, relationships and annotations to a specific release. Use the [semantic pipeline](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md); model output cannot silently activate policy. |
| Editable sources, provenance and rights | Retain master HMC packages and explicit source-to-runtime derivation. Runtime packages include only material authorized for their publication scope. |

A world may use many HMC containers, partitioned by region, asset family, update cadence and device profile. Do not require one enormous world bundle or unpack assets into a second permanent loose-file store to obtain CDN eligibility. Package-size targets depend on measured clients, reader limits and provider constraints. Shared packages are allowed where canonical consumers support their dependency contract; demonstrate that support before relying on it.

Publication produces an immutable inventory binding world release, HMC digests and lengths, entry/dependency identifiers, producer/reader versions, rights and validation receipts. A small signed release pointer selects the accepted inventory. Update objects first and promote the pointer last; retain reachable prior releases for rollback. Garbage collection must respect active sessions, retained masters, backups and dependency reachability.

Public and restricted content must use separate HMC containers. Anyone able to fetch a public object may request its other ranges or download it in full: hiding an entry from the catalogue does not protect it. Private masters, relationship information and restricted behavior sources cannot be co-packaged into a public object. Origin, CDN, mirror and direct-host routes must preserve the same classification.

## 4. Production and delivery path

```mermaid
flowchart LR
    Author[Hypermedia authoring and imported sources] --> Build[Admitted production jobs]
    Build --> Master[Retained master HMC]
    Master --> Compile[Qualia asset and semantic compilation]
    Compile --> Validate[HMC compatibility rights and budget checks]
    Validate --> Store[Immutable runtime HMC store]
    Store --> CDN[Public CDN or authorized private delivery]
    CDN --> Client[Bounded range loader and WASM workers]
    Client --> Etalon[Etalon rendering and local simulation]
    Etalon <--> Session[Authorized world session service]
    Session --> Journal[Durable state and recovery checkpoints]
```

QualiaDB's older [header/index range planner](../../../qualiaDB/crates/qualia-core-db/src/bundle/streaming_loader.rs) and [HMC hydration interface](../../../qualiaDB/crates/qualia-core-db/src/bundle/streaming_hydration.rs) prioritize semantic/procedural resources, intermediate geometry and high-detail geometry/textures. For new host integration use the [canonical streaming modules](../../../qualiaDB/crates/qualia-core-db/src/bundle/stream/mod.rs) and current QBDL service described in the 15 November review. Trace existing consumers and migrate or repair legacy calls rather than assuming all clients already use the new boundary.

Several source details make end-to-end qualification necessary:

- The range planner decodes an owned index and creates owned requests. The [bounded reader profile](../../../qualiaDB/crates/qualia-core-db/src/bundle/reader_limits.rs) has separate preflight limits; it is not automatically applied by every progressive API. Its defaults include 128 MiB file, 1 MiB index and 4,096 entries. These are reader defaults, not universal HMC format limits.
- [HMC mesh playback](../../../qualiaDB/crates/qualia-core-db/src/render/hmc_playback.rs) accepts whole bundle bytes; [texture stream state](../../../qualiaDB/crates/webizen-render/src/volumetric_hmc_stream.rs) retains owned bundle and asset buffers. GPU residency management alone does not prove that network download or CPU memory stays bounded.
- Full-entry SHA-256 and interior-section CRC-32C serve different purposes. CRC detects accidental corruption; it does not authenticate hostile content. A trusted full-object digest cannot by itself verify an arbitrary partial range without more bytes or a proof. Reuse the new canonical entry-relative SHA-384 proof/descriptor/policy interfaces to bind selected ranges to an authorized release, or verify complete entries before trusted use under an admitted profile. Keep QBDL's existing SHA-256 entry field unchanged and distinguish proof validity from authority to disclose.
- `HmcPackStreamer::admit_and_verify_range` currently discards the result of semantic slice admission before incrementing completion counters. A successful range counter must not be treated as proof of a usable semantic resource. Propagate and test admission failure in the integrated consumer.
- The inspected producer paths assemble complete output buffers. Budget accounting is useful but does not establish an out-of-core writer. Large asset production needs bounded canonical writing or smaller admitted HMC units, with measured peak memory and scratch usage.

The implementation must validate response status, exact `Content-Range`, length, stable object validator, format/version, bounds and integrity before admission. Handle ignored Range requests returning 200 without silently allocating the whole object; reject inconsistent versions and malformed or overlapping entries. Budget metadata parsing, dependency traversal, inflight ranges, CPU copies, decoded textures, GPU residency, retries and disk cache. Apply cancellation and eviction across all of them. Keep hot policy, range lookup and metering paths zero-heap; classify preparation and index construction as explicitly bounded cold work.

Serve byte-stable HMC objects without outer content transformations that change offsets. Qualify CORS and required exposed headers, MIME, validators, single/multiple-range policy, 206/416 behavior, cache hits and origin bytes on the selected CDN/storage profile. Coalesce nearby requests within budget: many tiny ranges can cost more requests and latency than the bytes saved. An eligible warmed public fixture should require neither per-request compilation nor world rendering at the VPS. Measure cold and warm delivery independently.

Qualify native and browser devices separately. WebGPU, WebGL2 and CPU fallback capabilities differ; rendering fallback is not evidence of compute equivalence. Record actual adapter/features, visual output, input handling, frame latency, first usable scene time, downloaded bytes and peak memory. Historical backend reports do not replace current device tests.

## 5. Live world services and socially defined access

Immutable HMC assets are separate from frequently changing session state. Use canonical journals and explicit snapshots for durable world changes; do not rewrite and redistribute an entire HMC on every simulation tick. A checkpoint may be packaged in HMC where its canonical recovery consumer supports it.

Define each world profile's authority: local single-user exploration, shared authoring or authoritative multi-user simulation. For shared sessions, qualify membership, roles, scoped discovery, join/leave, input admission, ordering, rate limits, prediction/reconciliation, reconnect and checkpoint recovery. A grant to discover a world does not grant asset download, entry into a session, modification or behavior execution. Support relationship revocation, guardianship/capacity rules and private presence without publishing the social graph.

Etalon exposes different simulation clocks, including a 64 Hz accumulator and 20 Hz fixed-tick path. Choose simulation, network update and rendering rates per workload; do not conflate them or claim cross-device bitwise determinism from naming alone. Validate critical shared state at its authority. CRDT convergence for collaborative records does not by itself resolve physics conflicts or cheating.

Place session services on capability-matched hosts; keep background ontology/NLP/asset jobs within separate CPU, memory, disk and GPU reservations. Fence authoritative writers during handover. Demonstrate reconnect after host loss and reject stale events from the old authority. Specify behavior under network partition and unavailable authorization freshness. Keep secrets, private presence and personal state out of public HMC caches.

## 6. Delivery and acceptance

All gates below are **planned**, with evidence requirements inherited from the VPS tracker. Source inspection is not a fresh build, browser run or playable-world acceptance.

| Gate | Dependencies | Required acceptance evidence |
|---|---|---|
| WORLD-01 — Compatible engine and content baseline | VPS-01/04 | Actual commits, dirty-file hashes, lock/patch closure and feature profiles for Etalon, hypermedia-production, QualiaDB, Synth and the chosen world consumer; canonical HMC/scene/texture fixtures pass producer and independent reader checks. |
| WORLD-02 — HMC asset lifecycle | WORLD-01; VPS-03/06/09 | Author/import → master HMC → runtime HMC → reopen/preview → publish/rollback; complete dependencies and rights; bounded build and failed-build recovery; public/restricted package separation; retained source provenance. |
| WORLD-03 — CDN and client streaming | WORLD-02; VPS-11 | Real browser/native range delivery and rendering; bounded index/download/CPU/GPU/cache memory; missing/corrupt/stale ranges and semantic admission fail correctly; low-memory cancellation/recovery; measured cold/warm costs and backend-specific visual evidence. |
| WORLD-04 — World sessions and fleet | WORLD-01/03; VPS-07/08/13 | Declared session authority, two-client interaction, relationship grants/revocation, reconnect, writer fencing, checkpoint recovery and independent host-loss exercise. Local-only profiles cannot satisfy shared-session claims. |
| WORLD-05 — Playable world release | WORLD-01–04; VPS-14 | Representative Ecopunk or equivalent world uses HMC assets end to end; exploration, collisions, animation, environmental behavior and admitted interaction work on declared devices; visual review and performance/cost targets accepted; fresh-host restore preserves the release and authorized state. |

WORLD-01 discovery starts with M0; production and streaming can progress with M1–M3. M4 includes interactive world qualification, and VPS-15/M5 requires WORLD-01–05 as well as retained platform requirements. Advertise only the world/device/session profiles with real receipts.

The first practical slice is one representative region with terrain, one animated entity, textures/materials, audio or an explicit silent profile, semantic annotations and an admitted interaction. Trace every retained/published asset to HMC; measure first interaction, sustained rendering, streaming while moving, memory limits and recovery. Expand to large regions and concurrent users after this trace works. Set numerical device, latency, population and cost targets from measured baselines before declaring acceptance.
