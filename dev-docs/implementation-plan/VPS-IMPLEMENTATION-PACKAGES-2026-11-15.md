# Complete VPS implementation packages

**Status:** All packages planned; no implementation acceptance implied.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Execution and scope

Use [IP-01](IP-01-SECURE-CANONICAL-FOUNDATION-2026-11-15.md) first, then select work whose prerequisites are met. Each package below defines a deliverable, integration boundary and acceptance result; refine file-level edits against current source without changing the required outcome. Preserve [S00–S16](WEBIZEN-HOST-FULL-SPEC-SWARM-PLAN.md), [VPS-01–15](VPS-RENEWAL-DELIVERY-TRACKER-2026-11-12.md) and [WORLD-01–05](HMC-INTERACTIVE-WORLDS-2026-11-12.md). The [requirements ledger](VPS-REQUIREMENTS-2026-11-15.md) and [evidence contract](VPS-ACCEPTANCE-2026-11-15.md) apply throughout.

Host control records and adapters belong in Webizen Host. Formats, semantics, cryptography, query, proof, policy and journal primitives belong to their existing canonical owners. Etalon owns device/simulation/render kernels; hypermedia-production owns authoring algorithms; applications such as `ns`, Synth and Ecopunk own their presentation and workflows. Changes crossing owners require a pinned dependency update and consumer regression evidence.

## 2. Package sequence

| Package | Prerequisites and retained mapping | Deliverable and completion evidence |
|---|---|---|
| IP-01 Secure canonical foundation | None; VPS-01/03/04, S00–02, WORLD-01 | Complete the dedicated first-package specification and FND-01–12. |
| IP-02 Identity, custody and connectors | IP-01; VPS-03, S03/S08 | Native principal/instrument pairing, scoped grants/revocation, MFA/step-up/recovery, Solid-OIDC and separate outbound resource connectors. Independent valid/invalid protocol flows, origin/audience/replay rejection and recovery evidence. |
| IP-03 Projects, domains and app lifecycle | IP-01; IP-02 before exposure; VPS-05/06, S05/S11/S16 | Durable project/domain/workload registry; installer; ingress/TLS; Node/static/Python/OCI/Qualia lifecycle; quotas, logs, secrets and volumes. Three domains with overlapping paths, all advertised adapters, update/rollback and a single-host restore. |
| IP-04 Fleet and Socially Defined Networking | IP-02/03; VPS-07/08, S08 | Enrollment/revocation, desired-state reconciliation, role placement, leases/fencing, scoped direct/relay/discovery, kernel enforcement where advertised. Two actual hosts with loss, rejoin, stale-writer and revoked-route tests. |
| IP-05 Ontology and durable build services | IP-01/02/03; fleet execution also IP-04; VPS-09, S04 | Canonical multi-format acquisition/validation, out-of-core Q42 builds, checkpoints/cancel/sync and independent readers. Actual `ns`, sources larger than memory, semantic fidelity and crash/disk-full recovery. |
| IP-06 NLP and CML renewal | IP-05; VPS-10, S04/S11 | Versioned NLP/model profiles, bounded local/batch adapters, source-span CML, curation/attestation, evaluation and full rebuild. Old/new comparison and held-out scorecards precede publication of enriched releases. |
| IP-07 HMC lifecycle and governed publication | IP-01/02/03; IP-05 for semantic production; VPS-04/11, S06, WORLD-01/02 | Retained master/runtime HMC, canonical streaming publication/proofs, rights propagation, object inventory, atomic promotion and rollback. Real mixed-family packages and fail-closed public/private classification. |
| IP-08 Static CDN, storage and client consumption | IP-03/07; VPS-11, S05/S07/S12, WORLD-03 | Static representations, provider adapters, HMC/Q42 ranges, WASM/offline cache and native consumers. Independent HTTP/CDN/browser checks, corruption/resource-limit cases, origin-off warm tests and real provider receipts. |
| IP-09 Namespace and commons light houses | IP-04/06/08; paid profile also IP-13; VPS-12, S05–10 | Installable namespace and commons roles, scoped discovery/catalogues, authorized mirrors, versions and contribution/withdrawal records. Independent producer/mirror/client journeys and explicit catalogue coverage. |
| IP-10 Interactive worlds and sessions | IP-04/07/08; IP-11 recovery slice; VPS-14, WORLD-01–05 | Production-to-HMC-to-Etalon rendering, region/LOD loading, semantic interaction and authorized live sessions. Representative playable world with device/visual/performance/cost receipts and host-loss recovery. |
| IP-11 Operations, telemetry and continuity | Starts after IP-01; extend with IP-03/04 and each service; VPS-13, S09/S16 | Metrics/alerts/quotas, updates, off-host encrypted backups, retention, restore and incident runbooks. Single-host evidence is required at M1, fleet at M2; complete-service recovery is required at M5. |
| IP-12 Hosted platform services | IP-02/03/07; paid compute also IP-13; VPS-14, S11/S16 | Mail/Solid/MCP/instruments/geospatial/inference/QApps/UX services described below. Each advertised service has an independent protocol client and persisted, real result. |
| IP-13 Commons economics and native ledger | IP-02/04/07/08; IP-11 telemetry slice; VPS-14, S10 | Durable obligations, metering, allocation, sunset, rails/exchanges, consensus and post-quantum integration. Crash/concurrency/property checks plus independent crypto, multi-node and rail receipts. |
| IP-14 Companion, collaboration and semantic forge | IP-02/04/08/12; IP-13 for economic workflows; VPS-14, S12–14 | Installable companion/offline modes, COP projects and signed communications, stock-Git interoperability and governed semantic views. Multi-client offline/reconnect, device and Git transport evidence. |
| IP-15 Distributed continuation workflows | IP-04/06/10/12/13/14; VPS-14, S15 | Durable personal/collaborative/paid workflows, capability placement, bounded fetching, continuation, verification and settlement. Heterogeneous species digital-twin journey survives provider loss without duplicate effects. |
| IP-16 Complete release and migration | IP-01–15; VPS-15, S16, WORLD-01–05 | Reproducible packages, full requirement closure, independent protocol/device/provider checks, real migration/restore/load results and operator/user docs. No unresolved required external receipt or critical defect. |

Package dependencies apply to acceptance; preparatory work on an independent interface may start earlier. Do not create a cycle by waiting for the entire operations package before a first service can run: accept the relevant IP-11 slice with each milestone, then repeat fresh-host recovery for the final service set.

## 3. Required implementation detail by package

### IP-02 identity and resource access

Implement TOTP/HOTP vectors and replay control; WebAuthn/passkeys with RP/origin checks; registered second-device number matching; single-use recovery and quorum recovery; operation-bound step-up under the retained 300-second policy. Pair actual instruments without collapsing natural persons into device identifiers. Native and Solid credentials must resolve the same protected service boundary. Outbound OAuth2 PKCE connector credentials are resource permissions, never host-login authority. Provide grant/revoke/audit UI and encrypted custody, including refresh/recovery failures. Exercise all four factor/recovery classes, independent clients and revoked delegates. Keep Sanctuary Keep on local hardware and apply guardianship/capacity rules through canonical policies.

### IP-03 single-host product

Persist Project, Host, DomainRoute, Workload, Job, Release and Backup bindings from the product plan. Add explicit schema versions and migrations. Scope every file/volume/log/secret/route by project. Verify domain ownership, hostname normalization, wildcard precedence, IPv6 and unknown-host refusal. Certificate enrollment/renewal, host/path routing, WebSocket/SSE, CORS/CSP and private administration must work through the selected ingress adapter.

Runtime adapters implement validate/build/import/reserve/deploy/health/stop/restart/inspect/update/rollback. Stage build and runtime separately; enforce OS/process/container boundaries and resource quotas; never expose the container socket to tenant workloads. Deploy the actual `ns` standalone/static output and its Python publication steps in staging. Preserve existing URLs and semantic content. Qualia service, Node app, static site, Python job and OCI app each need a real health/log/persistence/upgrade journey. Include SFTP/file management, scheduled jobs, firewall/SSH policy and installation repair/uninstall with retained data.

### IP-04 fleet and networks

Use outbound authenticated host-agent links, signed/versioned desired configuration, host capability inventory and explicit revocation epochs. Jobs and state writers need durable ownership, lease expiry and fencing. Partition behavior is specified per operation; immutable public serving may continue, sensitive new work fails closed when grants are stale. Test direct and relay routes, private DNS context, IPv4/IPv6 and constrained NAT on two hosts. QPolicy/QResolve/QRoute/QSession and protected QBDL transfers stay canonical. Verify actual kernel drops and counters when that profile is enabled; an intended firewall rule is not evidence of enforcement. Preserve consent, protection, advocate/quorum recovery, disclosure constraints and provenance on automated actions.

### IP-05/06 semantic production

Follow the [semantic plan](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md). Inventory corpus versions/rights/imports and existing NLP outputs. Use canonical parsers for Turtle, N3, N-Triples, N-Quads, TriG, RDF/XML/OWL and JSON-LD; bounded imports, redirects, archives and context resolution. Preserve typed literals, language, named graphs and blank-node semantics. Write real canonical compressed blocks/indexes/lexicons/catalogues; query records beyond block zero independently. Prove source larger than RAM, bounded scratch, cancellation, resume and clean-versus-incremental equivalence.

NLP runs as versioned, budgeted jobs. Pin text segmentation, language/model/tokenizer/schema and CML mappings. Keep TEXT→CONCEPT→LOGIC source spans, candidate versus attested status and human curation. Machine suggestions do not automatically activate norms or exact-match claims. Evaluate before the full rebuild; retain old artifacts and annotations and promote a reviewed release atomically. An inference backend being available does not establish language/task quality.

### IP-07/08 HMC and economical distribution

Follow the updated [HMC plan](HMC-INTERACTIVE-WORLDS-2026-11-12.md) and [source review](UPSTREAM-REVIEW-2026-11-15.md). Implement host lifecycle around canonical index/proof/descriptor/policy/runtime/storage/publication modules. Preserve QBDL v1 and inner formats; adopt explicit version/flag profiles. Persist master and runtime assets in HMC, partition large worlds/corpora into admitted units, and bind all dependencies to immutable releases. Keep restricted masters and social information out of public packages.

Exercise many same-family entries and a real mixed fixture: 10D, Q42, M64, EMF, QAC, P64 and an explicit opaque entry policy. Opaque storage permission is not decoder or execution support. Keep entry SHA-256, range proof commitments, codec integrity and authority checks distinct. Propagate verification/admission failures; trace actual browser/renderer memory copies. Implement resumable bounded uploads, CAS promotion, full/HEAD/conditional/range responses, errors and authenticated private delivery.

Storage/provider subpackages are R2, B2, Hetzner, Bunny, GCS, S3/Glacier and Wasabi, with common S3-compatible plumbing only where verified. Each has credentials, capabilities, multipart/retry/checksum, cache limits, archive/retrieval behavior, retention, migration, outage and cost receipts. Build Q-CDN/IPFS/WebSeed/torrent and authorized browser/desktop participation through canonical policies; validate advertised CID and torrent semantics independently. Public immutable objects and explicit RDF/HTML/WASM representations should bypass unnecessary Worker/server computation. Diagnose the supplied `ns` counters with interval and route attribution before sizing traffic or promising savings.

### IP-09 light houses

Ship separate installable namespace and permissive commons profiles over the shared services. A namespace resolves approved terms, formats and releases across multiple domains; a commons role advertises scoped catalogues, mirrors only admitted releases and records contribution/obligation state. Signed directories state scope and freshness; lack of a result is not global absence. Test publishing, mirror verification, invalid rights, corrupted/stale releases, revoked access and rollback. Public plaintext cannot be recalled after copying. Paid offers need IP-13, while permitted unpaid delivery remains bounded by declared capacity.

### IP-10 worlds

Start with a representative region, then enlarge and add concurrent participants. Produce or reuse terrain, textures/materials, animation, environmental state, semantics and an interaction through actual tools. Retain/edit/reopen HMC masters and publish HMC runtime packages. Validate native/browser Etalon devices, input, visual output, low-memory streaming, time to first interaction, sustained frame times and byte/cost budgets. Rendering fallback is not general compute equivalence.

Define local and shared-world profiles. Separate simulation, rendering and network tick rates. Authoritative session services validate inputs, grants, ordering and checkpoints; clients may predict and reconcile. Test two-client interaction, disconnect/rejoin, revoked participants, duplicate events and host migration with fenced authority. Use live journals/snapshots for world changes rather than repackaging immutable assets each tick. A manifest or screenshot does not establish playable multi-user operation.

### IP-11 operations

Use per-operation context for the five canonical meter kinds with explicit units and measured/estimated/unknown quality. Bound metric cardinality, logs and retention; deduplicate origin/edge/P2P receipts and avoid global-counter attribution races. Provide disk/inode/CPU/RAM/job pressure, TLS expiry, runtime health, queue lag, backup-age and authorization alerts. Provider billing caps and local admission caps remain distinct. Implement encrypted off-host backup, key custody, consistent checkpoints, restoration on a fresh host, secret rotation and rollback. Include app databases, mail, project files, journals, policies, jobs and world sessions. Measure RPO/RTO per class before accepting operational targets.

### IP-12 service subpackages

| Subpackage | Concrete deliverable and independent acceptance |
|---|---|
| IP-12A Mail | Relationship-Scoped aliases, submission/inbound policy, queue/retry/bounce, external relay option and mailbox/JMAP clients. Mark sent only after actual SMTP acceptance. Verify TLS and restore mail state. |
| IP-12B Solid and persistent services | Solid access semantics, storage/database adapters and application isolation; independent client operations and consistent database/volume backup/restore. |
| IP-12C MCP and semantic instruments | Actual authenticated/versioned tool discovery/invocation, required SSE/WebSocket compatibility, HMC instrument HCF/RDF/visual/logic dependencies, execution receipts and RPL/Open Badges. Forbidden tools and wrong dependency versions fail. |
| IP-12D Spatial and inference | M64/Chora plus WMS/WFS contracts, P64/Q4K weight consumption, local/WASM inference profiles and supported codec/device matrix. Native and independent consumer bytes/results must agree. |
| IP-12E QApps and production | Vibe/WASM/portable SDK acceptance and admitted 3D/UX/multimodal production jobs. Actual engine output, resource refusal and provenance; no placeholder success UI. |
| IP-12F Compute offers | Discover/reserve/execute/verify/release-or-refund for admitted artifact classes, with IP-13 for paid operations. Unsupported scientific/semantic proof claims are refused or explicitly human-attested. |

### IP-13 economics

Implement all retained licence/obligation classes, zero-royalty qualifying use, durable reservation/finalization/cancellation/reversal/non-cash discharge, `S + W + H <= T`, contribution allocation, ancestor/cycle checks, PPP/COP-C1 records and irreversible 10x sunset transitions. Use exact units, checked arithmetic and transparent valuation evidence. Preserve `.q42j` truth; prevent duplicate effects through durable identities and replay.

Split rails XEC, XRPL, USDC, BTC/Lightning and ILP-STREAM, native QPQ/semantic tokens and multiple ExchangeSiteConnector integrations into individual evidence rows. Test actual confirmations, refunds, offline queues, failures and reconciliation; no fabricated transaction hashes. Preserve Nym transport requirements where selected. Native zero-PoW BFT/DAG-CRDT requires an explicit consensus/fault/finality model, quorum changes, partitions and independent ML-DSA-65/SLH-DSA/ML-KEM-768 evidence. Testnet/controlled fixtures precede separately authorized value transfer. Privacy, algorithm names and energy claims require their own evidence.

### IP-14 companion, collaboration and forge

IP-14A ships `/app/` installable PWA/WASM with native-attached, remote-tethered and offline topologies, signed discovery/pairing, OPFS worker operations, durable queues and safe update/handoff. Qualify Android/iOS/desktop capabilities, keyboard/screen-reader/reduced-motion and honest fallbacks. Keep connector secrets outside browser DOM/storage; limited auth ceremonies do not impose scripts on all administration.

IP-14B implements vault-optional projects, all retained COP ledgers/views, role/consent/agreement/task/contribution records and signed artifact-anchored communication. Preserve supervising-human attribution and instrument/model/backend metadata with disclosure policy. Direct mesh, WebRTC and durable relay must handle offline/reordered/duplicated events and revoked devices without leaking quarantined data.

IP-14C qualifies real Git clone/fetch/push with stock clients, branches/tags/merges/deltas/large blobs, SHA-1/SHA-256 profiles, atomic refs and `git fsck`. Add semantic DagStore/diffs/indexing only over accepted pushes. Path confidentiality needs a verified projection/separate-repository model; filtered trees do not preserve original commit signatures. Preserve signed portable COP refs, locks, dispute forks and relocation to another hostname without duplicate accounting. Each advertised HTTP/SSH/P2P/IPFS/Solid transport requires its own receipt.

### IP-15/16 continuation and complete release

Persist WorkflowPipelineManifest, stage ownership, resource/obligation holds, capability discovery, required-superblock fetches and signed continuation/output identities. Support personal, collaborative and paid modes with different accounting semantics. Resume AwaitingCapability after restart; reject wrong input/model/policy versions, stale workers, corrupt results and forged completion. Keep F0 available while F1/F2 enhancements await capability. Finish the species digital-twin walkthrough across constrained client, CPU host and GPU provider with validators appropriate to each result.

IP-16 freezes a source closure and replays every requirement against installed services on the advertised matrix. Package migrations, operator instructions, keys/recovery, capacity results and rollback. Run whole-host fresh-machine restore, multi-tenant isolation, upgrades and provider/host/network/disk failures. Keep any remaining requirement open instead of redefining the full product as an early milestone.

## 4. Required interface records

Before dependent implementations diverge, record versioned schemas for project/workload/domain binding, job identity and fencing, release/object/HMC dependencies, resource budgets, grant epoch, publication authority and evidence receipts. Schemas include unknown-version refusal and migration behavior. Reuse canonical wire records where they exist. A host operational record must not invent a competing semantic or cryptographic truth.

Each package ends with runnable code, appropriate tests, user/operator behavior, migration/rollback where state changes, exact evidence and an updated continuation note. Estimate effort only after its dependency baseline is known; do not hide upstream integration or device/provider qualification in an assumed zero-cost final step.
