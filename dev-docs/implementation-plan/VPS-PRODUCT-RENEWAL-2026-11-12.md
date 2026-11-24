# Webizen Host complete VPS product renewal

**Status:** Proposed product and implementation baseline; no implementation or deployment acceptance is implied.  
**Date:** 2026-11-12, Australia/Sydney.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

**Implementation handover — 15 November:** The [Grok entry point](GROK-HANDOVER-2026-11-15.md), [updated source review](UPSTREAM-REVIEW-2026-11-15.md), [first implementation package](IP-01-SECURE-CANONICAL-FOUNDATION-2026-11-15.md) and [complete package sequence](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md) refine this plan against the updated repositories. The full product scope and M0–M5 gates remain in force; earlier source observations are dated evidence, with current corrections in that review.

## 1. Product outcome and planning authority

Webizen Host must become a useful, complete Linux VPS solution for QualiaDB-related projects and conventional applications, including Node.js. It must operate one host or a fleet, serve multiple domains and namespaces, enforce Socially Defined Networking, process very large ontology collections, and support the NLP and curation needed for Context Markup Language (CML). Namespace and permissive commons light houses are deployable service roles within this complete product.

The concrete reference workload is `C:\github\ns` (`ns.webcivics.net`), alongside QualiaDB's existing ontology, legislation and semantic-library workflows. This is not a namespace-only MVP. Early releases must include installation, secure administration, application deployment, persistent storage, monitoring, backup and recovery; later milestones complete fleet, semantic and wider platform requirements.

This renewal governs product direction and delivery ordering where older plans conflict. It extends the [S00–S16 full-specification plan](WEBIZEN-HOST-FULL-SPEC-SWARM-PLAN.md), retaining its substantive requirements, including companion apps, collaboration, forge, distributed workflows and economics. Historical WP completion claims do not establish current product readiness. Node.js support is a requirement; older statements that VibeScript replaces Node.js do not govern this renewal. Proposed implementation roles in older plans do not start an implementation swarm during planning.

Companion documents:

- [Ontology, NLP, CML and light house services](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md).
- [HMC assets and interactive world hosting](HMC-INTERACTIVE-WORLDS-2026-11-12.md), including Etalon, hypermedia-production, QualiaDB and the Ecopunk reference consumer.
- [Evidence, delivery backlog and acceptance gates](VPS-RENEWAL-DELIVERY-TRACKER-2026-11-12.md).
- [Original expanded product specification](../../docs/Webizen%20Host.md), interpreted against current source rather than copied as an implementation inventory.

## 2. Evidence and the operating problem

The source review used host revision `436cd68e4b7e5d74a76e44b8db2c7c7c64686f8f` and QualiaDB revision `afbe431195167fde0fadc233ed79fd2fe85f73f0`. The local `ns` revision command returned `a0ef9c74a1242f1fc0c67045f08cfad081521d69`, but `git status` reported that it was not a work tree; inventory local file hashes before treating that revision as a clean source snapshot. This planning pass did not rerun product tests or access the private Cloudflare dashboard.

### 2.1 Reported namespace traffic

The following figures were supplied by the operator on 2026-11-12. The reporting interval, filters, metric definitions and latency aggregation are not yet recorded.

| Metric | Reported value |
|---|---:|
| Asset requests | 30.58 million |
| Asset cache hit rate | 3.19% |
| Worker invocations | 15.8 million; change +158.2% |
| Subrequests | 30.53 million; change +158.5% |
| Worker errors | 64.14 thousand; change -83.3% |
| CPU time | 21 ms; change +10.9% |
| Wall time | 27 ms; change +8.1% |
| Request duration | 27 ms; change +8.0% |
| Asset 4xx / 5xx | 29.58 million / zero |

If the asset figures share a denominator and interval, the implied 4xx share is approximately **96.73%**. This is not evidence of 96.73% failed user journeys: asset lookups may include internal misses, scans or framework fallback traffic. Worker errors and asset 4xx are separate populations. Do not add these counters together, infer a monthly bill, multiply an unspecified latency statistic by invocation count, or infer a production request rate without the reporting window.

Before capacity purchasing or a platform migration, collect a bounded, privacy-filtered diagnostic export: interval and timezone, deployment version, hostname, normalized path, method, status, response type, asset/Worker/origin attribution, cache outcome, bytes, request correlation and sampled user-agent/referrer categories. Separate legitimate published paths, stale generated links, missing format variants, redirect loops, crawler paths, intentional access denials and attacks. Inspect deployed OpenNext output and routes, not just source configuration. The local `wrangler.jsonc` contains an `ASSETS` binding and `WORKER_SELF_REFERENCE`; neither by itself proves a loop or the cause of misses.

Correct content and routing before optimizing a hit-rate percentage. A cached error is not a successful namespace lookup. Track successful eligible public asset hits, internal asset misses, final client failures, Worker dispatches and origin bytes separately. Never cache authentication failures as shared public responses.

### 2.2 Source-backed gaps

| Observed source | Product consequence |
|---|---|
| Host `Cargo.toml` directly declares `vibe` but no canonical core/client/peer dependency. | Establish a pinned QualiaDB integration boundary and independent artifact compatibility checks. |
| `http_daemon.rs::handle_http_connection` wraps its main session/CSRF check in a client-header condition. | Server-owned authorization must guard every protected route, method and alias before exposure. |
| Daemon construction uses a shared `core.q42`, journal and data directory, and a fixed certificate seed. | Replace installation defaults and build project/tenant/domain boundaries; do not simply add more DNS names. |
| `IncrementalCompilationJob` holds pending and processed `Vec<String>` chunks and compiles at the final tick. | The existing queue does not establish durable, out-of-core incremental processing. |
| `CompiledQ42Volume` retains blocks, lexicon and catalogue in memory. | Measure real memory and adopt bounded canonical streaming writers; serialized-byte accounting alone is insufficient. |
| Host DNS ring has 256 slots; the supervisor has a local listener configuration. | Neither establishes a scalable multi-host control plane. |
| `ns/package.json` builds a Next.js app through OpenNext; scripts generate catalogue and search assets and publish legislation packages. | Support Node and Python build jobs, static publication and an optional Node server without rewriting the application in VibeScript. |
| QualiaDB exposes durable ingest jobs, NLP capability metadata, CML graph builders and legislation ETL. | Reuse and qualify these implementations; do not create a second semantic engine in the host. |

These observations are planning evidence, not a complete security audit. The older S00–S16 findings remain verification tasks unless rechecked against current source.

## 3. Complete VPS capability contract

| Product area | Required operator outcome | Acceptance boundary |
|---|---|---|
| Installation and lifecycle | Install on a declared Linux image; enroll securely; repair, update, roll back and uninstall while retaining selected data. | Clean install and persisted-data upgrade/rollback on every advertised OS/architecture. |
| Accounts and stewardship | Personal & Family Stewardship, cooperative administration, project roles, scoped service credentials, MFA and recovery. | Server-owned authorization; cross-project denial; revocation and recovery tests; no shared default secret. |
| Hosts and fleet | Enroll/revoke hosts; inspect capabilities; assign roles; drain, replace and recover a host. | Two-host loss/rejoin, stale controller and duplicate job tests. |
| Domains and ingress | Domain verification, DNS, TLS renewal, host/path routes, redirects, IPv4/IPv6, WebSocket/SSE, private gateways. | Independent clients; no unknown-host fallback into another tenant; certificate renewal and route rollback. |
| Applications | QualiaDB services, Vibe/QApps/WASM, Node.js, static sites, Python jobs and generic OCI applications. | Real build/start/health/log/stop/restart/update/rollback journeys for each advertised adapter. |
| Persistent services | Qualia volumes/journals, app volumes, object storage and optional database services. | Versioned backups, restore consistency, quotas and credential separation; adapters individually qualified. |
| Jobs and automation | Builds, scheduled tasks, ontology sync, NLP processing and recovery of interrupted work. | Durable leases, cancellation, bounded retries and idempotent publication; no duplicate side effects. |
| Files and distribution | Streaming upload, project-scoped file management/SFTP, static CDN publication, range delivery, mirrors and lifecycle management. | Path containment, checksum verification, cache isolation and complete binary transfers. |
| Mail and communication | Relationship-Scoped Mail, submission, inbound policy, queues, mailbox access and external relay option. | Actual delivery acknowledgement, retry/bounce handling and independent client tests. |
| Operations | Per-project/host health, logs, alerts, resource meters, capacity, certificates, audit and incident diagnosis. | Real measurements with retention/cardinality bounds; explicit unknown metrics. |
| Backup and continuity | Encrypted off-host backups, retention, export/import and documented recovery. | Restore onto a fresh host with data, policy, routes and application consistency verified. |
| Semantic services | Many namespaces, large ontology conversion, CML review, search and bounded queries. | Source-to-artifact-to-native/browser consumption and provenance checks. |
| Interactive worlds | Produce and retain assets in HMC containers; publish and stream them to browser/native worlds; operate authorized live sessions. | WORLD-01–05: compatible engines, HMC lifecycle, bounded CDN/client delivery, session recovery and a playable reference world. |
| Commons services | Discovery, distribution, contribution and obligation records, scoped compute offers and settlement. | Rights-safe delivery and durable, verified accounting; free personal access does not imply unlimited resources. |
| Ecosystem services | Solid, Git, MCP, companion apps, collaboration and heterogeneous workflows. | Existing S11–S15 requirements remain open until their consumer journeys pass. |

Full VPS completion includes all rows and the retained full-specification requirements. A staged release advertises only its accepted capabilities; disabled or externally blocked features remain visible in the tracker.

## 4. Architecture and ownership

```mermaid
flowchart TB
    Operator[Steward and project administration] --> Control[Host control service]
    Control --> Registry[Projects hosts domains releases policies jobs]
    Control --> A[Host agent A]
    Control --> B[Host agent B]
    A --> Apps[QualiaDB Node OCI apps and persistent services]
    B --> Jobs[Ontology NLP CML build workers]
    Jobs --> Stage[Validated release staging]
    Stage --> Publish[Rights and publication gate]
    Publish --> Store[Immutable public objects and signed manifests]
    Store --> CDN[Cloudflare or other static CDN]
    CDN --> Browser[WASM browser queries and bounded local cache]
    CDN --> Native[QualiaDB native consumers]
    Apps --> Private[Authenticated relationship-scoped services]
    Private --> Social[QPolicy QResolve QRoute QSession adapters]
```

Separate the control service, host agent, ingress, application execution, build workers and immutable serving. They may initially share one VPS with explicit resource reservations; they must not share tenant credentials or unbounded memory pools. A large build cannot take down DNS, administration or hosted applications.

QualiaDB owns NQuin semantics, canonical `.q42`/`.q42j`/`.hmc` formats, lexicons, reasoning, NLP contracts and QDNF policy primitives. Webizen Host owns fleet state, lifecycle, placement, jobs, operational interfaces and serving adapters. `ns` owns its namespace content and presentation. Node/Python tools are interoperable application or batch adapters; they do not redefine the canonical engine ABI.

Etalon owns rendering and simulation; the inspected `qualia-sim` exposes compatibility re-exports. Hypermedia-production supplies authoring operations, while QualiaDB connects semantic assets, permissions and canonical HMC packaging/playback. Webizen Host must integrate this environment without duplicating its engine. Asset masters and published runtime assets are stored in HMC containers, with native payloads retained as entries. Live session journals have a separate update lifecycle. The interactive-world companion plan defines these contracts and the WORLD-01–05 gates.

Use directory-backed modules with `mod.rs` routing. Proposed boundaries are `control/`, `host_agent/`, `projects/`, `routing/`, `runtimes/`, `jobs/`, `publication/`, `operations/`, `engine_adapter/` and `semantic_services/`; choose crates only when dependency and ownership boundaries justify them. Decompose workbench route and supervisor responsibilities before adding unrelated behavior. New implementation files remain below 500 lines.

### 4.1 Durable records and contracts

| Record | Minimum binding |
|---|---|
| Project | Stewardship scope, principals/instruments, policies, budget, data classification and retention. |
| Host | Instrument key, admitted roles, capabilities, platform/version, capacity, heartbeat and revocation epoch. |
| Workload | Project, runtime, immutable artifact digest, ports, health checks, secret references, volumes and resource limits. |
| DomainRoute | Verified authority, hostname/path, project/workload or namespace mount, TLS policy, access policy and revision. |
| NamespaceMount | Canonical base IRI, format routes, selected release, corpus dependencies and publication scope. |
| Job | Exact input/version digests, stage, checkpoint, lease/fencing generation, resource reservation and output receipt. |
| Release | Source/engine/model/schema versions, rights/provenance, immutable object inventory, validation and publication authority. |
| Backup | Consistency checkpoint, encrypted object inventory, key references, retention and verified restore result. |

Control APIs are versioned, idempotent and authenticated. Pin an API namespace under S00/D02 rather than inventing aliases independently. All transports and UI forms call the same authorization and lifecycle services. Secrets are references to per-project/per-host custody, never values in release manifests or application logs.

## 5. Hosts, routing and socially defined networks

Start with a single authorized control writer and authenticated outbound host-agent connections. Persist desired and observed revisions separately. Jobs use at-least-once delivery with idempotent effects, leases, expiry and fencing; never infer exactly-once execution from a queue acknowledgement. A stale agent cannot publish over a newer release or continue a revoked grant.

On control-service loss, immutable public content can continue serving. Existing workloads continue only within their declared authorization freshness and resource leases. Sensitive new actions, configuration mutations and publication stop or remain pending. On reconnect, reconcile desired state and revocations before admitting new work. This initial profile is not highly available control consensus. A later replicated control profile needs quorum, fencing and partition qualification before advertising automatic failover.

Placement considers CPU, RAM, disk, architecture, GPU/VRAM, data location, consent, software versions, trust scope and cost. Move stateless services through health-checked replacement. Move stateful services only after a verified storage checkpoint, writer fencing and recovery procedure. Separate operational host replacement from human identity or domain ownership.

Domain routing resolves normalized authority and path to one project, with deterministic exact/wildcard/longest-prefix precedence, explicit reserved administration routes and unknown-host rejection. Validate trusted-proxy provenance, SNI/Host agreement where applicable, IPv6, internationalized names, path normalization and cross-project cookies/cache keys. A DNS record is not proof of authorization to read a project.

Use a maintained ingress adapter initially; Caddy is a candidate already represented in deployment generation, not a mandatory fleet dependency. Its documented automatic certificate provisioning/renewal can cover public HTTPS when domain and network prerequisites are met. [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https). Keep its administration interface private and audit generated configuration.

Socially Defined Networking is an authorization and disclosure system, not merely a VPN. Preserve the Qualia separation of natural persons, instrument identifiers, handles and services. Use explicit, directional, purpose-limited and nontransitive grants for discovery, contact, reading, writing, execution, relay and recovery. Group membership, a successful TLS handshake, payment or a DNS name is insufficient authority.

Reuse the pinned QualiaDB QPolicy/QResolve/QRoute/QSession and SocialWebNet/CSCP interfaces after source qualification. The [QSR proposal](../../../qualiaDB/docs/manuals/standards/qualia-decentralized-network-fabric/qualia-scoped-rendezvous.md) is proposed distributed indexing, not evidence of an implemented global discovery service. The initial light house can serve a signed, explicitly scoped directory; unknown coverage is never reported as global absence.

Integrate [socially defined protection](../../../qualiaDB/docs/manuals/standards/qualia-decentralized-network-fabric/socially-defined-protection.md): private relationships and protection status do not enter public discovery; guardianship is scoped; grant freshness is checked at queued delivery and migration. Sanctuary Keep remains on local hardware. VPS loopback alone does not make a cloud machine a person's local sanctuary; the VPS may retain authorized client-encrypted backups without reconstruction keys.

Qualify actual direct and relay routes across two externally reachable hosts, restricted NAT, IPv4/IPv6, disconnect/reconnect and revoked instruments. Private DNS requires an authenticated transport or established network context; ordinary DNS packets cannot carry browser session cookies. Direct-host, CDN, object-store, mesh and alternate artifact paths must enforce the same release classification.

## 6. Application and operational lifecycle

Each runtime adapter implements validate, build/import, reserve, deploy, health, stop, restart, inspect, update and rollback. Runtime-specific failure and data migration behavior is visible in the workbench. Pin supported versions in a tested compatibility matrix rather than using floating `latest` tags.

Node.js is first-class: support framework standalone servers, package lockfiles, separate build/runtime environments, static output, environment and secret injection, service ports, WebSocket/SSE, logs, scheduled jobs and graceful shutdown. Use a project-specific OS/process/container boundary; Node's own permission model does not protect against malicious code. [Node.js permissions](https://nodejs.org/api/permissions.html). Build scripts also require isolation and separate credentials.

Support Python as a pinned batch environment for existing ETL and conventional OCI apps through a generic adapter. QualiaDB-native, VibeScript and WASM/QApp adapters retain their respective capabilities and budgets. A zero-JavaScript administration choice must not impose a global CSP that breaks hosted Node applications or the WASM explorer. Per-application CSP and browser isolation headers are separate from admin policy.

Complete operations include OS firewall/SSH integration, least-privilege services, storage/inode quotas, bounded logs, scheduled tasks, TLS expiry, disk pressure, patch cadence, supply-chain provenance, health-driven restart, audit export and alerts. Do not let tenants gain the container runtime socket or host filesystem by selecting a runtime. Select and test a Linux image before release; additional distributions and ARM64 are separate qualification profiles.

Database adapters may cover PostgreSQL/MariaDB or project-supplied containers as demand requires; label supported versions, backup consistency, migration, credential rotation and recovery explicitly. Retain mail/Solid/Git requirements, but use maintained protocol components behind adapters where this reduces correctness risk. Never advertise STARTTLS, deliverability or Git compatibility from a simulated transcript.

Back up configuration, project state, namespaces, application databases/volumes, jobs/checkpoints, policy and journal positions together under a documented consistency model. Store encrypted backups off-host with separate recovery custody; test fresh-host restore and credential rotation. Immutable public artifacts can be reconstructed from verified replicas, but that does not replace backups of private data and control state.

## 7. Static CDN delivery, WASM and cost control

Compile, enrich and serialize once per version. Public requests should ordinarily retrieve already-built HTML, RDF, indexes, WASM modules and immutable `.q42` shards through a CDN. The VPS serves administration, changes, authenticated work and cache misses; per-request NLP, whole-corpus compilation and unnecessary server-side rendering are excluded from the public static path.

For `ns`, inventory every existing canonical URL, format suffix, `?format=` behavior, redirect and browser asset. Preserve compatible URLs through migration. Publish immutable digest-addressed objects first, validate their inventory, and atomically advance small mutable manifests last. Keep previous manifests and objects for rollback and clients holding older manifests. Build in a separate staging tree: existing catalogue generation deletes generated outputs and must never run against the active served directory.

Use an assets-first route for public files, an explicit not-found policy, and narrowly scoped dynamic routes. Cloudflare documents that asset matches can bypass Worker execution, while Worker-first routing changes that behavior. Verify the generated deployment rather than assuming the framework does it. [Worker/asset routing](https://developers.cloudflare.com/workers/static-assets/routing/worker-script/). Match HTML/trailing-slash behavior to RDF suffix routes; a missing RDF file must not receive an HTML application shell with status 200. [HTML handling](https://developers.cloudflare.com/workers/static-assets/routing/advanced/html-handling/).

Public representations need correct MIME, length, validators, cache directives and CORS. Prefer explicit representation URLs when provider cache keys do not safely distinguish `Accept`. Restrict mutable alias TTLs; long immutable TTLs apply only to content-addressed releases. Keep private responses, signed access URLs and authenticated query results out of shared public caches. Prevent direct object URLs from bypassing publication policy.

Interactive asset delivery uses immutable HMC objects with verified header/index and payload ranges, plus bounded WASM loading and client rendering. Partition large worlds into qualified HMC units rather than requiring full-world downloads. Keep public and restricted assets in separate containers; per-entry catalogue filtering cannot protect bytes in a publicly downloadable package. Qualify actual network and CPU-memory streaming separately from GPU texture residency, and authenticate partial content before trusted use.

Large corpora require immutable shards plus a signed paged index; do not assume that requesting a small range makes a huge object cache-eligible. Validate provider object limits and range behavior for the chosen storage/CDN tier, with byte-stable compression and `Content-Length`. [Cloudflare range behavior](https://developers.cloudflare.com/cache/reference/range-requests/). Workers Static Assets is one delivery option with its own file/deployment limits, not unlimited bulk storage. [Static Assets billing and limits](https://developers.cloudflare.com/workers/static-assets/billing-and-limitations/).

Browser WASM fetches an authenticated release manifest and only admitted index/volume ranges; verifies hashes, format and engine compatibility; queries in a worker; and caches within a user-visible quota. Support cancellation, eviction, low-memory devices, stale manifest recovery and offline access. Large joins and expensive models remain bounded opt-in server jobs when the client cannot admit them. Preserve a simple HTML/RDF path when WASM or persistent browser storage is unavailable. Client download, battery and memory are costs too.

Track the cost model by service and project:

`total = host + storage + build/NLP compute + CDN/Worker operations + origin egress + retrieval + backup + logs`

Use actual account rates and measured bytes; the supplied traffic figures do not determine this total. Reserve budgets before compute or transfer, reconcile measured work, and distinguish enforceable local caps from provider billing behavior. Cached public content cannot enforce a payment demand after copying. Free personal/humanitarian access uses bounded reserved capacity, not an unlimited bypass of host budget checks. When capacity is exhausted, provide explicit retry, offload or unavailable outcomes.

Initial performance proposals for qualification, not achieved guarantees: zero namespace-rendering Worker invocations for successful explicit static representation requests; no unexplained 4xx on the frozen legitimate-path fixture; at least 95% cache hits on an eligible warmed public fixture; no origin fetch on its repeated warm run. Measure organic traffic separately before setting an operational hit-rate target. Report cost per successful retrieval and per verified rebuild, plus p95/p99 latency, bytes, restart loss and completion time on named hardware.

## 8. Delivery sequence and complete-product gate

| Milestone | Useful outcome | Required evidence |
|---|---|---|
| M0 — Reconciled baseline | Current requirements, source pins, traffic diagnosis, compatibility matrix and concrete defect reproductions. | VPS-01 and VPS-02 tracker gates; no old completion claim accepted by default. |
| M1 — Operable VPS | Secure install; projects/domains; Qualia and Node workloads; volumes; logs; backup/restore; safe updates. | VPS-03–06 plus the single-host operations slice of VPS-13. |
| M2 — Operable fleet | Second host, role placement, scoped routes, revocation, drain/recovery, durable jobs and budgets. | VPS-07–08 plus the fleet operations slice of VPS-13. |
| M3 — Semantic light houses | Large `.q42` builds, versioned NLP/CML renewal, review, namespace/commons profiles, static CDN and WASM consumers. | VPS-09–12 and relevant retained S04–S10 gates. |
| M4 — Complete platform services | Qualified mail, storage, Solid/Git, economics, companion, collaboration, distributed workflows and interactive worlds. | VPS-14, WORLD-01–05 and retained S10–S15; each advertised adapter and world profile independently qualified. |
| M5 — Whole VPS product | Clean install through migration and fresh-host recovery across all supported profiles. | VPS-15, complete traceability and S16 full-scope audit. |

CDN diagnosis/static delivery design starts in M0, and bounded ingest/ABI prototypes can proceed alongside M1. A single-host durable build worker can precede fleet scheduling. Early public releases cannot bypass authorization, rights or compatibility gates. Full product completion must not be declared at M1 or M3.

No credible delivery date or hardware budget exists until corpus inventory, traffic intervals, tested runtime scope and baseline throughput are known. Estimate each bounded implementation packet after M0, reserve verification/repair effort, and re-estimate after M1 and the first representative large rebuild. Open choices are the first supported Linux image, deployment inventory, target corpus/languages, recovery objectives and monthly budget; discovery can proceed without inventing those values.

## 9. Immutable engineering and human-centric rules

Preserve the 48-byte NQuin ABI, FNV-1a `q_hash()` and 60-bit lexicon tokens; do not use these compact identifiers as cryptographic artifact commitments. Pin canonical readers/writers and version negotiation. Hash collisions require detection and an explicit failure/disambiguation path, not silently merged terms.

Hot DNS, range/index lookups, policy checks and metering gates remain `HotZeroHeap` with measured zero allocation. Tenant reasoning remains within 42 MiB `SlgArena` bounds and non-recursive evaluation. Cold construction uses explicit caller-owned budgets, default 256 MiB, with separate disk, process-residency, concurrency and device limits. External conventional runtimes are independently limited; they are not described as zero-heap Qualia kernels.

Use bounded `tempfile::TempDir` for scratch with RAII cleanup. Durable job checkpoints are explicitly retained, budgeted product state under an owned job directory, not leaked temporary files. Publication promotes only validated artifacts.

Natural persons, kinship, human relations and living ecological entities use `rdfs:Class` with SHACL/ShEx and never subclass `owl:Thing`. Preserve incompatible upstream bytes as provenance; quarantine and record transformations rather than rewriting source history. Natural persons are not identity assets; instruments are not peers. Maintain Human Agency, Guardianship & Capacity Semantics, Cooperative Quorum Stewardship, Sanctuary Keep and Relationship-Scoped Mail throughout the implementation.

Retain the required multi-chain/multi-exchange interfaces and energy-cheap zero-PoW, post-quantum native ledger programme. `.q42j` remains canonical journal truth. Conformance, finality, energy and payment claims require independent evidence; they are not inferred from an algorithm name or local receipt structure.
