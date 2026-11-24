# VPS requirement and acceptance ledger

**Initial status:** Every row is **planned**, with no passing implementation receipt attached.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. How to use the ledger

The source column names the normative section in the [retained specification plan](WEBIZEN-HOST-FULL-SPEC-SWARM-PLAN.md), [VPS renewal](VPS-PRODUCT-RENEWAL-2026-11-12.md), [semantic plan](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md) or [HMC plan](HMC-INTERACTIVE-WORLDS-2026-11-12.md). Read its detailed clauses with this row. A row groups related acceptance obligations; it does not replace them with the short description. Expand provider, rail, factor, transport and device lists into child evidence rows before claiming completion of the parent.

The primary implementation owner is the numbered [IP package](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md); its owner integrates canonical upstream capabilities rather than recreating them. Add status, concrete source anchor, test IDs and receipt paths when implementing. Changes from planned → implemented → verified require the evidence in [the acceptance contract](VPS-ACCEPTANCE-2026-11-15.md). Required external checks remain open when unavailable. No row may be silently dropped because an older plan called it complete or a source file is absent.

## 2. Retained requirements

| ID | Source | Required result | Primary package | Acceptance discriminator |
|---|---|---|---|---|
| R00-01 | S00 | Source/dependency/features/toolchain baseline including dirty state | IP-01 | Repeatable fixture build from recorded sources, existing failures retained. |
| R00-02 | S00 | Every normative source clause assigned an owner and gate | IP-01/16 | Reconcile this ledger with original specification paragraphs; no uncovered clause at release. |
| R00-03 | S00/S16 | Current CI and decision register | IP-01/16 | Actual native/selected WASM checks, nonzero tests, D01–D10 resolutions. |
| R01-01 | S01 | Mandatory route/action/project authorization | IP-01 | Omitted/false/duplicated caller guard cannot bypass direct or delegated routes. |
| R01-02 | S01 | One-time bootstrap and safe recovery | IP-01 | Setup race/replay/remote attempt denied; legitimate setup/recovery succeeds. |
| R01-03 | S01 | Random protected credentials, rotation, expiry and replay control | IP-01 | Old sessions fail after migration/restart; no missing-verifier success. |
| R01-04 | S01 | Request/parser bounds and route-specific origin/response policy | IP-01 | Ambiguous/oversized/slow requests fail within limits; private data no-store. |
| R02-01 | S02 | Canonical NQuin, Q42/Q42J/HMC, typed values, lexicon and payload catalogue | IP-01/07 | Independent writer/reader fixtures, collision/tag cases and version refusal. |
| R02-02 | S02 | Qualified cryptographic primitives and canonical adapters | IP-01/13 | Independent known-answer and wire checks; names are not proof. |
| R02-03 | S02 | Minimal reproducible Linux/native/browser dependency profiles | IP-01/08 | Effective lock/patch closure; ordinary VPS does not depend on a GPU by assumption. |
| R03-01 | S03 | Native principal/device pairing, attenuation and revocation | IP-02 | Wrong principal/device/audience and revoked grants denied. |
| R03-02 | S03 | TOTP/HOTP, passkeys and second-device factors; fresh step-up | IP-02 | Independent vectors, RP/origin/nonce/replay and 300-second operation policy checks. |
| R03-03 | S03 | Single-use recovery and quorum/device-loss recovery | IP-02 | Reuse and insufficient quorum fail; legitimate recovery preserves governance. |
| R03-04 | S03 | Solid-OIDC with WebID/issuer/proof and MFA validation | IP-02 | Independent protocol client and rejection matrix. |
| R03-05 | S03 | Outbound OAuth2 PKCE resource connectors separated from login | IP-02 | Resource token cannot mint host principal; scope/revoke/refresh audited. |
| R04-01 | S04 | Git/HTTP/archive/upload acquisition with bounded external imports | IP-05 | Redirect/address/archive/decompression abuse denied and source revision retained. |
| R04-02 | S04 | Required RDF syntaxes and complete semantic fidelity | IP-05 | Typed/language literals, blank nodes, collections and named graphs survive independent queries. |
| R04-03 | S04 | Bounded canonical out-of-core compilation and SHACL uplift | IP-05 | Real source larger than RAM, actual canonical blocks/indexes, explicit quarantine counts. |
| R04-04 | S04 | Durable jobs, incremental sync, cancel/resume and atomic release | IP-05 | Crash/disk-full/cancel preserve old release; incremental matches clean build semantics. |
| R05-01 | S05 | Domains/mounts with ownership and tenant isolation | IP-03/09 | Three domains and overlapping prefixes; unknown hosts and cross-project paths denied. |
| R05-02 | S05 | Complete indexed term retrieval and representations | IP-08/09 | Terms beyond block zero, high-degree results, fragments and non-default mounts correct. |
| R05-03 | S05 | Full IPv6 DNS and advertised DoH/DoT/DoQ/QDP contracts | IP-03/04 | Independent clients; private DNS requires authenticated context. |
| R06-01 | S06 | Rights/taint/monotonic classification on all publication paths | IP-07 | Late restricted record and unknown licence block public promotion. |
| R06-02 | S06 | Bounded asset ingest, digest/CAS and immutable inventory | IP-07 | Real large binary integrity, admission limits and failed-promotion recovery. |
| R06-03 | S06 | Complete GET/HEAD/conditional/range handling | IP-07/08 | Independent full transfer, 206/416, validator and corruption checks. |
| R06-04 | S06 | CID/torrent/WebSeed semantics and alternate-route enforcement | IP-08 | Standard clients verify bytes; alternate URLs cannot expose private objects. |
| R07-01 | S07 | Static immutable and mutable representations through CDN | IP-08 | Warm eligible corpus works with origin stopped; no required rendering Worker. |
| R07-02 | S07 | R2/B2/Hetzner/Bunny/GCS/S3-Glacier/Wasabi adapters | IP-08 | Separate capability, retry, integrity, archive, cost and live interoperability receipt per provider. |
| R07-03 | S07 | Q-CDN/mirrors/OPFS/WebRTC and asymmetric publisher verification | IP-08/14 | Valid/invalid mirror and offline clients; no HMAC masquerading as public-key verification. |
| R07-04 | S07 | Placement, migration, retention and bounded origin costs | IP-08/11 | Measured hot/warm/archive behavior, configured staging target and provider/local cap distinction. |
| R08-01 | S08 | Scoped discovery, social connection, direct/relay QDNF and revocation | IP-04 | Real two-host IPv4/IPv6/NAT tests, private administration and alternate-route denial. |
| R08-02 | S08 | Advertised Linux enforcement and four policy modes | IP-04 | Kernel packet drops/counters and sticky purpose/compartment restrictions. |
| R08-03 | S08 | Consent, encrypted revocation, disclosure ledger and replication | IP-04/11 | Revoked/AI-disallowed egress fails; damaged replica recovers without forged history. |
| R08-04 | S08 | Guardianship/capacity, advocates, quorum recovery and safe disposition | IP-02/04 | Verified signatures, grace/recovery/corroboration; heartbeat loss alone never disposes state. |
| R08-05 | S08 | Sanctuary Keep local custody and independently held recovery shares | IP-02/11 | VPS cannot reconstruct protected backups; local custody boundary demonstrated. |
| R08-06 | S08 | Verification provenance on every automated host action | All | UnverifiedClaim/DeterministicCheck/CryptographicProof/HumanAttested accurately attached. |
| R09-01 | S09 | Five canonical meters, units and quality per operation/project | IP-11 | Concurrent traffic reconciliation; unknown never becomes measured zero. |
| R09-02 | S09 | Privacy-aware durable analytics, logs and forecasts | IP-11 | Dedup/window/edge-origin-P2P reconciliation; term-use inference limits and bounded cardinality. |
| R10-01 | S10 | All licence/obligation classes and durable effect lifecycle | IP-13 | Reservation/finalize/cancel/reverse/non-cash discharge and repeated-message safety. |
| R10-02 | S10 | Bounds, qualifying zero royalty and irreversible 10x sunset | IP-13 | S+W+H<=T property/concurrency/crash tests and restart-persistent transition. |
| R10-03 | S10 | Contribution/ancestor/PPP/COP-C1 fair value and semantic-token classes | IP-13 | Cycles rejected; valuation provenance/rounding/caps; declared versus verified inputs. |
| R10-04 | S10 | All named rails, multiple exchanges, offline/privacy transport | IP-13 | Independent acknowledgements/finality/refund receipts; actual Nym when advertised. |
| R10-05 | S10 | Native post-quantum zero-PoW ledger with canonical journals | IP-13 | Explicit fault/finality model, quorum/partition/rejoin and independent crypto/energy evidence. |
| R11-01 | S11 | HMC semantic instruments, HCF/RDF/visual/logic, RPL/Open Badges | IP-12C | Actual execution and verifiable awards/receipts; wrong dependency refused. |
| R11-02 | S11 | Versioned authenticated MCP and work-graph discovery | IP-12C/14C | Independent clients invoke actual tools; forbidden tool and false Present claims fail. |
| R11-03 | S11 | M64/Chora and WMS/WFS | IP-12D | Independent spatial clients and range/coordinate correctness. |
| R11-04 | S11 | P64/Q4K weights and native/WASM inference compatibility | IP-12D | Selected profiles consume correct bytes; no unsupported device claim. |
| R11-05 | S11 | Vibe/WASM/QApp/OCI/Solid isolation and 3D/UX workflows | IP-03/12E | Real runtime output, SDK acceptance, budget/capability refusal. |
| R11-06 | S11 | Compute offers/holds/result verification/release/refund | IP-12F/13 | Forged/unsupported results never release escrow. |
| R12-01 | S12 | Installable app with native-attached/remote/offline topology | IP-14A | Signed local discovery, pairing, handoff and all three mode journeys. |
| R12-02 | S12 | OPFS worker protocol, queued edits and restart/reconciliation | IP-14A | INIT_VAULT/OPEN_SUPERBLOCK/READ_BYTES/WRITE_BYTES/flush/close on real clients. |
| R12-03 | S12 | Android/iOS/desktop, update/offline/accessibility and fallback | IP-14A | Named physical-device/browser receipts; keyboard, reader and reduced-motion checks. |
| R12-04 | S12 | Connector workspace, audit and credential isolation | IP-02/14A | Scoped grant/revoke useful UI; secrets absent from DOM/storage/URLs. |
| R13-01 | S13 | Vault-optional projects with roles and delayed journal mirroring | IP-14B | Real bootstrap/persistence without losing principal/authority requirements. |
| R13-02 | S13 | Complete retained COP ledger/view inventory | IP-14B | Child row per ledger; actual create/read/update-or-append and persistence. |
| R13-03 | S13 | Signed RelayEnvelope communication and fragment discussions | IP-14B | Verified supervising-human/instrument/model attribution and disclosure rules. |
| R13-04 | S13 | Direct/WebRTC/durable relay and safe offline merge | IP-14B | Reordered/duplicated/forged operations, role changes and revocation tested. |
| R14-01 | S14 | Git transports, SHA profiles, packs and atomic references | IP-14C | Stock clone/fetch/push, branches/tags/merges/deltas/large blobs and git fsck. |
| R14-02 | S14 | DagStore/semantic diffs/history and accepted-push indexing | IP-14C | Bidirectional round trip and TTL/N3/JSON-LD/HCF/Rust source fixtures. |
| R14-03 | S14 | Path capabilities/locks/sparse views with metadata confidentiality | IP-14C | No alternate-history leak; projection/signature limitations explicit. |
| R14-04 | S14 | Portable COP refs, attestations, disputes and relocation | IP-14C | Another hostname preserves provenance, attribution and single economic effect. |
| R15-01 | S15 | Durable capability-routed continuation and stage ownership | IP-15 | AwaitingCapability restart, lease expiry, migration/cancel/resume and bounded fetch. |
| R15-02 | S15 | Personal/collaborative/paid modes and hold semantics | IP-15/13 | Correct no-payment/contribution/escrow behavior and idempotent settlement. |
| R15-03 | S15 | Signed dependencies, stage validation and F0/F1/F2 behavior | IP-15 | Wrong input/model/consent/version and forged completion fail; F0 remains available. |
| R15-04 | S15 | Heterogeneous species digital-twin walkthrough | IP-15 | Constrained client/CPU host/GPU provider; loss/resume, HMC publication and attribution. |
| R16-01 | S16 | Reproducible installation, upgrade and standalone/paired modes | IP-03/16 | Clean image install and persisted-data migration/rollback. |
| R16-02 | S16 | Encrypted off-host backup and fresh-host whole-service restore | IP-11/16 | Verified data/policy/routes/mail/jobs/accounting/world consistency and recovery custody. |
| R16-03 | S16 | Full capacity/fault/isolation and live interoperability | IP-16 | Disk/network/host/provider loss, real two-host and all advertised profiles. |
| R16-04 | S16 | Complete ledger closure and release/operator documentation | IP-16 | Every obligation has independent receipt or explicit accepted scope revision. |

## 3. VPS renewal and world additions

| ID | Source | Required result | Primary package | Acceptance discriminator |
|---|---|---|---|---|
| VPS-R01 | VPS §§3/6 | Useful installer/admin/service lifecycle with secrets, volumes and rollback | IP-03/11 | Steward operates a fresh VPS without source editing or hidden setup steps. |
| VPS-R02 | VPS §§3/6 | First-class Node/static/Python/OCI alongside QualiaDB | IP-03 | Real locked builds, ports/WebSocket/SSE, health/log/restart/update/persistence. |
| VPS-R03 | VPS §§4/5 | Multiple hosts, roles, desired-state reconciliation and fencing | IP-04 | Stale agent cannot publish/write; host replacement preserves service authority. |
| VPS-R04 | VPS §§3/6 | Files/SFTP, schedules, OS/firewall/SSH integration and quotas | IP-03/11 | Tenant containment, scheduled recovery, resource-limit and private-admin tests. |
| VPS-R05 | VPS §§3/6 | Relationship-Scoped Mail and actual delivery | IP-12A | SMTP acceptance/retry/bounce and mailbox/JMAP clients; restore verified. |
| VPS-R06 | VPS §§3/6 | Persistent database/service adapters | IP-12B/11 | Credential separation, versioned migrations, quota and consistent restore. |
| VPS-R07 | VPS §2 | Diagnose reported `ns` traffic before sizing or claims | IP-08/11 | Known interval/definitions and bounded route/internal-miss/final-status attribution. |
| VPS-R08 | VPS §§7/8 | Economic static delivery and complete M0–M5 progression | IP-08/16 | Measured successful delivery/build cost; M1/M3 do not imply M5 completion. |
| SEM-01 | Semantic §§1–9 | Large multi-corpus processing with accurate rights/provenance | IP-05 | Source inventory, stress tiers, native/browser query fidelity and resumable rebuild. |
| SEM-02 | Semantic plan | Reprocess old NLP using pinned model/language/task profiles | IP-06 | Held-out old/new evaluation, cost/resource evidence and full rebuild continuation. |
| SEM-03 | Semantic plan | Canonical CML mappings, source spans, review and attestation | IP-06 | Legacy vocabulary conversion explicit; no automatic exact-match/policy activation. |
| SEM-04 | Semantic plan | Namespace and permissive commons light house roles | IP-09 | Both installable profiles, scoped coverage, authorized mirrors and withdrawal limits. |
| WORLD-01 | HMC §6 | Compatible production/render/semantic source closure | IP-01/07/10 | Exact revisions/patches/features and independent scene/HMC fixtures. |
| WORLD-02 | HMC §§1/3/6 | Asset masters and runtime assets stored in HMC | IP-07 | Author/import/reopen/preview/publish/rollback; native payload fidelity and complete dependencies. |
| WORLD-03 | HMC §§4/6 | Bounded authenticated CDN/native/browser streaming | IP-08 | Actual range/proof/admission/device/memory/cost results, malformed/stale cases. |
| WORLD-04 | HMC §§5/6 | Authorized shared sessions and fleet recovery | IP-04/10 | Two-client interaction, revocation/reconnect, checkpoint/fencing and host loss. |
| WORLD-05 | HMC §6 | Playable representative world | IP-10/16 | Exploration/collision/animation/environment/interaction, visual acceptance and fresh-host restore. |

## 4. Non-negotiable cross-cutting constraints

Every package preserves Human Agency, Personal & Family Stewardship, Guardianship & Capacity Semantics and the SHACL-first Non-Thing rule. Natural persons are not identity assets; instruments are not peers. Living ecological entities and human relations remain `rdfs:Class` with SHACL/ShEx rather than inheriting `owl:Thing`.

Preserve 48-byte NQuin, canonical q_hash/60-bit token rules, 42 MiB reasoning cells, measured zero-heap hot paths, explicit caller-owned cold budgets (default 256 MiB), non-recursive evaluation, bounded concurrency/scratch and RAII cleanup. Conventional app process budgets are separate from engine allocation claims. New implementation modules remain focused and below 500 lines under repository rules.

Cryptographic integrity does not establish meaning, rights, publisher authority or current disclosure permission. Revocation cannot recall already public plaintext. Costs, device capability, physical network behavior, scientific accuracy and linguistic quality require independent evidence appropriate to the claim.
