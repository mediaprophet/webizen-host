# Webizen Host Full Specification Implementation Swarm Plan

> **Product renewal — 2026-11-12:** The [complete VPS plan](VPS-PRODUCT-RENEWAL-2026-11-12.md), [semantic pipeline](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md) and [delivery tracker](VPS-RENEWAL-DELIVERY-TRACKER-2026-11-12.md) extend this programme. Retain S00–S16 requirements, but use the renewal's delivery sequence so installation, Node.js/Qualia hosting, operations and restore become useful early. Multi-host lifecycle, refreshed NLP/CML, large out-of-core ontology processing and CDN/WASM delivery are explicit product requirements. Baseline observations, provider/model guidance and costs below are dated historical inputs, not current qualification or estimates.

**Status:** Proposed execution plan; implementation has not started under this plan.  
**Date:** 2026-10-28, Australia/Sydney.  
**Goal:** Fully implement the capabilities in [Webizen Host.md](../../docs/Webizen%20Host.md), through independently verified production integrations across Webizen Host, QualiaDB, and the Qualia App Framework.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Scope and completion contract

This programme covers the entire target document, including its out-of-order sections 13–19 and all twelve original roadmap phases. The earlier WP-01–WP-31 plans remain useful historical inputs; their completion statements do not establish completion of this programme. Use the new S00–S16 identifiers to avoid confusing new work with those historical claims.

The outcome includes a secure hosting control plane, canonical ontology compilation, multiple domain namespaces, governed assets and distribution, resource accounting and settlement, Socially Defined Networking and human-safety controls, platform services, an installable companion app, collaborative projects, a Git-compatible semantic forge, and heterogeneous distributed workflows. Preserve existing mail, DNS, TLS, Solid, QApp, Vibe, backup and installer capabilities while making their advertised behaviour independently verifiable.

“Fully implemented” means every normative requirement has a production caller, a supported configuration, an observable result, negative-path tests, and an independent acceptance receipt. A passing unit test, generated UI, library export, mock exchange, local verifier boolean, or written plan is insufficient. Optional deployment modes may remain disabled by default; their implementation and advertised support still require verification. An unresolved or externally blocked requirement remains open. Any negotiated reduction in scope must be recorded as a specification change, never counted silently as completion.

The plan defines execution; it does not itself provision cloud resources, move funds, deploy a host, or launch a continuing implementation goal.

### Baseline and evidence status

The inspected host commit is `3302296bf36de92d12ceb02b50bddeead2cef2c4`; the inspected QualiaDB commit is `3c0f3938d6d18dc7fc23447136716af65281b55a`. The target document was an existing untracked user file; preserve it. Its SHA-256 is `465de2ebcfffce86d9ec0f32b859069f646b8cfa9715209e10a66080725f3a42`. S00 records the exact sibling repository revisions and dirty-file digests before implementation.

This planning pass inspected source and delegated three bounded, read-only reviews. It did not run a fresh workspace test suite, Linux deployment, browser interoperability suite, or live provider trial. Initial source findings include:

| Evidence | Implication for execution |
|---|---|
| Host `Cargo.toml` links `vibe` but does not declare canonical core/client/peer dependencies. | Build and verify an explicit engine integration seam. Do not maintain a second engine implementation. |
| `http_daemon.rs` checks authentication only when `x-webizen-require-auth: 1` is supplied; `auth_and_session.rs` derives a session secret from public installation information. | S01 is an immediate exposure blocker, including rotation of existing predictable keys and invalidation of existing sessions. |
| `qualiaDB/crates/qualia-core-db/src/q42/q42_volume.rs` defines `HEADER_SIZE = 256`, `SUPERBLOCK_SIZE = 40_960`, and a 48-byte Quin. | The target's proposed 64-byte volume header and later 64 KB SuperBlock descriptions conflict with current code. Pin the actual canonical ABI and prove interoperability. |
| Canonical `FLAG_PAYLOAD_CATALOGUE` is documented as reserved/stub at the inspected boundary. | Catalogue persistence may require an upstream engine change and compatible readers, not just host wiring. |
| Host `zlib_deflate.rs` already contains a dynamic-Huffman decoder. | Test against independent zlib/Git fixtures before allocating a rewrite based on the target's older assertion. |
| QualiaDB's Linux eBPF filter includes record-only rule changes and a pass-all loader; MCP currently exposes a stdio listener. | Kernel enforcement and authenticated network MCP require implementation and live integration evidence. |
| Host Q-CDN root signing uses a public DID as its HMAC key; backup handlers retain all recovery shares together; mail submission can mark a failed attempt sent. | Require asymmetric root verification, separated recovery custody and acknowledgement-based mail queue transitions. |
| Named post-quantum signatures, ILP dispatch and Nym options do not themselves establish standards conformance, payment confirmation or mixnet transport. | Require external vectors, actual transport evidence and independently verifiable settlement receipts. |

### Non-negotiable engineering rules

Follow each repository's `AGENTS.md` and applicable nested instructions. Use Human-Centric, Personal & Family Stewardship, Human Agency, Guardianship & Capacity Semantics, Cooperative Quorum Stewardship, Sanctuary Keep, and Relationship-Scoped Mail terminology. Preserve the invariant: **Natural persons are not identity assets; instruments are not peers.**

Natural persons, kinship, human relations, and living ecological entities use `rdfs:Class` with SHACL/ShEx and never inherit from `owl:Thing`. Do not use a destructive rewrite that discards original provenance: quarantine incompatible input and produce traceable uplift results.

Hot DNS, indexed lookups, policy kernels and metering gates use caller-supplied buffers with measured zero heap allocation. Cold ingest and packaging use explicit caller-owned budgets, default 256 MiB, and fail before exhaustion. Isolate tenant reasoning in 42 MiB `SlgArena` cells with bounded, non-recursive evaluation. Preserve the canonical 48-byte `NQuin`, `q_hash()` and 60-bit lexicon token contracts. New capabilities use directory-backed modules, `mod.rs` routing and implementation files below 500 lines. Scratch resources use bounded `tempfile::TempDir` with cleanup on success, cancellation, failure and unwind.

## 2. Agent roster and model routing

Use a persistent coordinator and short-lived specialist assignments. These are roles, not seventeen permanently running agents. The current session supports **four concurrent agents total: one coordinator and at most three workers**. One normal wave uses two implementers and one independent verifier; a security-critical wave uses one implementer, one specialist reviewer and one verifier. Reuse slots across stages.

The proposed model tiers follow current [OpenAI model guidance](https://developers.openai.com/api/docs/models): Luna for focused low-cost work, Sol for the main engineering workload, Astra for difficult reasoning, and Terra for visual/UI work. Role assignments and escalation thresholds below are engineering recommendations, not benchmark guarantees.

| Role | Default model and reasoning | Owns | Must escalate or hand off |
|---|---|---|---|
| `coordinator` | `gpt-6.1-sol`, high | Dependency graph, task packets, ownership leases, integration, stage evidence and cost tracking | Contradictory contracts, unresolved security or consensus design to Astra |
| `requirements_curator` | `gpt-6-luna`, medium | Source anchors, traceability, inventories, fixture manifests, documented evidence | Interpretation of security, rights, ABI or accounting semantics to Sol/Astra |
| `engine_integrator` | `gpt-6.1-sol`, high | Canonical engine adapters, feature selection, parsers, indexes and byte-format integration | ABI changes, ambiguous encoding, allocation regressions to Astra review |
| `security_architect` | `gpt-6-astra`, high; xhigh for unresolved designs | Threat models, authentication, capability attenuation, IFC, cryptography boundaries and recovery protocols | Human policy decisions recorded as decision requests; implementation delegated to Sol |
| `host_protocol_engineer` | `gpt-6.1-sol`, high | HTTP/DNS/TLS/mail/Git transport, durable job workers, namespace routing | Standard/protocol conflict or repeated interoperability failure to Astra |
| `distribution_engineer` | `gpt-6.1-sol`, high | CAS, storage adapters, static publication, CDN and P2P | Access-policy/cache contradictions to security architect |
| `accounting_engineer` | `gpt-6.1-sol`, high | Typed meters, journals, obligations, settlement and attribution | Financial invariants, ownership transfer and consensus to Astra |
| `experience_engineer` | `gpt-6.1-terra`, high | Admin forms, PWA screens, accessibility and browser validation | Auth, cryptographic custody, device pairing and backend policy to Sol/security architect |
| `workflow_engineer` | `gpt-6.1-sol`, high | Project sync, semantic forge, continuation scheduling and receipts | Distributed consistency and result-verification design to Astra |
| `verification_engineer` | `gpt-6.1-sol`, high | Independent clients, failure injection, performance and cross-repository verification | Security/ledger release findings to Astra; routine evidence formatting to Luna |
| `release_engineer` | `gpt-6.1-sol`, medium/high | Linux packaging, CI, migration, operational probes, restore and release receipts | Architecture changes back to owner; deployment blockers remain explicit |

Agent identity and model choice are separate. An independent reviewer must use a separate context and inspect the requirement and implementation directly, even when using the same model as the implementer. Use Astra for review of authentication, key handling, public publication, human-safety transitions, accounting and distributed execution before their release gates pass.

For mixed-model assignments in this app, start a fresh agent context with the explicit model and supported reasoning level, and provide a bounded task packet. Full-history child agents inherit the parent's model; do not claim a cheaper assignment while actually running the inherited model. Reconfirm available models at execution time. If a harness cannot select different models, retain the role structure and report that cost routing is unavailable. [OpenAI's multi-agent guidance](https://developers.openai.com/api/docs/guides/agents-api/multi-agent) likewise recommends independent tasks with clear outputs and coordination of shared edits.

### Cost controls

Use Sol for most implementation. Use Luna only where a mechanical output can be checked cheaply; it must not decide access control, invent parsers, implement cryptographic primitives, or approve its own work. Terra handles presentation and browser interaction, with security logic owned separately. Reserve Astra for initial design decisions, difficult failures and high-risk reviews. Avoid blanket maximum reasoning.

At the documentation snapshot, standard short-context API prices per million input/output tokens are Luna **$0.10/$0.50**, Terra **$1/$5**, Sol **$2/$10**, and Astra **$10/$50**. These are API reference prices, not a quote for this Codex subscription or its current service tier. Caching, context length, tools and processing tier change actual cost. Refresh the [official pricing table](https://developers.openai.com/api/docs/pricing) before budgeting execution.

For illustration only, 10 million input plus 2 million output tokens split 20% Luna, 15% Terra, 55% Sol and 10% Astra would cost approximately **$45.40** at those rates, versus **$200** using Astra throughout. This is a routing illustration, not an estimate that the project fits in that token volume. Retry volume and reviewer effort can dominate savings.

Record input/output/cached tokens, elapsed time, test cost, model and acceptance result per packet when available. Mark unavailable usage as unknown. Track **cost per accepted requirement**, not cost per agent response. Set a stage budget before execution; reserve review and repair capacity rather than spending it all on first-pass generation. After two unsuccessful attempts on the same defect, stop repeating the prompt: obtain a minimal reproducer, escalate once, and revise the task boundary. Re-estimate the remaining programme after S02, S07 and S12 using actual accepted-packet throughput. No credible completion date or total dollar estimate exists before that baseline.

## 3. Swarm operating protocol

The coordinator owns workspace manifests, lockfiles, public interfaces, route registration and the requirement ledger. Workers receive exclusive, time-bounded ownership of named directories; tests in another owner's directory require a handoff. Shared filesystem access is not permission to edit another agent's files. Use isolated worktrees where integration risk warrants them, with `codex/` branch names; record matching sibling repository revisions and dependency paths so a worktree does not silently compile against an unrelated checkout.

Every packet contains:

```text
Packet ID / stage / requirement IDs:
Role / model / reasoning / review role:
Pinned repository commits and known working-tree changes:
Exact source paragraphs and approved decision records:
Read scope / exclusive write scope / protected files:
Prerequisite contracts and accepted artifact hashes:
Required observable behaviour and failure behaviour:
Memory, disk, concurrency, network and execution budgets:
Independent acceptance commands and fixtures:
Expected evidence files and handoff interface:
Stop/escalation conditions and rollback procedure:
```

Packets should deliver one independently testable vertical slice, usually a small set of focused modules. Start with a short discovery packet when the interface is uncertain. Do not fork the entire conversation or assign an agent an unbounded instruction to “finish the crate.” Split interface changes from consumers so consumers start only after a contract is accepted.

The implementer returns changed paths, requirement coverage, exact commands and results, limitations, artifact hashes and migration impact. The verifier independently reruns the relevant gate against the integrated revisions. The coordinator accepts, requests repair, or records a blocker. Only accepted packets unlock dependent work. Review feedback returns to the original owner; avoid multiple agents racing to fix the same file.

Use requirement states `unverified`, `ready`, `active`, `implemented`, `verified`, and `blocked-external`. `implemented` never implies `verified`. Store receipts under a versioned programme evidence directory with commit IDs, tool versions, target platform, fixture hashes, stdout/stderr digests and reviewer identity. Tests must use independent oracles where possible; a host writer and host reader sharing the same defect cannot certify one another.

## 4. Architecture decisions required before dependent work

| Decision | Required resolution and evidence | Owner / blocking stage |
|---|---|---|
| D01 Canonical data formats | Pin engine revision; reconcile 256-byte header, 40,960-byte blocks, compression, lexicon, postings, payload catalogue and bundle alignment against actual readers. Never blindly implement the target's stale sizes. | Engine + Astra; S02/S04 |
| D02 API and naming | Reconcile `/api/v1/*` with `/_webizen/v1/*`; select one canonical API and explicit compatibility routes with identical guards. Resolve stale `qualia-webizen-host` paths to actual crates. | Coordinator + protocols; S01 |
| D03 Public distribution versus access enforcement | Public immutable bytes cannot enforce per-request commercial tolls or later recall plaintext copies. Separate intentionally public releases from gated delivery, encrypted private content and protected origin routes. Account for alternate IPFS/WebSeed URLs. | Security + economics; S06/S07 |
| D04 Authentication and browser custody | Reconcile Zero-JS admin pages with WebAuthn JavaScript requirements through a narrowly scoped ceremony page or companion flow. Define trust in Solid issuers, DPoP token types, capability revocation, MFA independence and safe key custody. | Security; S03/S12 |
| D05 Bounded scale and index guarantees | “Unlimited domains,” one–two block reads, sub-10 KiB indexes and fixed latency are workload targets, not universal guarantees. Define configured limits, pagination, high-degree subject handling and measured p95/p99 budgets. URI fragments do not reach an HTTP server: define vocabulary-document and explicit term routes. | Engine + protocols; S05 |
| D06 Observation and assurance | CDN ranges show bytes/blocks delivered, not exact semantic terms a client examined. Distinguish measured, estimated and unknown observations; document sampling and unavailable provider logs. Watermarks are evidence with limitations, not automatic legal conclusions. | Analytics + security; S09 |
| D07 Git confidentiality | Standard Git trees commit to names and object IDs. Prove a design for path restriction without claiming filtered trees preserve original commit signatures; consider separate repositories or explicitly attested projections. | Workflow + Astra; S14 |
| D08 Distributed verification | Define verification per artifact class, bounded error/tolerance and attestations. Existing matrix/embedding checks do not prove arbitrary model outputs, meshes or scientific conclusions correct. | Workflow + Astra; S11/S15 |
| D09 Native ledger and settlement | Select and document BFT/DAG-CRDT roles, finality, fault model, quorum changes, post-quantum identity, replay defence and rail reconciliation. A transport signature alone is not consensus. | Accounting + Astra; S10 |
| D10 Provider capabilities and economics | Refresh actual account limits, cache-size eligibility, logging entitlements, region, retention, retrieval and operation charges. Define what can be capped locally and what requires a provider-side control. | Distribution + release; S07 |

Resolve technical ambiguities through source, standards and executable prototypes. Ask the user only for a product/policy choice that evidence cannot decide, while advancing independent work. Keep an infeasible requirement open until its intent is satisfied by an explicitly accepted resolution.

## 5. Staged delivery and acceptance gates

### S00 Evidence baseline and requirement decomposition

**Workers:** requirements curator, engine integrator and verification engineer; coordinator integrates. **Dependency:** none.

Inventory every normative paragraph and table row into a requirement ledger with source anchor, risk, owning repository, owner, prerequisite, acceptance test and status. Pin the host, QualiaDB and framework revisions; record dirty files without altering them. Run and retain fresh build/test baselines on supported targets, classify existing failures, discover actual exports and feature flags, and inventory live external prerequisites. Add an initial reproducible Rust CI baseline; the existing Pages deployment workflow is not a build/test gate. Record D01–D10 and minimal reproducer cases for confirmed defects. Build a route/method/security-zone inventory, including compatibility aliases and indirect handlers.

**Gate G00:** every source capability maps to an owner and gate; no historical “done” claim is accepted without current evidence; each high-risk ambiguity has an assigned decision owner. Produce baseline manifests and a prioritised packet backlog. The coverage map below is the starting inventory, not a substitute for paragraph-level decomposition.

### S01 Fail-closed host foundation and immediate security remediation

**Workers:** security architect, host protocol engineer, verification engineer. **Dependency:** G00.

Make route policy mandatory and deny unknown protected routes by default. Cover admin reads and writes, SPARQL query/update classification, Solid ACLs, Git writes, uploads, peer endpoints and all aliases. Establish explicit public, authenticated and hardware-loopback zones. Define a bounded first-install ownership/bootstrap ceremony that cannot remain anonymously reusable. Replace deterministic secrets and fixed production key material with OS randomness, protected storage, rotation and atomic persistence; invalidate insecure legacy sessions. Verify actual socket origin and trusted proxy configuration, never a caller-supplied loopback assertion. Add nonce consumption, expiry, replay defence, body/method/path/audience binding, CSRF, secure cookies, session revocation and least-privilege delegation. Wire policy checks into the listener, not only helper functions.

Refactor the daemon into route, auth, request-body and response modules. Bound headers, body sizes, upload concurrency, timeouts and slow-client behaviour. Add route-specific CSP/CORS with explicit authenticated origins and credential rules. Keep deployment private while later MFA and safety gates are incomplete.

**Gate G01:** independent socket tests reject unauthenticated mutations even when the opt-in header is absent, false or duplicated; forged/replayed/expired credentials and cross-tenant sessions fail; malformed input cannot bypass dispatch; legitimate steward flows work after restart and secret rotation. No private response is cacheable.

### S02 Canonical QualiaDB boundary and reproducible builds

**Workers:** engine integrator, host protocol engineer, verification engineer; Astra reviews D01. **Dependency:** G00; may run beside S01 with disjoint ownership.

Declare minimal production dependencies on actual core/client/peer capabilities. Inspect default GPU/CUDA/HE dependencies and use an explicit supported feature profile for an ordinary Linux VPS and separate browser/desktop targets. Replace duplicated data structures and cryptographic facsimiles with canonical implementations or thin adapters. Add missing capabilities upstream behind compatible interfaces, with engine tests and consumers in the same integration manifest. Include hash-collision handling and typed-value tag reconciliation without changing mandated hash contracts. Do not fork parser, codec, policy or ledger truth into the host.

**Gate G02:** pinned host and sibling builds succeed; canonical producer-to-host and host-producer-to-canonical reader fixtures preserve semantic values, flags and integrity. Desktop and WASM consumers independently read published fixtures. Corrupt/truncated/unsupported formats fail closed. External known-answer vectors verify every claimed cryptographic algorithm; a similarly named custom primitive does not qualify. ABI and zero-allocation tests cover the actual hot-path adapters.

### S03 Complete identity, MFA and resource connector separation

**Workers:** security architect, host protocol engineer, experience engineer; verification rotates into a slot. **Dependencies:** G01, G02.

Implement native `did:qi`/PersonPrincipal authentication and real mutual pairing, attenuated ZCAP grants and revocation. Add TOTP/HOTP enrolment and replay control; WebAuthn/passkey ceremonies with RP/origin validation and appropriate counter handling; registered second-device number-matching signatures; single-use recovery codes and quorum recovery with delay and audit. Enforce operation-bound fresh step-up within the specified 300-second policy window and distinguish public anonymous reads from authenticated private access.

Implement W3C Solid-OIDC interoperability using the actual protocol token and proof contracts, verified WebID/issuer binding and MFA policy. Corporate resource-provider credentials never mint a principal or host session. Build the separate outbound OAuth2 PKCE connector lifecycle, sealed credentials, scopes, refresh/revocation, egress admission and audit; connect its full UI in S12. Keep first-factor and second-factor independence explicit for a PWA on the same device.

**Gate G03:** native and Solid authentication interoperate with independent clients; TOTP/HOTP vectors, WebAuthn origin mismatch, nonce reuse, step-up replay, device loss, quorum and recovery-code reuse tests pass. Corporate login tokens fail while a scoped connector grant works only for an already authenticated principal. Recovery cannot silently bypass governance.

### S04 Bounded ontology compilation and durable ingestion jobs

**Workers:** engine integrator, host protocol engineer, verification engineer. **Dependencies:** G01, G02; public use also requires G03.

Implement Git, HTTP RDF, archive and streaming upload sources with pinned revisions, provenance, size/time limits, redirect/address validation, archive path containment and decompression limits. Support the target's Turtle, N3, N-Triples, N-Quads, TriG, RDF/XML/OWL and JSON-LD formats through canonical parsers. Bound external contexts/imports. Preserve language tags, datatypes, blank nodes, collections and named graphs. Perform SHACL-first uplift with explicit quarantine counts and diagnostics.

Write actual canonical compressed blocks, lexicons, indexes, payload catalogue and SHACL material to `.q42` and `.hmc`. Implement verify-before-rebuild reuse checks based on integrity and rights, durable job states/progress/cancellation, restart recovery, and incremental upstream sync. Publish successful artifacts atomically; failed compilation must not replace a working release. Expose equivalent API and Zero-JS form workflows.

**Gate G04:** compile a pinned full WebCivics/ns checkout and a licensed stress corpus exceeding 100 MB; independently verify all retained semantics and quarantined records, reload with core/desktop/WASM readers, and compare incremental versus clean rebuild results. Budget exhaustion, cancellation, network failure and crash leave bounded scratch and the prior release intact.

### S05 Multiple domain namespaces and complete indexed resolution

**Workers:** host protocol engineer, engine integrator, verification engineer. **Dependencies:** G02, G04.

Implement a durable namespace mount registry keyed by normalised authority and longest path prefix, with explicit wildcard precedence, canonical RDF base, artifact versions, provenance and commons linkage. Enforce domain ownership and tenant isolation. Dispatch terms across every relevant block using canonical postings/ranges/Bloom support and reconstruct all supported RDF representations. Implement fragment-aware vocabulary documents, direct term URLs, content negotiation and browser exploration. Preserve non-default mount prefixes.

Replace the fixed DNS capacity with a bounded configured storage/index design, retain full 128-bit AAAA data, and integrate dynamic authoritative records, recursive policy where enabled, DoH/DoT/DoQ and QDP discovery contracts. Register API and UI operations for mount creation, sync, release selection and removal with audit.

**Gate G05:** three domains and overlapping prefixes serve distinct corpora from one daemon; subjects deliberately placed after block zero resolve correctly; large/high-degree results are complete and bounded; unknown hosts and cross-tenant paths fail safely. Independent DNS clients verify IPv4/IPv6 and enabled transports. Report measured seek/read distributions rather than an unproved universal O(1) claim.

### S06 Governed publication and binary assets

**Workers:** distribution engineer, security architect, verification engineer. **Dependencies:** G02, G03, G04.

Integrate `Q42AssetEnvelope`, restrictive licence derivation, explicit ingest access policy, full-volume publication verification and monotonic labels before enabling any public cache, CID, magnet or mirror. Include protected-read taint joins and canonical `admit_cache_insert`/`admit_egress` checks on every public, storage and alternate delivery route in this stage; these are prerequisites for S07, not work deferred to S08. Route restricted/private artifacts through governed access; propagate policy to derivatives. Preserve attribution, counts, source digests and distinction between unknown and approved licences. Apply the same gate to all alternate download paths.

Implement bounded streaming uploads with SHA-256/BLAKE3/CRC-32C, CAS promotion, correct raw CIDv1 blocks and explicitly specified multi-file/DAG encoding, release manifests, QBDL alignment, and WebSeed/torrent path consistency. Implement complete GET, HEAD, conditional requests and byte ranges, including invalid and unsatisfiable cases. Carry Commons gate interfaces into delivery without prematurely exposing gated bytes through public URLs.

**Gate G06:** independent IPFS tooling verifies declared CID semantics; standard torrent/WebSeed clients retrieve matching bytes; large uploads remain within budget; no-Range GET returns the entire file. Unknown licences, one restricted Quin in a late block, revoked grants and alternate URL attempts cannot publish protected content. Existing public plaintext is never represented as cryptographically recallable.

### S07 Static CDN and multiple storage providers

**Workers:** distribution engineer, host protocol engineer, verification engineer. **Dependencies:** G05, G06 and D03/D10.

Materialise immutable and mutable static RDF/HTML/CBOR-LD/index/volume representations. Implement strong validators, range semantics, content lengths, representation-specific cache keys and correct `Vary`; use explicit representation URLs when provider rules cannot safely negotiate Accept. Distinguish cacheable public releases from private/no-store and toll-gated responses. Add S3 SigV4 and provider capability abstractions, multipart/retry/checksum handling, durable placement metadata and crash-safe migration.

Implement the named R2, B2, Hetzner, Bunny, GCS, S3/Glacier and Wasabi options through shared adapters where protocols genuinely match, with individual capability/acceptance profiles. Keep provider rates and limits in dated configuration. Apply hot/warm/archive placement, encrypted restricted backups, signed redirects or short-lived authorised storage access, retention/retrieval policy, independent CDN failover and P2P/WebSeed publication. Support `.q42`, `.p64`, `.m64`, `.10d`/GLB, DICOM, WARC and release blobs according to their publication policies. Enforce local staging/index budget with a configurable initial target under 20 GB. Support Q-CDN mirror, desktop and browser OPFS/WebRTC participation without public release of protected artifacts. Replace public-key-as-HMAC root signatures with asymmetric publisher signatures and independent verification; advertise admitted magnets through QDP and HTTP duplicate links.

**Gate G07:** deployment configuration contains no required Worker/Function compute for the public static path; warmed eligible objects produce measured CDN hits and correct ranges with the origin stopped. Verify cache-key isolation, invalidation, origin-miss behaviour, provider outages and spending admission. Demonstrate bulk redirects avoid origin transfer and measure bootstrap/metadata traffic separately. Obtain real provider receipts before declaring that provider supported; unavailable accounts leave individual adapters externally blocked.

Cloudflare range caching depends on cache eligibility and correct response metadata; small ranges do not bypass the whole-object size limit. [Cloudflare range documentation](https://developers.cloudflare.com/cache/reference/range-requests/) is the verification baseline. R2's free egress does not eliminate storage, operation or retrieval charges. [R2 pricing](https://developers.cloudflare.com/r2/pricing/) must inform budget gates. “Zero compute” means no required billed edge function execution on that path, not zero total hosting cost or guaranteed cache residency.

### S08 Social networking, policy enforcement and human safety

**Workers:** security architect, host protocol engineer, verification engineer. **Dependencies:** G02, G03, G06; run in parallel with S07 after interface agreement.

Implement per-host QDP TXT/NS/front-door discovery and constrained Cloudflare provisioning, mutual social connection ceremonies, userspace WireGuard/IPv6 QDNF transport, relationship-scoped lanes, exit persistence and key revocation. Keep private administration off ambient public routes; define the explicit browser access/mesh gateway path. Integrate all four policy enforcement modes, sticky restrictions, purpose/compartment checks and egress disclosure accounting. Humanitarian priority has bounded reserved capacity and authenticated policy, not an unbounded unauthenticated bypass.

Implement actual Linux kernel rule loading/updates and hit counters where supported; fail closed or clearly disable the deployment profile if enforcement is unavailable. Wire AccountabilityLedger and trusted replication, consent and encrypted payload revocation, disclosure tracing, notice availability proofs, reversible incapacity with advocate grants, and quorum-checked disposition plans. Verify actual quorum signatures before constructing trusted domain requests; signer-name counts are insufficient. Require preauthorised multi-condition confirmation, grace/recovery states and independent corroboration before irreversible disposition; heartbeat absence alone cannot trigger it. Distinguish Sanctuary Keep on local hardware from VPS-held encrypted backups. Distribute recovery shares to independent authorised custodians so the VPS alone cannot reconstruct the protected backup. Preserve evidence while restricting payload access, and verify zero policy leakage in caches, logs and outbound connectors.

Attach `values:Verification` provenance to every automated host action, distinguishing `UnverifiedClaim`, `DeterministicCheck`, `CryptographicProof` and `HumanAttested`; do not reserve these labels only for paid workflow receipts.

**Gate G08:** two real Linux hosts pass mesh admission/revocation and QDNF qualification; packet-level tests prove kernel drops rather than merely recorded intent. Private data never enters public caches or AI-disallowed egress. Quorum abuse, lost heartbeat, compromised delegate, reversible recovery and revoked consent scenarios produce the specified signed state transitions. Delete or corrupt one test replica and recover the signed ledger from authorised peers without accepting a forged chain or losing acknowledged events. Automated tests establish technical behaviour, not legal validity or certainty of leak attribution.

### S09 Honest telemetry and proof of use

**Workers:** accounting engineer, distribution engineer, verification engineer. **Dependencies:** G02, G05, G07, G08.

Instrument real engine work and delivery by tenant/domain, namespace, artifact digest and route with bounded metric cardinality. Attribute work through request/execution context; differences between concurrent shared global counters cannot establish tenant usage. Preserve all five canonical meter kinds and explicit units/quality; translate actual `MeterReading` APIs rather than copying nonexistent signatures from prose. Separate measured zero, estimated consumption and unknown data. Add durable analytics, authenticated edge-log ingestion or supported polling, deduplication, clock windows, origin/edge/P2P reconciliation, trend/forecast/outlier analysis and third-party cookie/embedding audit.

**Gate G09:** deterministic traffic fixtures reconcile bytes without double counting; missing or sampled logs remain unknown/estimated; unavailable energy hardware never becomes measured energy. Range logs identify transferred blocks with an explicit inference limit for term-level use. Metrics cannot expose private identities and telemetry loss cannot silently produce a zero bill.

### S10 Durable Commons economics and settlement

**Workers:** accounting engineer, security architect, verification engineer. **Dependencies:** G03, G06, G08, G09.

Integrate every DomainLicence class and Community Steward fee/usage rules. Persist canonical obligations with explicit authoritative ownership, operation identity, reservation/finalisation/cancellation/reversal and non-cash discharge. Address bounded in-memory operation tables through durable replay/compaction rather than assuming unbounded capacity. Enforce `S + W + H <= T`, restart-safe idempotency, zero royalties for qualifying Natural Persons/Humanitarian ICT, commercial challenges and irreversible 10x sunset transitions.

Add verified vouchers and delivery receipts, typed energy/cost floors and bounded margins, iterative ancestor attribution, contribution evidence and COP-C1 fair-value allocation. Reconcile the actual `commons_cost`/E-ROI APIs, units, checked arithmetic, rounding and caps before pricing any operation; reject cyclic attribution. Implement XEC, XRPL, USDC, BTC/Lightning, ILP-STREAM, QPQ and applicable semantic-token commitments; multiple `ExchangeSiteConnector` adapters; privacy transport and durable offline queues. Distinguish rail finality, retries, refunds and reconciliation. Prove actual Nym transport when selected; an option field or log entry is not privacy transport. Dispatch success is not payment confirmation: persist acknowledgements and verified rail receipts. Implement the native energy-cheap zero-PoW BFT/DAG-CRDT ledger with explicit ML-DSA-65 / SLH-DSA signature and ML-KEM-768 key-exchange profiles under the agreed consensus design and canonical `.q42j` truth; use tested cryptographic libraries and independent vectors.

Include PPP-adjusted COP-C1 contribution shares and semantic-token classes `ContributionReceipt`, `LicenceGrant`, `RoyaltyShare` and `CommonsCredit`, with provenance for valuation inputs and separate verified versus declared jurisdiction/tax information.

**Gate G10:** property/concurrency/crash tests preserve bounds, ownership and exactly-once effects under repeated messages; invalid signatures never settle; partial delivery and failed rails refund/reconcile correctly. Test networks or controlled fixtures establish adapters before any separately authorised real-value operation. Multi-node partition/rejoin/quorum tests establish the declared ledger fault model. Every offered rail/exchange has an independent receipt, not a fabricated transaction hash.

### S11 Advanced platform services

**Workers:** engine integrator, workflow engineer, verification engineer. **Dependencies:** G04, G06, G08, G10; pure service discovery can begin earlier.

Host semantic instrument HMC packages with HCF/RDF/visual/logic components, dependency locks, signed execution receipts and RPL/Open Badges awards. Expose the actual MCP tool inventory through authenticated, versioned network transports, including SSE/WebSocket compatibility adapters where required; share policy, resource and obligation gates with other callers. Build `work-graph` indexing over accepted repository snapshots with evidence-backed `Honesty::Present` classification; final push-trigger interoperability is accepted in S14, after its Git transport gate. Add `.m64`/Chora geospatial ranges and WMS/WFS contracts, `.p64` Q4K weight streaming and local/WASM inference compatibility.

Complete hosted VibeScript/WASM QApp/container/Solid execution isolation and inherited SDK acceptance; preserve 3D, UX and multimodal asset flows through actual engine callers. Implement compute offers, holds, verification and release/refund for supported artifact classes, with explicit refusal or human-attested handling for unsupported proof claims.

**Gate G11:** an independent client discovers and invokes each advertised MCP family under a scoped capability; forbidden tools fail. Real bundles execute and issue verifiable receipts; dependency mismatch fails. Geo clients and inference consumers read published ranges correctly. Forged or invalid compute results never release escrow; UI output is backed by an actual computation and receipt.

### S12 Installable companion app and connector experience

**Workers:** experience engineer, host protocol engineer, verification engineer. **Dependencies:** G03, G05, G07, G08, G11.

Build the HTTPS `/app/` installable WASM/PWA using existing app-framework and portable runtime contracts, manifest and service worker. Implement native-attached, remote-tethered and fully offline modes through `RuntimeTopologyManager`, signed localhost discovery, explicit device pairing, capability manifests, safe handoff and graceful fallback. Implement the OPFS worker protocol for `INIT_VAULT`, `OPEN_SUPERBLOCK`, `READ_BYTES`, `WRITE_BYTES`, flush and close; durable queued edits and restart/reconnect; scoped daemon bridge and SSE; appropriate worker/origin-isolation headers. Support install/update/offline behaviour on Android, iOS and desktop browser targets with a clear capability matrix. Integrate principal/device enrolment, MFA, QDP catalog discovery, object/range access, local compute and push approvals. Keep session tokens out of URLs and capability badges grounded in actual execution.

Provide useful offline HCF/N3/SHACL/deontic work and queue project edits, chat drafts and commits for governed reconciliation. Expose the scoped connector workspace, grant/revoke controls, per-run audit and provider disclosure. Preserve server-rendered Zero-JS administration except the narrowly documented authentication ceremony. Validate access to actual host services rather than UI-only demos. Never let local discovery trust any arbitrary process listening on a familiar port.

**Gate G12:** browser automation and real-device checks demonstrate installation, offline restart, each runtime mode, safe upgrades, pairing rejection and recovery. Cross-origin/local-network restrictions and unsupported browser capabilities produce honest fallbacks. Connector credentials stay outside browser DOM/storage and cannot authenticate a principal. Keyboard, screen-reader and reduced-motion flows pass.

### S13 Collaborative projects and signed communication

**Workers:** workflow engineer, experience engineer, verification engineer. **Dependencies:** G08, G10, G12.

Implement vault-optional project bootstrap under an authenticated principal, with delayed Sanctuary/Wellfair journal mirroring; lack of a local vault does not remove identity or authorisation. Integrate steward/contributor/observer/delegated-agent rosters, the complete 35+ COP ledger/view inventory, planning, engineering, knowledge/IP, governance/economic records, agreements, tasks, contribution/consent/decision records and imported evidence. Implement signed `RelayEnvelope` communication with supervising-human attribution, `sub_agent_of`, `agent_did`, `model_id`, backend and outcome-sharing policy; artifact-anchored `reply_to_fragment` discussions and annotations; direct mesh, WebRTC rendezvous/data channels and durable relay transport. Include offline queues, causal ordering, quarantine-safe reconciliation and blob integrity. Verify signatures cryptographically before admitting operations; signature presence is not verification.

**Gate G13:** multiple offline clients create, edit and merge a project; reordered/duplicated operations converge under the documented rules, while unauthorised or forged messages remain quarantined. Role changes and device revocation apply on reconnect. Every advertised COP ledger has a real create/read/update or append workflow and persistence receipt.

### S14 Semantic forge with interoperable Git

**Workers:** host protocol engineer, workflow engineer, verification engineer; Astra reviews D07. **Dependencies:** G02, G06, G08, G10, G13. Basic Git interoperability can be repaired earlier after G02/G06.

Implement independently verified Git Smart HTTP, SSH, P2P/IPFS and Solid remote adapters, SHA-1/SHA-256 repository profiles, compression, receive/upload-pack, atomic refs and failure recovery. Add bidirectional DagStore translation, historical graph queries, RDF/HCF/AST semantic diffs and code/ontology indexing on accepted pushes. Integrate TTL/N3/JSON-LD/HCF/Rust source imports. Implement path-level capabilities, DID-signed expiring advisory locks, sparse subgraph access and metadata privacy using the accepted confidentiality design. Store portable signed COP records under `refs/qualia/cop/*`, with self-certifying repository manifests, signed Git/UTXO attestations, dispute forks/merges and contributor attribution without treating a natural person as a repository asset.

**Gate G14:** stock Git clients clone/fetch/push meaningful repositories with branches, tags, merges, deltas and large blobs; independent `git fsck`, round-trip content and object integrity checks pass after restart. Authorised sparse views work; unauthorised names/content do not leak under the declared model. Projection/signature limitations are explicit. Dispute forks preserve provenance and attribution; restricted history cannot be recovered through an alternate transport. Move a complete project to another hostname and verify portable COP records, indexing and attribution without duplicate economic effects.

### S15 Capability-routed distributed continuation workflows

**Workers:** workflow engineer, accounting engineer, verification engineer; Astra reviews D08/D09. **Dependencies:** G07, G08, G10, G11, G13, G14.

Implement durable `WorkflowPipelineManifest` plans and continuation tickets, heterogeneous node capability discovery, resource reservation, deterministic continuation/checkpoint envelopes, signed hash-linked artifacts and policy-aware routing. Distinguish `JobMode::Personal` without payment, Collaborative with contribution credit/non-cash discharge, and Paid with verify-before-pay escrow. Support durable fleet outboxes, `AwaitingCapability` restart recovery, claims/expiry, policy-gated fetching of only `required_superblocks`, a signed completion endpoint, retry, deduplication, cancellation, suspension, migration and resume with frozen consent, model/version and licence dependencies. Bind stage receipts to exact inputs, outputs, environment and verification method. Preserve F0 availability while F1/F2 enhancements are pending; merge verified canonical sidecars without fabricating missing capabilities. Apply the mode-appropriate resource/obligation holds before admitted work and settle paid stages only after the declared verification gate.

Complete the document's species digital-twin walkthrough across a constrained client, CPU host and GPU-capable provider: discovery/reuse, evidence acquisition, model/asset generation, validation, packaging, publication and attribution. Register validators for each output type; distinguish deterministic checks, cryptographic provenance, probabilistic checks and human attestation. A hash or successful execution does not by itself prove scientific or semantic correctness.

**Gate G15:** a real heterogeneous run survives provider loss and resumes without duplicate billing or lost provenance; restricted inputs and outputs remain restricted. Tampered continuations, wrong model/dependency versions, unsupported capabilities and invalid results are rejected. Stage-level refund/retry and final asset publication obey the same security/economic gates as direct requests.

### S16 Production qualification and full-goal audit

**Workers:** release engineer, verification engineer, security architect. **Dependencies:** G01–G15.

Build reproducible Linux VPS packages, migrations, rollback, installer and operator documentation for standalone hosting and paired extension modes. Qualify TLS renewal, DNS, mail submission/delivery/JMAP, Solid, hosted apps, Git, backups and the complete admin workbench with independent clients. Mail moves from queued to sent only after actual SMTP acceptance; failures remain retriable and observable. Extend CI for native core/host and supported WASM/framework profiles; pin fixtures and dependencies. Review licence notices, dependency provenance, secrets, telemetry retention and deployment profiles.

Run clean installs, upgrades with real persisted data, encrypted backup/restore to another host, capacity/soak tests, tenant isolation, disk-full/network-loss/provider-outage scenarios and public two-host qualification. Replay the full requirement ledger against actual user journeys. Export release artifacts and evidence manifests with known limitations and supported capability profiles.

**Gate G16:** 100% of normative requirements have independent passing receipts or an explicitly accepted specification revision; no unresolved security/ABI/accounting blocker remains. All supported live integrations have real interoperability evidence. No protected route, provider, rail, workflow or UI action is marked complete merely because its internal stub test passes. A blocked external requirement prevents a claim of full completion.

## 6. Dependency graph and practical waves

```mermaid
flowchart TD
    S00["S00 Evidence and contracts"] --> S01["S01 Secure host"]
    S00 --> S02["S02 Canonical engine"]
    S01 --> S03["S03 Identity and MFA"]
    S02 --> S03
    S01 --> S04["S04 Compiler and jobs"]
    S02 --> S04
    S04 --> S05["S05 Namespaces and DNS"]
    S03 --> S06["S06 Publication and assets"]
    S04 --> S06
    S05 --> S07["S07 CDN and storage"]
    S06 --> S07
    S06 --> S08["S08 Social networking and safety"]
    S07 --> S09["S09 Telemetry"]
    S08 --> S09
    S09 --> S10["S10 Commons and settlement"]
    S10 --> S11["S11 Platform services"]
    S11 --> S12["S12 Companion and connectors"]
    S12 --> S13["S13 Collaboration"]
    S13 --> S14["S14 Semantic forge"]
    S14 --> S15["S15 Distributed workflows"]
    S15 --> S16["S16 Production qualification"]
```

The graph shows the principal acceptance chain; stage dependency text is authoritative for all prerequisites. Design, fixtures and UI prototypes may start before a predecessor gate, but acceptance cannot. Avoid a fully serial programme by splitting ready vertical slices:

| Wave | Slot 1 | Slot 2 | Slot 3 |
|---|---|---|---|
| Baseline | Requirement inventory | Canonical interface/feature audit | Independent defect reproduction |
| Foundation | S01 auth/route fixes | S02 engine seam | Security and interoperability verification |
| Ingest and identity | S03 MFA/backend | S04 compiler/jobs | Independent protocol/parser fixtures |
| Hosting | S05 namespace/DNS | S06 assets/publication | Cross-reader and isolation verification |
| Distribution and safety | S07 storage/CDN | S08 mesh/safety | Leakage, packet and cache tests |
| Accounting | S09 telemetry | S10 ledger design, then implementation after G09 | Accounting review and fault tests |
| Platform | S11 service adapters | S12 UI shells, then real integration after G11 | Client/browser interoperability |
| Collaboration | S13 signed sync | S14 Git transport slice | Independent Git/sync clients |
| Completion | S15 workflow execution | S16 packaging and restore preparation | Security/ledger/end-to-end qualification |

The coordinator remains the fourth slot. Schedule Astra reviews by replacing a worker, not by exceeding the concurrency cap. Rotate review ownership so the author never provides the sole acceptance receipt. Shared manifests, route tables and dependency revisions integrate serially under the coordinator.

## 7. Source coverage and release journeys

| Target source family | Stages | Required observable outcome |
|---|---|---|
| Executive defects and forensic crate review | S00–S02, S04–S07, S14 | Reproduced gaps closed against actual code; stale findings corrected with evidence |
| Multiple TLDs, mount registry, full-volume lookup | S04–S05 | Multiple domains, complete term retrieval, correct literal reconstruction |
| Control plane, native/desktop/WASM authentication | S01–S03, S12 | Guarded routes and interoperable principal/capability flows |
| Remote ingestion and multi-format compilation | S04 | Full source-to-reader journey with progress, sync, quarantine and restart |
| Governed assets, Git and Commons delivery | S06, S10, S14 | Standards-compatible assets and Git with consistent publication/charging policy |
| Static CDN, ranges and client-side query compute | S05–S07, S12 | Correct edge delivery and genuine browser range-query execution |
| Section 8 telemetry, five meters, proof of use | S09 | Honest quality-tagged accounting and bounded, privacy-aware analytics |
| Section 9 envelopes, licences, obligations, royalties | S06, S10 | Durable rights/accounting and verified settlement |
| Section 10 QDP, mesh, IFC, eBPF and safety | S08 | Network enforcement, governed egress and tested human-safety transitions |
| Section 11 instruments/RPL, MCP, work-graph, m64, p64 | S11, S14–S15 | Real service callers, independent clients and verified results |
| Sections 12 and 16 extended roadmaps | S08–S15 | Their acceptance obligations are covered without reusing historical completion claims |
| Section 13 PWA and three runtime modes | S12 | Installable companion with authenticated discovery and handoff |
| Section 14 projects, COP ledgers, signed communication | S13 | Real collaboration, offline reconciliation and quarantine |
| Section 15 semantic SVN/Git forge | S14 | Stock Git interoperability plus governed semantic/versioning workflows |
| Section 17 staged Commons workflows | S15 | Heterogeneous resumable run with verified stage receipts and payment |
| Section 18 MFA, Solid-OIDC, connector separation | S03, S12 | All four second-factor classes, step-up, recovery and separate resource grants |
| Section 19 storage providers, tiers, P2P distribution | S07, S12, S15 | Named adapters verified, bounded origin storage, policy-safe offload |
| Inherited host modes, mail, sandbox, Vibe, installer, native DLT | S08, S10–S11, S16 | Regression coverage and actual production execution |

Release qualification must demonstrate these complete journeys:

1. A steward enrols with MFA, adds three domains, registers a pinned ontology source, follows a durable job and publishes a verified release; a desktop and browser reader retrieve a term beyond the first block.
2. A large asset uploads under a bounded budget, receives correct addressing and provenance, and is downloaded using an independent HTTP, IPFS or torrent client as appropriate to the declared encoding.
3. A public approved release serves from an eligible warmed edge with the origin stopped; a restricted or unknown-licence release cannot reach any public distribution path.
4. Qualified human/humanitarian access receives the specified zero royalty; a governed commercial operation obtains a verified obligation/settlement receipt; duplicate callbacks do not duplicate payment and sunset survives restart.
5. A paired local apparatus keeps Sanctuary Keep local while exchanging only authorised material; revocation and incapacity/quorum recovery work without granting ambient control.
6. An installed companion changes among the three runtime modes, runs scoped tools, and authorises/revokes a resource connector without changing principal identity.
7. Offline project collaborators reconcile signed operations, push/fetch with stock Git, inspect semantic provenance and execute a capability-routed multi-node workflow with failure and resume.
8. An operator restores the entire configured host onto another machine and verifies data, policies, sessions, accounting, domains and supported protocol services from independent clients.

## 8. Execution readiness and external dependencies

The first implementation wave is concrete: S00 inventory/ABI audit/defect fixtures, followed by disjoint S01 route/key remediation and S02 canonical integration. Do not spend implementation budget on later UI polish or speculative provider breadth before these gates establish usable foundations.

S00 must inventory availability of a Linux test runner with kernel-network privileges, two externally reachable test hosts and domains, browser/mobile targets, GPU hardware for the heterogeneous walkthrough, provider accounts/logging entitlements, authenticator/security-key test devices, and settlement test networks. Missing access blocks only the dependent receipt; it does not justify inventing results or stopping independent engineering.

Use local/test resources to prepare concrete, reviewable integrations. External deployment, paid provisioning, publication or real-value operations require the applicable user authorisation at the point of execution; this planning request is not that authorisation. Keep external services and prices configurable so one unavailable account does not contaminate the underlying implementation contracts.

The coordinator reports each completed wave with accepted requirement IDs, changes, independent evidence, actual cost where available, remaining blockers and the next ready packets. Full completion is declared only after G16 reconciles the entire ledger.
