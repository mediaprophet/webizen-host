# VPS renewal delivery tracker and acceptance evidence

**Status:** Planning baseline; all delivery packages are open.  
**Date:** 2026-11-12, Australia/Sydney.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

**15 November handover:** Implementation now follows [IP-01–IP-16](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md), starting with the [secure canonical foundation](IP-01-SECURE-CANONICAL-FOUNDATION-2026-11-15.md). The [requirements ledger](VPS-REQUIREMENTS-2026-11-15.md) and [acceptance contract](VPS-ACCEPTANCE-2026-11-15.md) supply traceability and evidence. All packages remain planned. The first-packet list below is retained context; the detailed IP-01 specification governs its initial implementation ordering and completion.

The [complete VPS product plan](VPS-PRODUCT-RENEWAL-2026-11-12.md) defines scope and ordering. The [semantic pipeline plan](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md) defines ontology, NLP, CML and light house contracts. Existing [S00–S16](WEBIZEN-HOST-FULL-SPEC-SWARM-PLAN.md) requirements remain in scope; this tracker supplies product integration packages and added requirements rather than renumbering them as completed.

## 1. Status and acceptance rules

Use `planned`, `ready`, `active`, `implemented`, `verified` and `blocked-external`. All packages below start **planned**; source inspection and plan writing are not implementation acceptance. Assign an implementation owner and a separate verifier before starting each packet. Roles are responsibility labels, not authorization to launch agents.

A receipt records requirement IDs, exact repository commits and dirty-file digests, dependency/tool/runtime versions, hardware and OS, fixture/source/model hashes, commands, results, resource/cost measurements, output hashes, verifier, remaining limitations and rollback. Required live evidence that is unavailable remains blocked; a mocked success cannot replace it. Tests exercise externally observable behavior and independent readers/oracles, including negative and failure cases.

## 2. Delivery packages

| ID | Scope and owning role | Dependencies and retained stages | Acceptance gate |
|---|---|---|---|
| VPS-01 | Requirements, current source and reproducible baseline — programme/verification | None; S00 | Inventory every normative S00–S16 requirement plus this renewal; current build/test baseline; dirty-file preservation; actual dependency/API map and known-failure record. |
| VPS-02 | `ns` traffic diagnosis and economic baseline — delivery/operations | VPS-01; S07/S09 | Capture reporting interval/definitions and bounded path/status attribution; explain dominant 4xx classes; freeze legitimate-path corpus, actual deployed routes and account-cost inputs. |
| VPS-03 | Authentication, keys and tenant foundation — security/control | VPS-01; S01/S03 | Omitting or forging auth headers never permits protected mutation; per-project checks across all routes; random secret provisioning, migration/rotation, MFA/recovery and private administration. |
| VPS-04 | Canonical engine and artifact compatibility — engine integration | VPS-01; S02 | Pinned core/peer/client seams, minimal feature profiles, independent `.q42`/`.q42j`/`.hmc` readers, ABI/lexicon/catalogue fixtures and explicit version refusal. |
| VPS-05 | Projects, domains and ingress — host protocols | VPS-03/04; S05/S16 | Three verified domains with overlapping paths serve distinct projects; unknown host and cross-project access fail; full IPv6, TLS issue/renewal, route change/rollback and private gateways. |
| VPS-06 | App runtimes and single-host lifecycle — runtime/operations | VPS-03–05; S11/S16 | Install/update/rollback a Qualia service, Node standalone app, static site and admitted Python/OCI job; verify health, logs, secrets, ports, persistent volumes and quotas. |
| VPS-07 | Fleet control and job ownership — control/operations | VPS-03/04/06; S08/S15/S16 | Enroll/revoke two hosts, assign/drain workloads, recover controller/agent loss; fenced state writers and jobs; configuration reconciliation and explicit partition behavior. |
| VPS-08 | Socially Defined Networking — network/policy | VPS-03/04/07; S08 | Actual direct/relay two-host traffic, scoped discovery, independent contact/read/execute grants, expiry/revocation, private DNS context and no alternate-route disclosure bypass. |
| VPS-09 | Corpus acquisition and out-of-core `.q42` builds — engine/jobs | VPS-03/04; S04 | Actual `ns` plus large corpus builds; pinned imports; preserved semantics; measured budgets; durable checkpoint/restart; cancellation and disk-full leave prior release intact. Fleet execution also needs VPS-07/08. |
| VPS-10 | NLP/CML renewal and review — semantic services | VPS-04/09; S04/S11 plus upstream NLP plan | Old/new version inventory, profile mapping, retained source spans and attestations, held-out task evaluation, no machine-attested exact matches and no automatic policy activation. |
| VPS-11 | Static publication, CDN and WASM — distribution/client | VPS-02/03/04/09; S05–S07/S12 | Immutable validated representations and shards; legitimate-path correctness; range/hash/format checks; warmed static fixture avoids Worker/origin work; bounded browser queries and fallback. Enriched release additionally needs VPS-10. |
| VPS-12 | Namespace and commons light house profiles — semantic/distribution | VPS-08–11; S05–S10 | Install both profiles; exact scoped catalogue and version behavior; authorized mirroring; invalid rights/signatures rejected; contribution accounting and withdrawal limits. Paid services need S10 acceptance. |
| VPS-13 | Whole-host operations and continuity — operations/release | Start after VPS-03; qualify slices with VPS-06/07/12; S09/S16 | Clean install; real monitoring/alerts; quotas; encrypted off-host backup; fresh-host restore; patch/upgrade rollback; disk/network/host-loss exercises. |
| VPS-14 | Complete platform and ecosystem services — service owners | Relevant S03–S15 gates; VPS-06/08/11/13 | Mail, Solid, storage adapters, Git/forge, MCP, companion, collaboration, distributed workflows and all required economics have independent clients and real receipts. Unavailable integrations remain open. |
| VPS-15 | Complete VPS release qualification — release/independent verification | VPS-01–14, WORLD-01–05 and S00–S16 coverage | Every normative requirement accepted or explicitly revised; no critical auth/ABI/disclosure/accounting blocker; full workload, migration, recovery and operational evidence on all advertised profiles. |

Split VPS-13 into single-host, fleet and complete-service receipts so backup/restore is required for M1 rather than postponed until the end. Split VPS-14 by service; a mail failure must not masquerade as accepted complete VPS support. Delivery to one namespace does not close the full product gate.

The [HMC interactive-world plan](HMC-INTERACTIVE-WORLDS-2026-11-12.md) adds five mandatory gates, all **planned**: WORLD-01 compatible engine/content baseline; WORLD-02 HMC asset lifecycle; WORLD-03 CDN/client streaming; WORLD-04 authorized world sessions and fleet recovery; WORLD-05 playable reference-world release. These extend VPS-04/06/08/11/13/14 and are required for VPS-15. Assets are stored in HMC containers throughout retained master and published runtime lifecycles. Source inspection, manifest declarations and historical graphics reports do not close these gates.

## 3. First concrete implementation packets

These packets are ready for refinement after the planning review; none is marked implemented.

| Packet | Deliverable | Required evidence before acceptance |
|---|---|---|
| P01 — Reproduce and contain exposure | Route/method/access inventory and server-owned guard service; remove predictable bootstrap/session/certificate material from deployable profiles. | Unauthenticated, forged, cross-project and alias requests denied; valid authorized flows pass; credential migration invalidates old credentials. |
| P02 — Pin canonical formats | Engine adapter contract and independent golden files, including payload catalogue and all retained literals. | Canonical writer → host → canonical native/WASM reader; host artifacts rejected or migrated when incompatible; no header-size assumption copied from old prose. |
| P03 — Diagnose namespace delivery | Bounded request classification and generated asset/route inventory, joined to final response outcomes. | Reporting interval known; top failure classes attributable; no causal claim based only on aggregate dashboard numbers. |
| P04 — Run the `ns` workload | Isolated Node build/standalone service and existing Python publication job in a staging tree. | Catalogue and institution package compatibility; current URLs work; build failure preserves live files; no Cloudflare-specific step required for local VPS runtime. |
| P05 — Prove actual bounded ingest | Adapter over canonical durable jobs with source identity, explicit budgets and streaming writer. | Source larger than admitted RAM; forced restart/cancel; native queries beyond first block; output/provenance preserved. |
| P06 — Pilot NLP renewal | Small pinned corpus through selected native/batch adapters with versioned CML mapping and review. | Original-text/source-span fidelity, proposed/attested distinctions, quality comparison, resource/cost receipt and reproducible continuation. |
| P07 — Publish static semantic release | Immutable manifest/shards and RDF/HTML/WASM objects behind a qualified CDN configuration. | Correct formats and ranges; explicit misses; eligible warmed fixture avoids namespace Worker rendering and origin fetch; rollback manifest works. |

P01 and P02 precede exposed services. P03 is read-only and can proceed immediately. P04–P07 use staged/local artifacts until their publication and deployment gates pass. No running production app, DNS, CDN rule or corpus is changed by this planning work.

## 4. Migration and full-product user journeys

| Journey | Required result |
|---|---|
| Install a usable VPS | Enroll steward, enable MFA, add domain, deploy Node and Qualia workloads, inspect logs and limits, back up and restore before accepting M1. |
| Move `ns` without breaking callers | Preserve canonical paths, suffixes, query variants and redirects; compare content type and semantic content; keep prior version available; perform controlled DNS/CDN cutover with rollback. |
| Rebuild huge ontologies | Source/revision/rights inventory → admitted streaming jobs → canonical shards → independent query/format checks → staged publication, with restart and no loss of current release. |
| Refresh old NLP/CML | Version and dependency inventory → pilot and evaluation → resumable full rebuild → semantic diff/human review → versioned promotion; no silent loss of attestations. |
| Serve cheaply | Explicit static representations and bounded WASM range queries; separate dynamic routes; diagnose misses; reconcile bills/bytes and build cost without assuming all requests are billable origin work. |
| Add or lose a host | Enroll host, place a stateless workload, checkpoint a stateful service, fail a worker, reject its stale completion and restore service within a declared measured recovery objective. |
| Revoke a relationship | Discovery, relay, downloads, queued jobs and credentials respect scoped revocation/freshness; no public cache contains restricted data. |
| Operate a commons light house | Verify scoped provider advertisement and rights, mirror one permitted release, refuse an invalid one, record contribution and recover journal state after restart. |
| Publish and operate an interactive world | Produce/reopen HMC assets, promote an immutable world release, stream into native/browser clients, interact under relationship-scoped grants, revoke access and recover a session after host loss; preserve visual and cost evidence. |
| Complete VPS recovery | Fresh machine restores configuration, projects, app data, mail, semantic artifacts, policies, jobs and accounting; rotates secrets and verifies all advertised protocols independently. |

DNS migration requires existing authoritative-zone inventory, TTL staging, certificate validation and a rollback route. Never make simultaneous irreversible domain and data-format changes. Backward compatibility is determined per client/profile, not solely by matching filename extensions.

## 5. Decisions and external evidence still needed

| Decision/input | Proposed working approach | Affects |
|---|---|---|
| Initial Linux image, architecture and host inventory | One supported Linux image first; record kernel/container/network capabilities; expand only after qualification. | Installer, runtime/network tests and capacity. |
| Corpus sizes and languages | Inventory `ns` and selected Qualia collections; progressive 100 MiB/1 GiB/10 GiB/100 GiB stress tiers. | Worker resources, storage, duration, NLP coverage. |
| Dashboard interval and route-level evidence | Operator export or explicitly authorized read-only account access; retain minimized diagnostic evidence. | Explaining reported 96.73% conditional asset-4xx share and sizing traffic. |
| Budget, cost currency and provider entitlements | Dated account configuration; budget per job/project/host; no fixed savings promise. | CDN/storage selection and compute scheduling. |
| Recovery targets | Define RPO/RTO per control state, app database, corpus job and public mirror after pilot measurements. | Replication, backup frequency and fleet failover. |
| Canonical CML and projection profiles | Preserve current canonical ontology; explicit mappings for legacy exporters; no automatic equivalence. | Existing corpus migration and reader interoperability. |
| NLP quality/language thresholds | Curated held-out task scorecards and human review criteria before production claim. | Which enrichment profiles can be advertised. |
| Multi-writer control and paid compute | Initial single writer with durable recovery; consensus/paid paths qualify separately. | HA claims, native ledger, automatic settlement. |

Existing credentials, live hosts or paid services are not assumed available. Build reviewable local integrations first; record only the dependent live receipts as blocked when access is missing. Planning does not authorize production deployment, model downloads, paid provisioning, settlement or publication.

## 6. Planning verification record

The planning review inspected host source, `ns` configuration/build/publication scripts, QualiaDB ingest/NLP/CML source and existing plans. It incorporated operator-reported Cloudflare metrics with their unknown interval and denominator explicitly retained. Official Node.js, Caddy, SHACL and Cloudflare documentation supports the linked runtime/delivery constraints in the companion plans.

Validation for this change is documentation consistency, source-reference existence, local link resolution, requirement coverage, terminology and whitespace/diff review. Runtime, Linux, browser, networking, semantic quality, load and provider acceptance remain implementation work; historical test counts are not refreshed by this record.

The interactive-world extension also inspected Etalon simulation/rendering, hypermedia-production authoring, QualiaDB HMC packaging/readers/streaming, Synth production packages and the Ecopunk world consumer. Its source observations and remaining integration requirements are recorded in the HMC plan; no new runtime or device qualification is claimed.
