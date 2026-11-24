# VPS acceptance evidence and operational qualification

**Status:** Required verification contract; no tests in this document are claimed as executed.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Evidence and status

Use `planned`, `ready`, `active`, `implemented`, `verified` and `blocked-external`. Code present means implemented only after integration is demonstrated; verified requires all applicable acceptance evidence. Record defects separately from unavailable external access. A zero-test filter, interrupted build, skipped test or historical green log is not a current passing receipt.

Use distinct evidence classes: source inspection, deterministic/component check, independent-format/protocol interoperability, separate-process, physical-network, browser/device, provider/testnet and deployed-operation. Do not promote one into another. Test fixtures must preserve actual protocol/format/authorization boundaries. Where an independent verifier is unavailable, label self-review honestly and leave independent review pending.

Each receipt binds exact code and effective dependency closure, input/output hashes, commands, exit codes, matched/pass/fail/skip counts, target/features, hardware/OS/browser, configuration/profile, measured resource limits, timestamps, verifier, known failures and rollback. Hash relevant dirty and untracked source as well as HEAD. Redact credentials, personal content and unnecessary machine identifiers. A moving checkout requires rechecking affected hashes after the run.

Example record structure (values are instructions, not results):

```yaml
receipt_version: 1
package: IP-01
requirements: [R01-01, R02-01]
status: planned
evidence_class: independent-protocol
source_manifest: path-to-recorded-source-manifest
profile: selected-host-and-engine-profile
fixture_manifest: path-to-fixture-digests
commands: []
test_counts: {matched: null, passed: null, failed: null, skipped: null}
exit_codes: []
measurements: {peak_rss_bytes: null, scratch_peak_bytes: null, origin_bytes: null}
outputs: []
reviewer: null
limitations: []
rollback: path-to-reviewed-procedure
```

Store actual implementation receipts under `dev-docs/implementation-plan/evidence/<package>/`, or another recorded project evidence destination. Large captures belong in bounded artifact storage with content hashes; do not add binaries or private exports indiscriminately to Git. Update the ledger row and delivery tracker together.

## 2. Qualification matrix

| Profile | Minimum evidence | Required boundary |
|---|---|---|
| Ordinary VPS | Exact maintained Linux image/digest, x86-64, CPU-only host services | Install/update/restart, secrets, domains/TLS, Node/Qualia/static/Python/OCI, logs, quotas and restore. |
| Additional OS/ARM64 | Separate build and deployed-operation receipts | No implied support from portable Rust source alone. |
| Fleet | Two externally reachable hosts; IPv4/IPv6 and relevant NAT/relay profiles | Enrollment/revocation, policy/kernel behavior, partition, fencing, host-loss and recovery. |
| Native consumer | Declared OS/device/engine/codec profile | Canonical Q42/HMC compatibility, independent byte/proof validation and real rendering/query use. |
| Browser/PWA | Named browser versions and desktop/Android/iOS devices | WASM/ranges/workers/cache/offline, install/update, origin restrictions, input/accessibility and memory behavior. |
| Rendering backend | Actual adapter/features, WebGPU/native/WebGL2 as advertised | Visual and frame-time evidence; fallback capabilities stated separately from compute. |
| Storage/CDN | Per-provider account tier/configuration and dated capability snapshot | Full/range/cached/private/multipart/archive/migration/outage behavior and actual billing inputs. |
| Financial/ledger | Testnet or controlled fixture first; declared consensus and rail profiles | Independent crypto, finality, duplicate/refund/partition tests; live value requires separate authority. |

Use IP-01's selected fixture to begin. Do not postpone Linux qualification until the end because development occurs on Windows. Inventory available tools before prescribing commands. Respect upstream build ownership and repository test instructions; avoid competing heavyweight builds and never stop another session's service to make a test pass.

## 3. End-to-end release scenarios

| Scenario | Required observed result |
|---|---|
| U01 Fresh VPS | Steward completes secure enrollment/MFA, adds domains and deploys real Node and Qualia workloads; logs, secrets, volumes, budgets and updates work through UI/API. |
| U02 Isolation | Multiple projects with overlapping paths and identically named files cannot read/write each other's state; unknown domains and malformed authority fail. |
| U03 Namespace migration | Frozen legitimate URL/format/query/redirect corpus remains correct; RDF never returns a success HTML shell; actual `ns` app/build/publication flow works in staging. |
| U04 Large semantic rebuild | Corpus exceeds admitted RAM; canonical semantics beyond the first block are independently queried; crash/cancel/disk-full resume without losing the prior release. |
| U05 NLP/CML renewal | Pinned old/new pipeline, held-out task scores, source-span fidelity, retained attestations and reviewed promotion; no automatic machine assertion becomes approved policy. |
| U06 HMC lifecycle | Master and runtime assets are stored/reopened in HMC; mixed-family and repeated-family entries resolve; restricted material blocks public release. |
| U07 Selective streaming | Real HTTP/native/browser fetches validate index, proofs, versions and payload bounds; missing/invalid/corrupt/ignored-range responses cannot inflate memory or become ready assets. |
| U08 Low-cost serving | Eligible warmed public fixtures serve correct bytes with origin stopped; account for operations, headers/index/proof overhead and cold-miss behavior. |
| U09 Relationship revocation | Discovery/contact/read/write/execute/relay permissions remain distinct; revoked access fails across direct/CDN/origin/object-store/mesh routes and queued work. |
| U10 Host loss | Drain/replacement and abrupt loss preserve acknowledged state under declared RPO/RTO; stale agents cannot resume authoritative writes or publish releases. |
| U11 Light houses | Install both roles, publish and mirror one permitted release, reject invalid rights/signatures, report scoped catalogue coverage and recover accounting state. |
| U12 Playable world | Real HMC assets support exploration, collisions, animation, environment and authorized interaction on named devices; shared session revocation/reconnect/restore works. |
| U13 Platform services | Independent mail/Solid/MCP/spatial/inference/QApp clients exercise actual results and errors, with persistence and restore. |
| U14 Collaboration/forge | Offline clients reconcile roles/edits/signed communication; stock Git clients verify meaningful history; project relocation preserves COP records and accounting. |
| U15 Commons workflow | Personal/collaborative/paid workflows reserve appropriately, reject invalid output, survive provider loss and settle/refund without duplicate effects; selected rails have real receipts. |
| U16 Whole-host restore | Fresh host restores domains/routes/configuration, app databases/files, mail, journals, policies, projects, jobs, assets and world state; credentials rotate and independent clients verify service. |

## 4. HMC negative and scale fixtures

Include malformed header/index, overflow offsets/lengths, duplicate or overlapping entries, invalid flag/profile, bad digest lengths, wrong root/proof/span, truncated bytes, unauthorized descriptor, revoked/expired grant, stale generation and unexpected object validator. Cover a 200 response to a Range request, 206 with wrong Content-Range/length, 416, multipart policy, content transformation, redirects, CORS, connection loss and range retries. Validate before trusted use or execution; distinguish rejected data from a supported-but-empty resource.

For mixed HMC use actual producer bytes and multiple entries per family, including EMF/QAC versions and complete-entry P64 cases supported by the selected views. Verify the exact profile rather than assigning a magic by filename. Public bytes remain byte-stable through CDN; private metadata is not co-packaged into a public object. Measure whole-package and selective profiles separately and refuse unsupported large profiles honestly.

Measure total and incremental network bytes, first usable scene/query, frame-time distribution, CPU peak RSS, admitted scratch/index memory, GPU residency, inflight/retry limits and cache footprint. Inject cancellation and eviction. A GPU texture budget alone does not bound CPU copies or network downloads. Repeated warm behavior must not hide a cold-start whole-package allocation.

Ontology stress tiers remain 100 MiB, 1 GiB, 10 GiB and 100 GiB as progressive fixtures, only where admitted disk/time budgets permit. At least one real source must exceed the selected RAM budget. Production capacity follows measured corpus/profile results, not the largest filename handled by a parser. Quantitative acceptance targets are set and recorded before the qualifying run, after baseline measurements; do not choose them afterwards to make a run pass.

## 5. Cost and capacity contract

The reported namespace figures have no known reporting interval or confirmed denominators. Do not turn 30.58M asset requests or 29.58M asset 4xx into a monthly bill, origin rate or user-failure rate. Request route-level/account evidence only when needed for the dependent live check; local investigation and static fixtures can proceed meanwhile.

Track host/storage/backup cost, build/NLP/asset compute, CDN/Worker operations, origin egress, retrieval and log cost separately. Record cold/warm cache hit ratios over eligible successful content, 4xx internal lookups versus final responses, p95/p99 latency, origin bytes and cost per successful retrieval/rebuild/session. Coalesce range requests where measured benefit justifies it, within the admission budget. Avoid promising savings from byte reduction without accounting for operation/proof/index overhead.

Keep quotas for CPU, process RAM, reasoning arena, cold job scratch, persistent disk/inodes, GPU VRAM, concurrent workers, browser cache and transfer bytes. Reserve before work, reconcile after; leave capacity for administration and serving. Local hard gates cannot by themselves guarantee provider-bill caps. Obtain dated prices/limits from the actual provider/account at implementation qualification, not invented constants in code.

## 6. Migration, rollback and operations runbooks

Before cutover, freeze the deployed source/version/URL inventory, classify data, take a verified backup and stage the complete replacement under separate routes. Keep old release objects available. Publish immutable objects before mutable pointers; pin client-visible version/validator throughout ranges. Compare canonical semantic results and real client behavior before DNS/CDN changes. Stage TTLs and certificates; retain a tested rollback route. Avoid simultaneous irreversible domain and data-format changes.

Credential migration is separate: rollback must not restore compromised/default session keys. Schema/data migrations require declared backward compatibility or a validated restore plan. Signed consent/obligation and journal history cannot be silently regenerated from current UI state. Restore consistency points and measure lost-work bounds for app data, semantic builds, sessions and accounting independently.

Operator runbooks must cover installation/enrollment; project/domain/runtime deployment; ontology/NLP rebuild and review; HMC production/publication; host join/drain/loss; grants/revocation/recovery; mail delivery failures; certificate renewal; provider outages/cost pressure; backup/restore; upgrade/rollback; disk-full and incident containment. Each command/UI step is tested against its supported profile and includes observable success/failure and recovery action.

## 7. Completion rule

IP-16/VPS-15/M5 requires every retained S00–S16 obligation, every renewal requirement and WORLD-01–05 to be verified or explicitly revised by the user. Expand all named providers, rails, transports, factors, COP ledgers and devices into receipts. No critical security, format, disclosure, accounting or recovery defect may remain. Unknown external evidence prevents the complete-product claim even if all local unit tests pass.

Deliver reproducible release artifacts and dependency/source manifests, accepted requirement matrix, operator/user documentation, migration/rollback/restore results, named supported profiles and material limits. Keep earlier milestones useful, but label them accurately.
