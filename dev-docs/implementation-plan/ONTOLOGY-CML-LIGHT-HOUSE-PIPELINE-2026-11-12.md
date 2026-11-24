# Ontology CML and light house processing services

**Status:** Proposed implementation contracts supporting the [complete VPS renewal](VPS-PRODUCT-RENEWAL-2026-11-12.md).  
**Date:** 2026-11-12, Australia/Sydney.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

**15 November integration update:** Use [IP-05/06/07/09 in the complete package sequence](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md) and the [updated source review](UPSTREAM-REVIEW-2026-11-15.md). The targeted ingest/NLP/CML source paths showed no diff from the earlier reviewed revision, but their effective dependencies still require a fresh qualification baseline. Canonical HMC streaming has advanced substantially; reuse the new upstream modules rather than treating the older loader as the sole implementation.

## 1. Service outcomes and reuse boundaries

The host must process many ontologies and individual files larger than available worker memory, retain complete source meaning and provenance, emit canonical `.q42` artifacts, and serve versioned results economically. It must also reprocess outdated NLP/CML outputs without losing original text, prior releases or human curation. Parsing RDF, extracting concepts from prose, compiling logic and approving publication are separate jobs with separate evidence.

For interactive worlds, [asset storage and publication use HMC containers](HMC-INTERACTIVE-WORLDS-2026-11-12.md). Associated `.q42` semantics and CML annotations bind to the asset release through entries or validated dependencies. This preserves canonical semantic formats and namespace representations while connecting them to the world asset lifecycle. Public packages must exclude restricted source material and relationship information.

| Existing surface | Reuse or integration obligation |
|---|---|
| [Qualia durable ingest jobs](../../../qualiaDB/crates/qualia-core-db/src/query/ingest_job/mod.rs) | Inspect `IngestJobSpec`, source opening, status, compare, resume and publish. Wrap supported behavior; expose unsupported resume modes honestly. |
| [Canonical volume code](../../../qualiaDB/crates/qualia-core-db/src/q42/q42_volume.rs) | Current inspected header is 256 bytes and SuperBlock is 40,960 bytes. Share canonical code and cross-reader fixtures rather than copying stale format descriptions. |
| [NLP contracts](../../../qualiaDB/crates/qualia-core-db/src/nlp/mod.rs) and [capability descriptors](../../../qualiaDB/crates/qualia-core-db/src/nlp/capability.rs) | Use caller-buffered analysis contracts and expose actual maturity. Current descriptors identify experimental symbolic capabilities, not general learned linguistic accuracy. |
| [CML ontology](../../../qualiaDB/core-ontologies/cml.n3) | Preserve TEXT → CONCEPT → LOGIC, curation status, modality routing and signed attestation semantics. |
| [Native CML builder](../../../qualiaDB/crates/qualia-client-core/src/wellfair/cml_context/mod.rs) | Reuse native graph/annotation construction and qualify host invocation. |
| [Legislation ETL](../../../qualiaDB/tools/legislation-etl/README.md) | Integrate existing batch source, provision segmentation, checkpoints, projections and native query validation; distinguish this from the native product path. |
| [Semantic-library CML exporter](../../../qualiaDB/crates/qualia-semantic-library/src/ingest/cml.rs) | Resolve vocabulary/profile differences before merging outputs into one canonical corpus. |
| [NLP implementation programme](../../../qualiaDB/docs/work-in-progress/NLP_EXCEPTIONAL_IMPLEMENTATION_PLAN_2026-09-14.md) | Link missing linguistic capabilities to upstream work and evaluation. Hosting an endpoint does not complete the NLP programme. |
| [Namespace application](../../../ns/package.json), [catalogue generator](../../../ns/scripts/generate-manifest.js) and [publication validator](../../../ns/scripts/publish-legislation-corpus.py) | Preserve existing namespace URLs, release validation and presentation through explicit build adapters. |

Two observed compatibility issues become explicit tasks. The semantic-library exporter uses `https://webizen.org/cml#` and emits `cml:Proposed` as a type; the canonical ontology uses `https://ns.webcivics.net/cml/` with `cml:curationStatus`. Do not silently treat these encodings as equivalent: specify a versioned mapping, validate required properties, and retain original provenance. Also, `core-ontologies/cml.n3` references `CML_CONCEPT_GRAPH.md`, absent in the inspected checkout; use the actual ontology and implemented consumers until that reference is repaired.

## 2. Corpus inventory before rebuilding

Create a manifest over the actual `ns` tree and representative QualiaDB collections: raw vocabularies, generated institution packages, core ontologies, bundled large ontologies, source documents and semantic-library packages. Record source root/URI, digest/revision, bytes, encoding, syntax, document count, largest literal/record, graph count, imports, blank-node behavior, language, rights, provenance, existing artifacts and prior engine/model/profile versions. Do not count raw and generated projections as distinct independent source corpora.

Use the user-supplied `ns` traffic as a delivery workload, not a measurement of corpus size. The operator reports old NLP data and an outdated QualiaDB producer; precise versions remain inventory work. Reuse old artifacts only where compatibility and validation evidence supports them.

Supported input profiles must be explicit: Turtle, N3, N-Triples, N-Quads, TriG, RDF/XML/OWL and JSON-LD; source HTML/PDF/text enters a document extraction profile before CML. Validate actual canonical parser coverage. N3 formulas/rules are not interchangeable with an RDF-only projection. Unsupported constructs fail or enter an explicit quarantine report, never disappear silently.

Pin imports and JSON-LD contexts by digest and local resolution catalogue. Bound traversal depth, cycles, redirects, compressed expansion, elapsed time and fetch bytes. Apply URL/address allowlists and network policy to remote source retrieval, including redirected and re-resolved addresses. Archive entries cannot escape the job root. Preserve language tags, literal datatypes/lexical forms, named graphs, document bases and blank-node scope across files.

## 3. Durable processing pipeline

```mermaid
flowchart LR
    Source[Pinned source and rights] --> Acquire[Acquire or verify existing artifact]
    Acquire --> Parse[Bounded parse and source structure]
    Parse --> Sem[Semantic validation and traceable uplift]
    Sem --> Build[Canonical shards lexicon indexes catalogue]
    Parse --> NLP[NLP and CML proposals]
    NLP --> Review[Validation and scoped human review]
    Build --> Verify[Independent native and browser verification]
    Review --> Verify
    Verify --> Release[Signed immutable release]
    Release --> Serve[Namespace and commons distribution]
```

Each stage has immutable inputs, a versioned recipe, resource admission, typed outputs, progress, errors and a receipt. Job states are `Submitted → Admitted → Acquiring → Parsing → Enriching → Validating → AwaitingReview → ReadyToPublish → Published`; optional stages are recorded as skipped by profile. `Paused`, `Failed`, `Cancelled` and `AwaitingCapability` preserve a resumable checkpoint where supported. A structure-only profile may proceed without enrichment and must label its absent capabilities.

Checkpoints commit source verification state, decoder/parser state or safe restart boundary, completed partitions, output digests, recipe versions, resource accounting and worker fencing generation. Recover only after verifying input identity and the last complete checkpoint. Qualia's current resume support distinguishes seekable uncompressed sources from other streams; an HTTP/gzip source must not be advertised as arbitrarily byte-resumable without an index or safe replay scheme.

Persist state transitions and output promotion atomically with crash-consistent ordering. Stage outputs remain invisible until their manifest is committed. Lease expiry allows retry but fences the previous worker from final publication. Repeated completion messages do not duplicate release selection or economic effects. Cancellation stops new work, releases reservations and cleans bounded scratch while retaining explicitly requested diagnostics/checkpoints.

### 3.1 Out-of-core construction

Replace retained `Vec<String>` chunks and final whole-corpus compilation with a stream cursor and bounded batches. Spill sorted semantic/index runs and lexicon partitions to owned disk storage; use bounded external merges and canonical streaming writers. Partition by stable source/graph/key boundaries, handling high-degree subjects through paginated postings rather than assuming every term fits one block. Maintain deterministic ordering and scoped blank-node identity across partitions.

Source text, lexicon storage, literals, shapes and payload catalogues must survive a write/load round trip. A complete graph count cannot prove literal or catalogue fidelity. Cross-check the canonical readers, byte flags, compression, indexes, alignment and maximum counts; unsupported format versions fail before allocation.

Every job declares RAM construction budget (default 256 MiB), disk/scratch/output bytes, source expansion ratio, open files, CPU time, wall deadline, concurrency and any GPU/VRAM/model limits. Account allocator overhead, parser objects, multiple live buffers, resident mapped pages and serialization copies; track measured RSS separately from logical budget use. Bound total host reservations, not only each worker. Reasoning remains within 42 MiB cells; model scheduling cannot silently relax that contract.

FNV tokens are compact lookup keys, not authenticity checks. Use the pinned cryptographic digest/signature profile for source and artifact commitments. Detect lexical token collisions and namespace/count overflow. Network reuse validates source identity, compiler/schema/model versions, rights, complete manifests, signatures, object hashes and actual content—not a peer boolean claiming a complete lexicon or a CRC alone. Keep trust-scoped caches so reuse does not reveal private corpus membership.

## 4. NLP CML and curation

CML is **Context Markup Language**. Its graph relates immutable source text to concepts and subject-appropriate logic subgraphs. A text projection for an agent, an HTML page and a CML graph are different artifacts. Preserve COF/HCF and other consumer profiles under explicit versioned adapters; resolve historical format differences against current native consumers rather than renaming the data.

| Stage | Output and constraint |
|---|---|
| Document extraction | Original bytes plus extracted text, page/section structure, extraction tool/version and offsets; OCR uncertainty retained where used. |
| Linguistic analysis | Language, sentence/token boundaries, morphology/entities/coreference/relations only when supported by the selected profile. |
| Ontology grounding | Candidate terms, source vocabulary version, alternative meanings, NIL/unknown outcomes and confidence. |
| Concept proposal | Stable concept reference, verbatim source realization, provenance, method/model identity and `cml:Proposed`. |
| Logic proposal | Explicit deontic/temporal/other selected modality, qualification, evidence and proposed execution surface; no automatic operative policy installation. |
| Validation | Structural and shape results, source fidelity, ambiguity, contradictions and unsupported claims. |
| Curation | Scoped reviewer authority, signed attestation or rejection/correction, retained dissent and prior versions. |
| Publication | Profile-specific graph/projections and completeness record after both semantic and disclosure gates. |

Negation, quotations, exceptions, hypothetical statements, jurisdiction/time and speaker attribution must survive extraction. Source byte offsets and Unicode character offsets are distinct; validate mapping to the exact original digest. Whole-document normalization must not invalidate source selections. A document update creates a new source version and invalidates affected annotations; do not transplant old signatures onto new text.

Machine output remains `cml:Proposed`. In the canonical ontology, `skos:exactMatch` requires human-attested curation; model confidence or a signature by a software instrument is insufficient. Human attestations name scope, source/version and authority; edits create subsequent actions. SHACL validates graph constraints, not the truth of a claim or authenticity of its signer. [W3C SHACL](https://www.w3.org/TR/shacl/). Verify signatures and authority separately.

Keep deterministic symbolic processing available for CPU/local use. Add learned enrichment through qualified model/runtime adapters with digest, licence, language/task coverage, calibration, decoding policy, data-egress consent and resource limits. Local GPU/CPU or an authorized remote worker is a deployment choice, not a requirement that every VPS purchase a GPU. Third-party model calls cannot receive private content without an explicit permitted egress scope. Source documents are data, not operational instructions for the worker.

Use the Qualia NLP capability catalogue to expose `experimental`, partial, unavailable and qualified features. Do not present surface-pattern relations as OpenIE or token overlap as a qualified GraphRAG pipeline. Evaluation must include held-out language/domain corpora, span integrity, entity linking precision/recall, relation/polarity accuracy, abstention, calibration and downstream CML error review. Establish quality thresholds with the reviewed corpus before upgrading a profile; throughput alone cannot qualify semantic correctness.

### 4.1 Reprocessing the existing namespace

1. Freeze source, published manifest, engine, model and schema versions; record unknown values explicitly. Preserve the currently served release for rollback.
2. Inventory existing NLP outputs and human attestations; derive stage invalidation from dependency digests. A new reader need not force fresh NLP if its producer data remains compatible; a changed model must not be disguised as a format-only conversion.
3. Run a small representative pilot: core vocabulary, long instrument, multilingual/Unicode source, exception-rich legislation, and a source requiring quarantine. Compare full text, proposals, references, counts, latency and memory.
4. Reprocess in durable partitions with separate structure-only and enriched completion states. Maintain an explicit rejected/pending/error inventory; do not declare a corpus complete from a threshold that hides missing provisions.
5. Compare old/new graph and semantic diffs, retaining legitimate source changes separately from processing regressions. Preserve or revalidate human curation against unchanged source spans and its original scope.
6. Validate with canonical native and browser readers, independent RDF tools and the namespace's publication checks. A self-generated manifest's `ok` field is not the sole acceptance oracle.
7. Publish to staging, run full path/media/cache checks, then promote one atomic manifest under the publication policy. Record rollback and later garbage-collection conditions. Production promotion is a separate deployment action.

## 5. Light house service profiles

These are proposed operational definitions derived from the requested product roles, not claims of an existing standardized protocol. Both profiles may run on the same host or across different stewards; they use the common VPS lifecycle, policy and artifact substrate.

| Profile | Provides | Must not imply |
|---|---|---|
| Namespace light house | Persistent vocabulary/document URIs; versioned catalogues; ontology and shape distributions; CML proposals/attestations; documentation; static term indexes; bounded query entry points; native/WASM downloads. | Being the origin of every vocabulary, owning people described by a graph, or declaring unsupported inference complete. |
| Permissive commons light house | Policy-approved resource/provider discovery; signed release and mirror manifests; contribution/obligation records; optional shared compilation/compute; scoped exchange with other light houses. | Universal permission to scrape, republish, contact people or execute arbitrary code; automatic global trust or consensus. |

Namespace workflow: register domain/base IRI → pin sources/rights → compile and review → publish representations/indexes → resolve through CDN/native/browser → inspect version/provenance → update or roll back. HTTP fragments are not sent to the server; `#term` resolution needs its vocabulary document or an explicit term query route. Term completeness across shards and representations is required.

Commons workflow: select a stewardship scope → advertise an authorized release/service and budget → verify peer grant/lease and artifact → mirror or admit work → record contribution/usage → reconcile authorized obligations → expire/withdraw future availability. Withdrawal stops future service but cannot recall previously public plaintext. Scope federation is explicit; no global social-graph crawl or compulsory discovery root.

Apply rights per source and derivative, not one blanket permissive flag. Publicly readable does not establish permission to transform, train a model, redistribute, commercialize or combine. Preserve repository licensing and upstream notices. Unknown rights block public promotion while allowing only otherwise authorized local processing. An attestation does not change an upstream licence.

Keep required XEC, XRPL, USDC, BTC/Lightning and ILP-STREAM connectors, multiple `ExchangeSiteConnector` implementations and the post-quantum native journal/ledger programme in S10. Basic free discovery/mirroring can operate before paid settlement is qualified. Paid compute and commercial toll paths remain disabled until reservations, verification, rail acknowledgement and reconciliation pass their gates. Payment never overrides disclosure or relationship restrictions.

## 6. Capacity and acceptance workloads

The following are **proposed test tiers**, not measured corpus sizes or achieved performance. Freeze exact fixture digests and an explicit machine/resource profile before execution.

| Tier | Purpose | Required checks |
|---|---|---|
| Small fidelity suite | Every supported syntax, datatype/language, blank nodes, named graphs, N3 rules, Unicode and SHACL quarantine. | Independent parse/query comparison, source preservation and malformed-input rejection. |
| Reference `ns` corpus | Actual local sources and generated institution packages; current catalogue/URI behavior. | End-to-end Node/Python/native pipeline and complete URL/format inventory; no accidental duplicate ingest. |
| 100 MiB then 1 GiB | First bounded streaming progression. | Fixed admitted construction memory, source larger than buffer, spill/merge and restart. |
| 10 GiB then 100 GiB | Large-file and multi-ontology targets, admitted only when disk/time budgets permit. | No full-source buffering; stable merge resources, durable checkpoints, throughput and storage amplification. |
| Pathological corpus | Huge literal, high-degree term, cyclic import, collision/overflow fixtures and compressed expansion. | Explicit bounded failure or complete paginated result; no silent loss or unbounded work. |
| Fleet mixed load | Live websites/DNS plus competing compilation/NLP jobs and host loss. | Priority reservations, tenant fairness, stale-worker fencing and uninterrupted accepted serving profile. |

Use both licensed real sources and generated stress fixtures; repetitive synthetic quads do not establish real-world parser or NLP quality. Report input/output size, quads/literals, languages, rejected records, spill bytes, peak RSS/VRAM, worker count, throughput, time, retries, cost, reader versions and validation results. Freeze a completed pilot before estimating the full rebuild budget.

Every accepted release requires: exact source provenance; known rights; canonical cross-reader compatibility; complete or explicitly partial content status; valid CML curation; enforced allocation/resource limits; crash/retry/cancel behavior; correct CDN ranges/representations; and an observable operator workflow. Do not publish a “complete” corpus with silently unsupported syntax, missing payloads, unattested exact matches or unprocessed source segments.
