# Webizen Host implementation handover for Grok

**Prepared:** 15 November 2026, Australia/Sydney. **State:** Planning complete for implementation handover; implementation and release acceptance remain open.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Assignment and complete outcome

Turn Webizen Host into a useful, complete Human-Centric Linux VPS product for QualiaDB projects and conventional applications. Deliver secure installation and administration, Node.js/static/Python/OCI/Qualia runtimes, multiple domains and hosts, Socially Defined Networking, large ontology conversion, renewed NLP/CML, namespace and permissive commons light houses, HMC asset production and interactive worlds, and the retained platform services. Assets must be stored in HMC containers. Keep costs down through immutable CDN distribution and bounded client WASM/rendering.

The reference namespace is `C:\github\ns` / `ns.webcivics.net`. The interactive-world ecosystem includes QualiaDB, Etalon, hypermedia-production, Synth and Ecopunk. The requirement is the complete VPS solution, not just these examples. Work locally and in isolated test environments until deployment-specific authority and evidence exist.

This is a source-informed implementation specification, not a claim that the current code builds, is secure or is release-ready. No product builds, browser runs, deployments or paid operations were performed in this planning refresh. All new implementation packages start **planned**. Historical tests and upstream reports remain attributed evidence.

## 2. Reading order and authority

| Read | Document | Purpose |
|---|---|---|
| 1 | This file and [repository rules](../../AGENTS.md) | Goal, constraints, working method and handover prompt. Read applicable sibling/nested instructions before changing their files. |
| 2 | [Updated source and HMC review](UPSTREAM-REVIEW-2026-11-15.md) | Changes since 12 November; current integration owners; confirmed remaining issues and evidence limits. |
| 3 | [Complete VPS product plan](VPS-PRODUCT-RENEWAL-2026-11-12.md) | Architecture, operating model, economics, milestones M0–M5 and full scope. |
| 4 | [Semantic pipeline](ONTOLOGY-CML-LIGHT-HOUSE-PIPELINE-2026-11-12.md) and [HMC worlds](HMC-INTERACTIVE-WORLDS-2026-11-12.md) | Workload-specific contracts. Their 15 November amendments supersede older integration assumptions. |
| 5 | [Requirements ledger](VPS-REQUIREMENTS-2026-11-15.md) | Stable requirement IDs and package/gate mapping. All requirements remain open until verified. |
| 6 | [First implementation package](IP-01-SECURE-CANONICAL-FOUNDATION-2026-11-15.md) | Concrete initial work, source locations, negative cases, outputs and stopping boundary. |
| 7 | [Complete implementation packages](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md) | IP-02–IP-16, ordering, interface ownership and retained service subpackages. |
| 8 | [Acceptance and operations](VPS-ACCEPTANCE-2026-11-15.md) and [delivery tracker](VPS-RENEWAL-DELIVERY-TRACKER-2026-11-12.md) | Test/evidence contract, qualification matrix, migrations, recovery, costs and status updates. |
| Reference | [Retained S00–S16 requirements](WEBIZEN-HOST-FULL-SPEC-SWARM-PLAN.md) and [expanded product specification](../../docs/Webizen%20Host.md) | Additional normative detail. Older staffing/model assignments and completion claims do not govern this handover. |

User instructions and current repository rules govern. The 15 November handover refines the 12 November renewal; it changes neither the full-product objective nor the retained S00–S16 acceptance obligations. Source code establishes available APIs, not the intended product requirements. Resolve a stale API reference by updating the adapter plan; do not drop the requirement. Record substantive design changes with their affected requirement IDs and evidence. Explicitly agreed scope changes are required before removing normative capabilities.

## 3. Start without repeating the whole investigation

1. Read the source review and IP-01. Capture actual checkout identity, dirty-file digests, lockfiles and path overrides; compare against the supplied review snapshot. Preserve all existing changes. Reinspect changed seams, rather than rereading every repository.
2. Use a `codex/` branch only if making a branch under the existing repository convention; do not switch, reset or clean an occupied checkout. A separate checkout must include the reviewed changes needed for compatibility, not silently omit upstream uncommitted work. Record its provenance.
3. Discover installed toolchains and current build ownership. The upstream HMC programme was active during this review. Do not stop its processes, overwrite its build outputs or infer that an old pause notice is still current. Keep live Synth services alone. Use an agreed isolated build directory and one bounded heavyweight build at a time.
4. Implement IP-01 with small, reviewable changes, first showing a failing independent regression for the confirmed access-control problem. Resolve the canonical dependency/crypto boundary before treating repaired authentication as trustworthy.
5. Run the focused checks in IP-01, retain results and update requirement/evidence status. Then proceed through the eligible packages in the dependency order. A blocked external provider does not prevent independent local implementation; it does prevent accepting that provider or the complete release.

No automated agent swarm is required. The recipient can execute sequentially with persistent receipts and checkpoints. Do not spend time reformatting or regenerating unrelated repositories. Do not substitute mock successes, fabricated receipts or historical test counts for current acceptance.

## 4. Decisions fixed for implementation

- Preserve canonical QualiaDB formats, policies, journals and engine semantics. The host supplies lifecycle, projects/domains, placement, adapters and operations. Etalon owns simulation/rendering; hypermedia-production owns authoring operations. Reuse actual upstream interfaces.
- Current streamed assets use QBDL-profile HMC. Keep native entry bytes intact; use upstream proof/descriptor/transfer services. Legacy ZIP-profile HMC is an import/migration concern, not a new streaming implementation target.
- Public and restricted assets use separate containers. Integrity, publisher authority, current permission to disclose and permission to execute remain separate checks. Client session state and journals are not rewritten into asset containers each frame.
- Select `/_webizen/v1/` as the proposed canonical new control API, subject to IP-01 checking existing consumers. Existing `/cpanel/` and other compatibility routes must invoke the same guard/service, with a recorded migration map. A discovered incompatible client changes the map, not the enforcement requirement.
- Start with one control writer and fenced workload/job ownership; qualify replicated control separately. Run ordinary VPS profiles without requiring a GPU. Heavy ontology/NLP/asset production has separate resource reservations from serving.
- Select one maintained Linux image and x86-64 for the first reproducible qualification fixture in IP-01; record the exact image digest. This is a test profile, not a provider purchase or a claim that all Linux distributions are supported. ARM64 and additional images remain separate profile gates.
- Native control/peer interchange follows canonical CBOR/exact binary contracts. Human-facing administration may use forms; conventional Node apps keep their own protocol requirements. Existing JSON manifests such as Synth's producer profile are not silently rewritten.

Monthly budget, provider accounts, traffic interval, corpus languages/sizes, recovery objectives and device targets are still measurement inputs. Continue local work with explicit bounded fixtures; never invent account limits, production load, linguistic quality or payment authority. Before a dependent live acceptance run, obtain the actual input or leave that evidence open.

## 5. Ready-to-use implementation prompt

Copy the following to Grok and provide this planning directory plus access to the source repositories:

```text
Implement the complete Webizen Host VPS renewal using GROK-HANDOVER-2026-11-15.md
as the entry point. Read the updated source review, requirements ledger, IP-01,
complete package sequence and acceptance contract. Preserve all existing work.

The full product includes secure host lifecycle, multi-host/domain routing,
QualiaDB and Node.js/static/Python/OCI workloads, Socially Defined Networking,
very large ontology-to-q42 processing, renewed NLP/CML, namespace and commons
light houses, HMC asset storage/streaming and interactive worlds, mail, storage,
MFA/connectors, companion/offline use, collaboration, semantic Git, durable
economics, distributed workflows, monitoring, backups and fresh-host recovery.
Do not narrow this to a namespace server or HMC demonstration.

Reconcile current source first: QualiaDB and the rendering/authoring ecosystem
have changed substantially. Use the canonical bundle::stream and QBDL service
owners; do not duplicate them in the host. Preserve the 48-byte NQuin, q_hash,
bounded cold construction, zero-heap hot paths, 42 MiB reasoning cells,
Human-Centric and SHACL-first rules, and repository licensing/instructions.

Start with IP-01: capture reproducible dependency evidence; guard every route
server-side; remove predictable/default credential behavior; provide a safe
bootstrap/migration lifecycle; integrate a minimal canonical engine boundary
with independent HMC/q42 fixtures. Keep incomplete deployments private. Verify
failures through real socket/reader tests, not only helper-unit assertions.

Continue through eligible IP packages and update requirements, decisions,
receipts and handoff notes after each package. Do not mark a package verified
without its acceptance evidence. Source present, component tests, process
tests, physical-network tests, browser/device tests and production acceptance
are distinct. Failed, skipped or zero-test runs cannot be passing receipts.

Do not overwrite upstream active work or stop live Synth services. Do not
publish, change production DNS, provision paid services, transact value,
commit or push without the user's applicable authorization. Finish authorized
local work and prepare concrete changes before requesting any missing live
access. Report remaining blocked evidence accurately. Full completion requires
IP-16, VPS-15, WORLD-01–05 and all retained S00–S16 requirements.
```

## 6. Handover contents and continuation

The planning archive is a document handover, not a source distribution or reproducible build snapshot. It contains no credentials, production data or copied sibling repositories. Grok needs repository access for implementation; the linked external source files are intentionally not embedded. If using a remote environment, provide an authorized source snapshot including the selected uncommitted changes and dependency closure.

After every package, report changed files, requirement IDs, exact test commands/counts, results, measured limits, known failures, rollback and next eligible package. Keep pending external evidence separate from implementation defects. The complete release remains open until the final matrix passes.
