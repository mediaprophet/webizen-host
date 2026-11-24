# IP-01 secure canonical host foundation

**Status:** Planned. **Milestone:** M0 and the foundation slice of M1. **Trace:** VPS-01/03/04, S00–S02, WORLD-01.  
**Copyright (c) 2026 Timothy Charles Holborn** — https://www.linkedin.com/in/ubiquitous/ | timothy.holborn@gmail.com  
**License:** Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

## 1. Concrete outcome

A locally deployable host foundation that authenticates requests according to server policy, has a safe first-install/credential lifecycle, and uses a pinned canonical engine adapter capable of validating a small HMC/Q42 fixture. An unknown route, omitted guard header, missing credential file, malformed package or stale grant must never produce a successful protected operation.

The package must produce functioning code and independent tests, not another plan. It does not close full MFA, fleet, large-corpus, CDN, browser, gaming or complete-VPS acceptance; those remain assigned in the [package sequence](VPS-IMPLEMENTATION-PACKAGES-2026-11-15.md). Keep the resulting administration private until its later identity and operational gates pass.

## 2. Inputs and ownership

Read [updated findings](UPSTREAM-REVIEW-2026-11-15.md), [requirements](VPS-REQUIREMENTS-2026-11-15.md), repository instructions and current upstream streaming records. Preserve existing uncommitted documentation and all sibling work. The initial implementation is host-owned. Changes needed in QualiaDB must be isolated to its canonical owner, coordinated with current work and covered by upstream and host-consumer checks. Do not copy an upstream implementation into the host to avoid an integration problem.

| Existing file or area | Required inspection/change |
|---|---|
| [Host workspace](../../Cargo.toml) and [workbench manifest](../../crates/webizen-host-workbench/Cargo.toml) | Resolve minimal canonical dependency and feature closure; preserve conventional app support. |
| [HTTP daemon](../../crates/webizen-host-workbench/src/http_daemon.rs) | Extract route classification, mandatory guard, request limits and response policy from dispatch; inventory all direct and delegated handlers. |
| [Auth/session](../../crates/webizen-host-workbench/src/auth_and_session.rs) | Bootstrap state, credential custody, strict verifier handling, rotation, revocation, CSRF/session lifecycle and truthful clock handling. |
| [Setup wizard](../../crates/webizen-host-workbench/src/retail_setup_wizard.rs) | One-time setup, replay/race refusal, safe restart and migration UX. |
| [Deployment](../../crates/webizen-host-workbench/src/vps_deployment.rs) and [supervisor](../../crates/webizen-host-workbench/src/multi_protocol_supervisor.rs) | Private default listener; explicit trusted ingress; no alternate unguarded listener or embedded production credentials. |
| [Host core](../../crates/webizen-host-core/src/lib.rs) | Trace actual hashing, MAC, signature, KDF, ABI and journal calls; use canonical/qualified libraries with known-answer checks. Similar names are not compatibility proof. |
| Qualia `bundle::stream`, canonical Q42 and QBDL service | Native fixture reader, bounded index/proof admission and minimal integration seam. Keep GPU/Portal out of the generic VPS dependency profile where supported. |

Proposed new host directories are `workbench/src/request_policy/`, `workbench/src/credential_store/` and a narrowly owned `engine_adapter/` module or crate. Use actual repository crate prefixes. Choose crate versus module after dependency inspection. Each directory has `mod.rs` and focused implementation files below 500 lines. Existing oversized files need extraction, not unrelated additions.

## 3. Work slices and dependency order

### IP-01A source closure and reproducible baseline

Capture commit, branch, relevant dirty/untracked files and SHA-256, toolchain/target, lockfile, manifest/config overrides, selected features and exact effective sources. Include source paths from the [review snapshot](SOURCE-REVIEW-SNAPSHOT-2026-11-15.json), then expand to the actual compilation closure. Never copy secret files into receipts. Record baseline failures before changing code, without presenting existing failures as waived acceptance.

Select an isolated build/output directory and supported Linux test-image digest. Inspect active build ownership before using a shared target. Discover tests with `cargo test ... -- --list`; select nonzero focused filters. Start with `--locked --offline` where dependencies are already present; if resolution fails, record the missing dependency and explicitly obtain it rather than silently changing the lockfile or skipping tests. Do not invoke an entire GPU workspace just to check an HTTP guard.

Deliver `evidence/IP-01/baseline.json`, `dependency-profile.md`, `routes.md` and a requirement-to-test mapping. These are expected implementation outputs, not files claimed to exist today.

### IP-01B canonical engine and crypto seam

Introduce a minimal pinned adapter used by the actual host. Reuse canonical NQuin, format, hash/token and security contracts where compatible; reconcile tag collisions and version differences explicitly. Verify cryptographic primitives used for credentials against independent known-answer vectors before trusting the repaired guard. Use existing qualified primitives instead of implementing new algorithms in this package.

Define the host-facing operations semantically before selecting upstream signatures:

| Host operation | Input binding | Required result |
|---|---|---|
| Admit artifact | Immutable object identity, version/profile, declared length, byte/index limits, source authority/classification | Typed admitted handle or explicit unsupported/corrupt/over-budget result; no authority inferred from parser success. |
| Open semantic fixture | Canonical Q42 bytes and admitted context | Correct typed values and complete requested fixture results; malformed data cannot become an empty success. |
| Read HMC selection | Admitted descriptor/index, entry identity, bounded requested span and proof material | Only verified bytes within the entry; no reimplemented range-proof grammar. |
| Authorize operation | Server-resolved principal/project/route/action, current grant epoch and time | Permit with scoped lifetime or explicit deny; unknown/error defaults deny. |
| Record evidence | Operation ID, exact inputs/outputs, classification and actual result | Durable receipt with accurate evidence level; secret values excluded. |

For the first fixture, use a small canonical QBDL HMC with Q42 plus a real minimal asset from an existing fixture/producer. Check whole-entry hashes and bounded index admission with an independent reader. Add one authenticated range/proof case if the selected upstream closure passes; if upstream compilation blocks it, finish the isolated auth work and leave IP-01B/package acceptance open with the exact blocker. Do not replace the upstream proof path with a fake fixture.

### IP-01C mandatory request policy

Build one route table shared by direct dispatch and compatibility handlers. Each entry binds method, normalized authority/path, action, project resolution, access class, body limit, content type, CSRF policy, origin/CORS policy and audit classification. Unknown operations deny before side effects. Apply the same service authorization to protocol adapters and background administrative actions; HTTP cannot be the only guarded entry point.

| Class | Allowed behavior |
|---|---|
| Public | Deliberately published immutable representations and minimal liveness only. Metrics/configuration, unpublished artifacts and private indexes are not automatically public. |
| Bootstrap | One-time local/private ownership ceremony, authenticated using a generated installation capability; no normal session from an absent verifier. |
| Authenticated read | Valid principal plus project/resource read grant; private no-store response. |
| Authenticated mutation | Valid scoped principal, action grant, fresh anti-replay material and CSRF for cookie-authenticated browser requests; body/path/audience binding. |
| Peer/service | Actual canonical peer/service authority and operation grant; neither a steward cookie nor a caller-provided identity header substitutes for it. |

Resolve actor and project from verified context. Caller `actor`, `did`, `project`, proxy or loopback fields are requests to be checked, not trusted identities. Do not make all GETs public: query forms can expose private data and endpoint semantics can mutate state. Treat SPARQL query/update distinctly. Inventory uploads, Solid, Git, QApps, stewardship, economy/settlement, peers, backups, webseed/IPFS, ACME and every `/cpanel/` alias. Unknown Host, duplicate/conflicting authority headers and ambiguous normalization fail closed.

Bound request line/header/body sizes, upload concurrency and timeouts before allocation. Reject conflicting lengths, unsupported encodings and malformed framing rather than permitting ambiguous dispatch. A mature ingress component may handle public HTTP/TLS, but the application still authorizes every protected service operation. Proxy trust must name allowed proxies and validate actual connection provenance.

### IP-01D credential lifecycle and migration

Use an explicit `Unconfigured → BootstrapPending → Active` lifecycle with durable atomic transitions and a recovery path. Generate installation/session/key material from OS randomness. Store secrets with restricted permissions, atomic creation/replacement and exact expected length/version; corruption is a visible recovery condition, not a reason to derive a predictable replacement. Keep deterministic fixtures test-only.

Bootstrap is bound to this installation, short-lived, one-use and unavailable through an untrusted public socket. Concurrent setup submissions have one winner. Once active, setup routes refuse re-enrollment. Missing or damaged passphrase verification cannot authenticate. Use the selected vetted password-verifier profile with random salts and explicit version/cost; migration must preserve a legitimate recovery route while invalidating insecure legacy sessions. Never log passphrases, raw recovery codes or bearer credentials.

Issue properly scoped cookies with HttpOnly, Secure for TLS deployment and appropriate SameSite/host/path policy. A deliberately isolated development HTTP profile must be visibly distinct. Support session expiry/revocation and rotation across restart. Production clock failure denies time-sensitive authorization; no clamping dates to keep old credentials alive. Bind CSRF to the authenticated session and operation policy, and consume replay-sensitive nonces atomically. Derive application origins from admitted domain configuration.

Before changing an existing installation, export an encrypted, versioned backup through a qualified mechanism or retain protected recoverable state in the isolated fixture. Detect legacy credential state, require a local recovery/enrollment flow, rotate secrets and record migration. Rollback must not reactivate old compromised credentials. Defer public certificate issuance to the qualified ingress/ACME lifecycle; a fixed seed is never production provisioning.

### IP-01E independent acceptance and CI

Tests must exercise the listener/service paths with temporary data roots, loopback ephemeral ports and independent clients. Assert both response and absence of filesystem/journal/dispatch side effects. Supply a valid control case for each protected operation; merely returning 401 everywhere is not a working repair.

| Test ID | Required scenario and observable result |
|---|---|
| FND-01 | Protected request with absent, false, duplicated and forged opt-in headers fails; valid authenticated equivalent succeeds. |
| FND-02 | Route/alias inventory has no unclassified dispatch branch; private reads, query/update, uploads and indirect handlers have equivalent checks. |
| FND-03 | Missing/corrupt verifier, predictable legacy key, expired/replayed session and clock failure cannot authenticate; rotation invalidates old sessions after restart. |
| FND-04 | Setup race, repeated setup and untrusted remote bootstrap fail; legitimate one-time setup and authorized recovery succeed. |
| FND-05 | Project A credentials cannot read/mutate Project B fixtures; unknown host, spoofed actor/proxy and path-normalization variants cannot escape scope. |
| FND-06 | Oversized headers/body, ambiguous framing, malformed cookies/CSRF and slow clients remain within limits and cause no mutation. |
| FND-07 | Secrets differ across equivalent fresh installations, persist safely, are excluded from responses/logs, and migration never re-enables legacy sessions. |
| FND-08 | Canonical producer → host adapter → independent reader preserves Q42 typed values and HMC entry bytes; corrupt/truncated/version/flag/digest cases fail explicitly. |
| FND-09 | Proof verification rejects wrong root/span/object and missing proof; valid integrity without authority is insufficient for restricted disclosure. |
| FND-10 | Measured hot adapters allocate zero; cold fixture has explicit bounds and over-budget refusal; temporary roots clean up on error/cancel. |
| FND-11 | Qualified crypto vectors and actual credential wire checks pass; a host-local lookalike implementation cannot self-certify. |
| FND-12 | Clean restart, migrated-state restart and private deployment configuration preserve correct behavior; compatible UI/API client can complete setup/login/read/mutation/logout. |

Add CI for the actual minimal host profile and focused canonical fixtures. Example discovery commands are `cargo test -p webizen-host-workbench --lib --locked --offline -- --list` and the matching canonical crate fixture selector. Resolve selected features and exact test names in IP-01A before running them; these examples are not claims that current defaults compile. Record test counts and exit status; zero matched tests is a failed evidence run. Run relevant format/lint checks without reformatting unrelated code.

## 4. Completion and next package

IP-01 is verified only when FND-01–12 pass for the selected closure and supported fixture, the real service uses the new boundaries, migrations/rollback are documented, and no opt-in/authentication bypass remains in the route inventory. Update the requirements ledger with receipt paths and remaining profile limitations. All failed or blocked checks remain visible.

Expected deliverables: implementation diff; source/dependency manifest; route/action matrix; fixture generator and independent reader tests; CI configuration; migration/recovery instructions; evidence receipt; updated tracker and next actions. Do not commit or publish unless separately authorized.

Then IP-02 adds complete identity/MFA/connectors and IP-03 adds project/domain/runtime lifecycle. HMC scale/browser/world work follows IP-07/08/10. This first package is necessary product infrastructure, not permission to declare the complete VPS usable for public production.
