//! `WebCivics-Databox` Solid Adapter, Read-Only `/public/shards/{000..fff}.q42` Endpoint,
//! and SHACL-Gated LDN Guardian Audit Inbox (`WP-ANCHOR-10`).
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).
//!
//! Implements:
//! 1. **Lossless Solid TriG / JSON-LD <-> `.q42` (`NQuin48`) Content-Negotiation Mapper** for
//!    physical anchor manifests and custody lifecycle events (`Anchor128`, `Anchor92`,
//!    `CustodyRecord`, `PurchaseReceiptCredential`, `CustodyRelinquish`, `CustodyTransferCredential`),
//!    preserving exact IRIs and literals alongside parity-verified 48-byte `NQuin`s and W3C CBOR-LD.
//! 2. **Read-Only `/public/shards/{000..fff}.q42` 12-Bit K-Anonymous Shard Endpoint**:
//!    validates `000..=fff` lowercase hex shard prefixes, verifies `Q42KSH01` binary headers,
//!    enforces `min_k >= 1024`, verifies CRC-32C payload integrity, rejects mutations (`POST`/`PUT`/
//!    `DELETE`/`PATCH`), and emits **zero per-item lookup telemetry**.
//! 3. **SHACL-Gated LDN Guardian Audit Inbox (`ingest_ldn_audit_notification`)**:
//!    validates incoming `DelayedStoreAndForwardAuditToken` notifications fail-closed (rejecting
//!    malformed payloads, `owl:Thing` human typing, `vendorIssuer`, prohibited vocabulary, or
//!    `rawTemplateExportPermitted: true`), and issues a signed `DataboxAuditFlushReceipt` so
//!    `Anvil NP64` responder TEEs can clear their 72-hour hardware audit lock.

use core::fmt;
use std::collections::BTreeMap;

use webizen_host_core::{
    crc32c_bytes, decode_quin_cbor_ld_zero_heap, ed25519_public_key_from_seed,
    ed25519_sign_detached, ed25519_verify_detached, encode_quin_cbor_ld_zero_heap,
    is_non_thing_human_or_living_class, pack_context, pack_metadata, pack_predicate, q_hash,
    sha256, validate_human_centric_nomenclature, NQuin, PermissiveRoutingLane, SensitivityClass,
    CBOR_LD_QUIN_WIRE_SIZE, OP_OBLIGATE, OP_PERMIT,
};

/// Canonical magic header for 12-bit K-anonymous anchor routing shards (`Q42KSH01`).
pub const KANON_SHARD_MAGIC: [u8; 8] = *b"Q42KSH01";
/// Supported K-anonymous shard binary format version.
pub const KANON_SHARD_VERSION: u16 = 1;
/// Cache-line and entry alignment for `.q42` shard containers.
pub const KANON_SHARD_ALIGN: usize = 64;
/// Fixed header size for `.q42` shard containers.
pub const KANON_SHARD_HEADER_BYTES: usize = 64;
/// Fixed entry size for `.q42` shard containers.
pub const KANON_SHARD_ENTRY_BYTES: usize = 64;
/// Maximum 12-bit shard identifier (`0x0FFF` = 4095).
pub const KANON_MAX_SHARD_ID: u16 = 4095;
/// Minimum enforced anonymity set cardinality (`k >= 1024`).
pub const KANON_MIN_ANONYMITY_SET: u32 = 1024;
/// Exact length of `/public/shards/{000..fff}.q42`.
pub const KANON_SHARD_PATH_LEN: usize = 22;

/// Entry kind: indistinguishable decoy padding (`0`).
pub const KANON_ANCHOR_KIND_DUMMY_DECOY: u8 = 0;
/// Entry kind: Profile A 128-bit `CreationTreeAnchor` (`1`).
pub const KANON_ANCHOR_KIND_ANCHOR_128: u8 = 1;
/// Entry kind: Profile B 92-bit `Anchor92` (`2`).
pub const KANON_ANCHOR_KIND_ANCHOR_92: u8 = 2;

/// Header flag: lexicographically sorted entries.
pub const KANON_FLAG_SORTED_LEX: u32 = 1 << 0;
/// Header flag: padded to at least `min_k_anonymity`.
pub const KANON_FLAG_K_PADDED: u32 = 1 << 1;

/// Magic header for `.q42` NQuin48 mapped record bundles (`Q42M`).
pub const Q42_MAPPED_RECORD_MAGIC: [u8; 4] = *b"Q42M";
pub const Q42_MAPPED_RECORD_VERSION: u16 = 1;

const NS_RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const NS_XSD: &str = "http://www.w3.org/2001/XMLSchema#";
const NS_ANCHOR: &str = "https://ns.webcivics.net/physical-anchor#";
const NS_CUSTODY: &str = "https://ns.webcivics.net/custody#";
const NS_OWL: &str = "http://www.w3.org/2002/07/owl#";

/// Supported Solid content-negotiation wire formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorContentFormat {
    Trig,
    JsonLd,
    Q42NQuin48,
    CborLd,
}

impl AnchorContentFormat {
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Trig => "application/trig",
            Self::JsonLd => "application/ld+json",
            Self::Q42NQuin48 => "application/vnd.webcivics.q42",
            Self::CborLd => "application/cbor-ld",
        }
    }

    pub fn from_media_type(header: &str) -> Result<Self, DataboxBridgeError> {
        let primary = header
            .split(',')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match primary.as_str() {
            "application/trig" | "text/trig" => Ok(Self::Trig),
            "application/ld+json" | "application/json" => Ok(Self::JsonLd),
            "application/vnd.webcivics.q42" | "application/q42" => Ok(Self::Q42NQuin48),
            "application/cbor-ld" => Ok(Self::CborLd),
            other => Err(DataboxBridgeError::UnsupportedMediaType(other.to_string())),
        }
    }
}

/// Read-only HTTP methods permitted for `/public/shards/{000..fff}.q42`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardHttpMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
}

/// Fail-closed error taxonomy for `WebCivics-Databox` Solid bridge operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataboxBridgeError {
    UnsupportedMediaType(String),
    MalformedTrig(String),
    MalformedJsonLd(String),
    MalformedQ42Payload(String),
    ShaclViolation(String),
    NonHumanCentricNomenclature(&'static str),
    OwlThingHumanTypingRejected(String),
    RawTemplateExportForbidden,
    InvalidDidQi(String),
    UnauthorizedGuardian(String),
    MonotonicReplayRejected {
        device_uuid: String,
        counter: u64,
        last_seen: u64,
    },
    TeeSignatureInvalid(String),
    InvalidShardPath(String),
    MethodNotAllowed(ShardHttpMethod),
    ShardNotFound(u16),
    ShardIntegrityFailed(String),
    AnonymitySetTooSmall {
        provided: u32,
        minimum: u32,
    },
    ClockRollbackRejected {
        decrypted_at: u64,
        flushed_at: u64,
    },
}

impl fmt::Display for DataboxBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMediaType(m) => write!(f, "unsupported media type '{m}'"),
            Self::MalformedTrig(msg) => write!(f, "malformed Solid TriG payload: {msg}"),
            Self::MalformedJsonLd(msg) => write!(f, "malformed Solid JSON-LD payload: {msg}"),
            Self::MalformedQ42Payload(msg) => write!(f, "malformed .q42 NQuin48 payload: {msg}"),
            Self::ShaclViolation(msg) => write!(f, "SHACL validation failure: {msg}"),
            Self::NonHumanCentricNomenclature(msg) => write!(f, "nomenclature policy violation: {msg}"),
            Self::OwlThingHumanTypingRejected(msg) => {
                write!(f, "SHACL Non-owl:Thing human-typing violation: {msg}")
            }
            Self::RawTemplateExportForbidden => {
                write!(f, "SHACL violation: rawTemplateExportPermitted must be false")
            }
            Self::InvalidDidQi(did) => write!(f, "invalid did:qi identifier '{did}'"),
            Self::UnauthorizedGuardian(did) => {
                write!(f, "guardian '{did}' is not authorized for this Databox inbox")
            }
            Self::MonotonicReplayRejected {
                device_uuid,
                counter,
                last_seen,
            } => write!(
                f,
                "monotonic counter replay on device '{device_uuid}': counter {counter} <= last_seen {last_seen}"
            ),
            Self::TeeSignatureInvalid(msg) => write!(f, "TEE co-signature invalid: {msg}"),
            Self::InvalidShardPath(p) => write!(f, "invalid shard endpoint path '{p}'"),
            Self::MethodNotAllowed(m) => write!(f, "HTTP method {m:?} not allowed on read-only shard"),
            Self::ShardNotFound(id) => write!(f, "shard {id:03x} not provisioned"),
            Self::ShardIntegrityFailed(msg) => write!(f, "shard integrity check failed: {msg}"),
            Self::AnonymitySetTooSmall { provided, minimum } => {
                write!(f, "K-anonymity set {provided} < required minimum {minimum}")
            }
            Self::ClockRollbackRejected {
                decrypted_at,
                flushed_at,
            } => write!(
                f,
                "clock rollback rejected: flushed_at ({flushed_at}) < decrypted_at ({decrypted_at})"
            ),
        }
    }
}

impl std::error::Error for DataboxBridgeError {}

/// Validate canonical `did:qi:z<base58btc>` syntax fail-closed.
pub fn is_valid_did_qi(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:qi:z") else {
        return false;
    };
    !rest.is_empty()
        && rest.bytes().all(|b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

fn validate_no_owl_thing_human_typing(
    subject_iri: &str,
    rdf_types: &[String],
    properties: &[(String, String)],
) -> Result<(), DataboxBridgeError> {
    let has_owl_thing = rdf_types.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower == "owl:thing" || lower == "http://www.w3.org/2002/07/owl#thing"
    });
    if has_owl_thing {
        let human_type = rdf_types.iter().any(|t| is_non_thing_human_or_living_class(t));
        let human_subj = is_non_thing_human_or_living_class(subject_iri);
        let human_prop = properties.iter().any(|(k, v)| {
            is_non_thing_human_or_living_class(k) || is_non_thing_human_or_living_class(v)
        });
        if human_type || human_subj || human_prop {
            return Err(DataboxBridgeError::OwlThingHumanTypingRejected(format!(
                "subject '{subject_iri}' combines owl:Thing with human/living-entity semantics"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Lossless Solid TriG / JSON-LD <-> .q42 (NQuin48) Content-Negotiation Mapper
// ---------------------------------------------------------------------------

/// Canonical lossless domain record for physical anchor manifests & custody events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorCustodyManifestRecord {
    pub graph_iri: String,
    pub subject_iri: String,
    pub rdf_types: Vec<String>,
    pub custody_state: Option<String>,
    pub custodian_did: Option<String>,
    pub anchor_commitment_hex: Option<String>,
    pub shard_id_12bit: Option<u16>,
    pub fec_codec: Option<String>,
    pub sync_coset_hex: Option<String>,
    pub sensitivity: SensitivityClass,
    pub routing_lane: PermissiveRoutingLane,
    pub lamport_clock: u32,
    pub payload_u32: u32,
    pub extra_properties: BTreeMap<String, String>,
}

impl AnchorCustodyManifestRecord {
    pub fn validate(&self) -> Result<(), DataboxBridgeError> {
        if self.graph_iri.trim().is_empty() || self.subject_iri.trim().is_empty() {
            return Err(DataboxBridgeError::ShaclViolation(
                "graph_iri and subject_iri must be non-empty".to_string(),
            ));
        }
        if self.rdf_types.is_empty() {
            return Err(DataboxBridgeError::ShaclViolation(
                "at least one rdf:type is required".to_string(),
            ));
        }
        validate_human_centric_nomenclature(&self.graph_iri)
            .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        validate_human_centric_nomenclature(&self.subject_iri)
            .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        for t in &self.rdf_types {
            validate_human_centric_nomenclature(t)
                .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        }
        if let Some(did) = &self.custodian_did {
            if !is_valid_did_qi(did) {
                return Err(DataboxBridgeError::InvalidDidQi(did.clone()));
            }
        }
        if let Some(shard) = self.shard_id_12bit {
            if shard > KANON_MAX_SHARD_ID {
                return Err(DataboxBridgeError::ShaclViolation(format!(
                    "shard_id_12bit {shard} exceeds 12-bit max {KANON_MAX_SHARD_ID}"
                )));
            }
        }
        let pairs: Vec<(String, String)> = self
            .extra_properties
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        validate_no_owl_thing_human_typing(&self.subject_iri, &self.rdf_types, &pairs)?;
        for (k, v) in &self.extra_properties {
            validate_human_centric_nomenclature(k)
                .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
            validate_human_centric_nomenclature(v)
                .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        }
        Ok(())
    }

    /// Encode to canonical Solid TriG (`application/trig`).
    pub fn to_trig(&self) -> Result<String, DataboxBridgeError> {
        self.validate()?;
        let mut out = String::new();
        out.push_str("@prefix rdf: <");
        out.push_str(NS_RDF);
        out.push_str("> .\n@prefix xsd: <");
        out.push_str(NS_XSD);
        out.push_str("> .\n@prefix anchor: <");
        out.push_str(NS_ANCHOR);
        out.push_str("> .\n@prefix custody: <");
        out.push_str(NS_CUSTODY);
        out.push_str("> .\n\n");

        out.push('<');
        out.push_str(&escape_iri(&self.graph_iri));
        out.push_str("> {\n");
        out.push_str("  <");
        out.push_str(&escape_iri(&self.subject_iri));
        out.push_str("> rdf:type ");
        for (idx, ty) in self.rdf_types.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&format_iri_or_qname(ty));
        }

        if let Some(st) = &self.custody_state {
            out.push_str(" ;\n    custody:custodyState ");
            out.push_str(&format_iri_or_qname(st));
        }

        let mut emit_lit = |pred: &str, val: &str, dtype: Option<&str>| {
            out.push_str(" ;\n    ");
            out.push_str(pred);
            out.push_str(" \"");
            out.push_str(&escape_str(val));
            out.push('"');
            if let Some(dt) = dtype {
                out.push_str("^^");
                out.push_str(dt);
            }
        };

        if let Some(did) = &self.custodian_did {
            emit_lit("custody:custodianDid", did, None);
        }
        if let Some(comm) = &self.anchor_commitment_hex {
            emit_lit("custody:anchorCommitment", comm, None);
        }
        if let Some(shard) = self.shard_id_12bit {
            emit_lit("anchor:shardId12Bit", &shard.to_string(), Some("xsd:integer"));
        }
        if let Some(fec) = &self.fec_codec {
            emit_lit("anchor:fecCodec", fec, None);
        }
        if let Some(coset) = &self.sync_coset_hex {
            emit_lit("anchor:syncCosetHex", coset, None);
        }

        emit_lit(
            "custody:sensitivityClass",
            match self.sensitivity {
                SensitivityClass::Public => "Public",
                SensitivityClass::Restricted => "Restricted",
                SensitivityClass::Classified => "Classified",
            },
            None,
        );
        emit_lit(
            "custody:routingLane",
            match self.routing_lane {
                PermissiveRoutingLane::Passthrough => "Passthrough",
                PermissiveRoutingLane::EnforcePermissiveCommons => "EnforcePermissiveCommons",
                PermissiveRoutingLane::EnforceBilateralMicroCommons => {
                    "EnforceBilateralMicroCommons"
                }
                PermissiveRoutingLane::Spatial => "Spatial",
            },
            None,
        );
        emit_lit(
            "custody:lamportClock",
            &self.lamport_clock.to_string(),
            Some("xsd:integer"),
        );
        emit_lit(
            "custody:payloadU32",
            &self.payload_u32.to_string(),
            Some("xsd:integer"),
        );

        for (k, v) in &self.extra_properties {
            emit_lit(&format_iri_or_qname(k), v, None);
        }
        out.push_str(" .\n}\n");
        Ok(out)
    }

    /// Decode from Solid TriG (`application/trig`).
    pub fn from_trig(trig: &str) -> Result<Self, DataboxBridgeError> {
        let open_brace = trig
            .find('{')
            .ok_or_else(|| DataboxBridgeError::MalformedTrig("missing '{' graph block".into()))?;
        let close_brace = trig
            .rfind('}')
            .ok_or_else(|| DataboxBridgeError::MalformedTrig("missing '}' graph block".into()))?;
        if close_brace <= open_brace {
            return Err(DataboxBridgeError::MalformedTrig("invalid brace ordering".into()));
        }

        let header = &trig[..open_brace];
        let prefixes = parse_trig_prefixes(header);
        let graph_raw = header
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('@'))
            .map(str::trim)
            .ok_or_else(|| DataboxBridgeError::MalformedTrig("missing graph IRI".into()))?;
        let graph_iri = expand_term(graph_raw, &prefixes)?;

        let body = trig[open_brace + 1..close_brace].trim();
        let body = body.strip_suffix('.').unwrap_or(body).trim();
        let clauses = split_top_level(body, ';')?;
        if clauses.is_empty() {
            return Err(DataboxBridgeError::MalformedTrig("empty graph body".into()));
        }

        let (subject_tok, first_pred_obj) = split_first_ws(&clauses[0])
            .ok_or_else(|| DataboxBridgeError::MalformedTrig("missing subject".into()))?;
        let subject_iri = expand_term(subject_tok, &prefixes)?;

        let mut rec = AnchorCustodyManifestRecord {
            graph_iri,
            subject_iri,
            rdf_types: Vec::new(),
            custody_state: None,
            custodian_did: None,
            anchor_commitment_hex: None,
            shard_id_12bit: None,
            fec_codec: None,
            sync_coset_hex: None,
            sensitivity: SensitivityClass::Public,
            routing_lane: PermissiveRoutingLane::EnforcePermissiveCommons,
            lamport_clock: 0,
            payload_u32: 0,
            extra_properties: BTreeMap::new(),
        };

        let mut apply_pair = |pred_raw: &str, obj_raw: &str| -> Result<(), DataboxBridgeError> {
            let pred = if pred_raw == "a" {
                "rdf:type".to_string()
            } else {
                compact_iri(&expand_term(pred_raw, &prefixes)?)
            };
            if pred == "rdf:type" {
                for item in split_top_level(obj_raw, ',')? {
                    let expanded = expand_term(item.trim(), &prefixes)?;
                    rec.rdf_types.push(compact_iri(&expanded));
                }
                return Ok(());
            }

            let val = parse_trig_object(obj_raw, &prefixes)?;
            match pred.as_str() {
                "custody:custodyState" => rec.custody_state = Some(compact_iri(&val)),
                "custody:custodianDid" => rec.custodian_did = Some(val),
                "custody:anchorCommitment" => rec.anchor_commitment_hex = Some(val),
                "anchor:shardId12Bit" => {
                    let parsed: u16 = val.parse().map_err(|_| {
                        DataboxBridgeError::MalformedTrig("invalid integer shardId12Bit".into())
                    })?;
                    rec.shard_id_12bit = Some(parsed);
                }
                "anchor:fecCodec" => rec.fec_codec = Some(val),
                "anchor:syncCosetHex" => rec.sync_coset_hex = Some(val),
                "custody:sensitivityClass" => {
                    rec.sensitivity = match val.as_str() {
                        "Public" => SensitivityClass::Public,
                        "Restricted" => SensitivityClass::Restricted,
                        "Classified" => SensitivityClass::Classified,
                        _ => {
                            return Err(DataboxBridgeError::MalformedTrig(format!(
                                "invalid sensitivityClass '{val}'"
                            )))
                        }
                    };
                }
                "custody:routingLane" => {
                    rec.routing_lane = match val.as_str() {
                        "Passthrough" => PermissiveRoutingLane::Passthrough,
                        "EnforcePermissiveCommons" => {
                            PermissiveRoutingLane::EnforcePermissiveCommons
                        }
                        "EnforceBilateralMicroCommons" => {
                            PermissiveRoutingLane::EnforceBilateralMicroCommons
                        }
                        "Spatial" => PermissiveRoutingLane::Spatial,
                        _ => {
                            return Err(DataboxBridgeError::MalformedTrig(format!(
                                "invalid routingLane '{val}'"
                            )))
                        }
                    };
                }
                "custody:lamportClock" => {
                    rec.lamport_clock = val.parse().map_err(|_| {
                        DataboxBridgeError::MalformedTrig("invalid integer lamportClock".into())
                    })?;
                }
                "custody:payloadU32" => {
                    rec.payload_u32 = val.parse().map_err(|_| {
                        DataboxBridgeError::MalformedTrig("invalid integer payloadU32".into())
                    })?;
                }
                _ => {
                    rec.extra_properties.insert(pred, val);
                }
            }
            Ok(())
        };

        let (p0, o0) = split_first_ws(first_pred_obj.trim())
            .ok_or_else(|| DataboxBridgeError::MalformedTrig("missing predicate/object".into()))?;
        apply_pair(p0, o0)?;
        for clause in &clauses[1..] {
            let trimmed = clause.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (p, o) = split_first_ws(trimmed).ok_or_else(|| {
                DataboxBridgeError::MalformedTrig(format!("invalid clause '{trimmed}'"))
            })?;
            apply_pair(p, o)?;
        }

        rec.validate()?;
        Ok(rec)
    }

    /// Encode to canonical Solid JSON-LD (`application/ld+json`).
    pub fn to_json_ld(&self) -> Result<String, DataboxBridgeError> {
        self.validate()?;
        let mut s = String::from("{\n");
        s.push_str("  \"@context\": {\n");
        s.push_str("    \"rdf\": \"http://www.w3.org/1999/02/22-rdf-syntax-ns#\",\n");
        s.push_str("    \"xsd\": \"http://www.w3.org/2001/XMLSchema#\",\n");
        s.push_str("    \"anchor\": \"https://ns.webcivics.net/physical-anchor#\",\n");
        s.push_str("    \"custody\": \"https://ns.webcivics.net/custody#\"\n");
        s.push_str("  },\n");
        s.push_str("  \"@id\": \"");
        s.push_str(&escape_str(&self.graph_iri));
        s.push_str("\",\n  \"@graph\": [\n    {\n");
        s.push_str("      \"@id\": \"");
        s.push_str(&escape_str(&self.subject_iri));
        s.push_str("\",\n      \"@type\": [");
        for (i, ty) in self.rdf_types.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push('"');
            s.push_str(&escape_str(ty));
            s.push('"');
        }
        s.push(']');

        let mut push_kv = |k: &str, v_json: &str| {
            s.push_str(",\n      \"");
            s.push_str(&escape_str(k));
            s.push_str("\": ");
            s.push_str(v_json);
        };

        if let Some(st) = &self.custody_state {
            push_kv("custody:custodyState", &json_quote(st));
        }
        if let Some(did) = &self.custodian_did {
            push_kv("custody:custodianDid", &json_quote(did));
        }
        if let Some(comm) = &self.anchor_commitment_hex {
            push_kv("custody:anchorCommitment", &json_quote(comm));
        }
        if let Some(shard) = self.shard_id_12bit {
            push_kv("anchor:shardId12Bit", &shard.to_string());
        }
        if let Some(fec) = &self.fec_codec {
            push_kv("anchor:fecCodec", &json_quote(fec));
        }
        if let Some(coset) = &self.sync_coset_hex {
            push_kv("anchor:syncCosetHex", &json_quote(coset));
        }
        push_kv(
            "custody:sensitivityClass",
            &json_quote(match self.sensitivity {
                SensitivityClass::Public => "Public",
                SensitivityClass::Restricted => "Restricted",
                SensitivityClass::Classified => "Classified",
            }),
        );
        push_kv(
            "custody:routingLane",
            &json_quote(match self.routing_lane {
                PermissiveRoutingLane::Passthrough => "Passthrough",
                PermissiveRoutingLane::EnforcePermissiveCommons => "EnforcePermissiveCommons",
                PermissiveRoutingLane::EnforceBilateralMicroCommons => {
                    "EnforceBilateralMicroCommons"
                }
                PermissiveRoutingLane::Spatial => "Spatial",
            }),
        );
        push_kv("custody:lamportClock", &self.lamport_clock.to_string());
        push_kv("custody:payloadU32", &self.payload_u32.to_string());

        for (k, v) in &self.extra_properties {
            push_kv(k, &json_quote(v));
        }
        s.push_str("\n    }\n  ]\n}\n");
        Ok(s)
    }

    /// Decode from Solid JSON-LD (`application/ld+json`).
    pub fn from_json_ld(json_ld: &str) -> Result<Self, DataboxBridgeError> {
        let root = parse_json_value(json_ld)
            .map_err(DataboxBridgeError::MalformedJsonLd)?;
        let JsonVal::Object(top) = root else {
            return Err(DataboxBridgeError::MalformedJsonLd(
                "expected top-level JSON object".into(),
            ));
        };
        let graph_iri = json_get_str(&top, "@id")
            .ok_or_else(|| DataboxBridgeError::MalformedJsonLd("missing top-level @id".into()))?
            .to_string();
        let graph_arr = match top.get("@graph") {
            Some(JsonVal::Array(a)) if !a.is_empty() => a,
            _ => {
                return Err(DataboxBridgeError::MalformedJsonLd(
                    "missing non-empty @graph array".into(),
                ))
            }
        };
        let JsonVal::Object(node) = &graph_arr[0] else {
            return Err(DataboxBridgeError::MalformedJsonLd(
                "@graph[0] must be an object".into(),
            ));
        };
        let subject_iri = json_get_str(node, "@id")
            .ok_or_else(|| DataboxBridgeError::MalformedJsonLd("missing @graph[0].@id".into()))?
            .to_string();
        let rdf_types = match node.get("@type") {
            Some(JsonVal::Array(arr)) => arr
                .iter()
                .filter_map(|v| match v {
                    JsonVal::Str(s) => Some(compact_iri(s)),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            Some(JsonVal::Str(s)) => vec![compact_iri(s)],
            _ => {
                return Err(DataboxBridgeError::MalformedJsonLd(
                    "missing @graph[0].@type".into(),
                ))
            }
        };

        let sensitivity = match json_get_str(node, "custody:sensitivityClass") {
            Some("Public") | None => SensitivityClass::Public,
            Some("Restricted") => SensitivityClass::Restricted,
            Some("Classified") => SensitivityClass::Classified,
            Some(other) => {
                return Err(DataboxBridgeError::MalformedJsonLd(format!(
                    "invalid sensitivityClass '{other}'"
                )))
            }
        };
        let routing_lane = match json_get_str(node, "custody:routingLane") {
            Some("Passthrough") => PermissiveRoutingLane::Passthrough,
            Some("EnforcePermissiveCommons") | None => {
                PermissiveRoutingLane::EnforcePermissiveCommons
            }
            Some("EnforceBilateralMicroCommons") => {
                PermissiveRoutingLane::EnforceBilateralMicroCommons
            }
            Some("Spatial") => PermissiveRoutingLane::Spatial,
            Some(other) => {
                return Err(DataboxBridgeError::MalformedJsonLd(format!(
                    "invalid routingLane '{other}'"
                )))
            }
        };

        let mut extra_properties = BTreeMap::new();
        for (k, v) in node {
            if matches!(
                k.as_str(),
                "@id"
                    | "@type"
                    | "custody:custodyState"
                    | "custody:custodianDid"
                    | "custody:anchorCommitment"
                    | "anchor:shardId12Bit"
                    | "anchor:fecCodec"
                    | "anchor:syncCosetHex"
                    | "custody:sensitivityClass"
                    | "custody:routingLane"
                    | "custody:lamportClock"
                    | "custody:payloadU32"
            ) {
                continue;
            }
            let val_str = match v {
                JsonVal::Str(s) => s.clone(),
                JsonVal::Num(n) => n.to_string(),
                JsonVal::Bool(b) => b.to_string(),
                _ => {
                    return Err(DataboxBridgeError::MalformedJsonLd(format!(
                        "unsupported property value type for '{k}'"
                    )))
                }
            };
            extra_properties.insert(compact_iri(k), val_str);
        }

        let rec = AnchorCustodyManifestRecord {
            graph_iri,
            subject_iri,
            rdf_types,
            custody_state: json_get_str(node, "custody:custodyState").map(compact_iri),
            custodian_did: json_get_str(node, "custody:custodianDid").map(str::to_string),
            anchor_commitment_hex: json_get_str(node, "custody:anchorCommitment")
                .map(str::to_string),
            shard_id_12bit: match node.get("anchor:shardId12Bit") {
                Some(JsonVal::Num(n)) if *n >= 0 && *n <= u16::MAX as i64 => Some(*n as u16),
                Some(_) => {
                    return Err(DataboxBridgeError::MalformedJsonLd(
                        "invalid anchor:shardId12Bit".into(),
                    ))
                }
                None => None,
            },
            fec_codec: json_get_str(node, "anchor:fecCodec").map(str::to_string),
            sync_coset_hex: json_get_str(node, "anchor:syncCosetHex").map(str::to_string),
            sensitivity,
            routing_lane,
            lamport_clock: json_get_u64(node, "custody:lamportClock").unwrap_or(0) as u32,
            payload_u32: json_get_u64(node, "custody:payloadU32").unwrap_or(0) as u32,
            extra_properties,
        };
        rec.validate()?;
        Ok(rec)
    }

    /// Encode to lossless `.q42` (`NQuin48` + deterministic lexicon frame) bytes.
    pub fn to_q42_mapped_bytes(&self) -> Result<Q42MappedRecord, DataboxBridgeError> {
        self.validate()?;
        let graph_hash = q_hash(&self.graph_iri);
        let subj_hash = q_hash(&self.subject_iri);
        let ctx = pack_context(graph_hash, self.sensitivity);
        let meta = pack_metadata(self.routing_lane, self.lamport_clock, self.payload_u32);

        let mut quins = Vec::new();
        let mut lexicon = BTreeMap::<u64, String>::new();
        lexicon.insert(graph_hash, self.graph_iri.clone());
        lexicon.insert(subj_hash, self.subject_iri.clone());

        let mut push_quad = |pred_iri: &str, opcode: u8, obj_val: &str| {
            let obj_hash = q_hash(obj_val);
            lexicon.insert(q_hash(pred_iri), pred_iri.to_string());
            lexicon.insert(obj_hash, obj_val.to_string());
            quins.push(NQuin::new(
                subj_hash,
                pack_predicate(pred_iri, opcode, false),
                obj_hash,
                ctx,
                meta,
            ));
        };

        for ty in &self.rdf_types {
            push_quad("rdf:type", OP_PERMIT, ty);
        }
        if let Some(st) = &self.custody_state {
            push_quad("custody:custodyState", OP_OBLIGATE, st);
        }
        if let Some(did) = &self.custodian_did {
            push_quad("custody:custodianDid", OP_OBLIGATE, did);
        }
        if let Some(comm) = &self.anchor_commitment_hex {
            push_quad("custody:anchorCommitment", OP_OBLIGATE, comm);
        }
        if let Some(shard) = self.shard_id_12bit {
            push_quad("anchor:shardId12Bit", OP_PERMIT, &shard.to_string());
        }
        if let Some(fec) = &self.fec_codec {
            push_quad("anchor:fecCodec", OP_PERMIT, fec);
        }
        if let Some(coset) = &self.sync_coset_hex {
            push_quad("anchor:syncCosetHex", OP_PERMIT, coset);
        }
        for (k, v) in &self.extra_properties {
            push_quad(k, OP_PERMIT, v);
        }

        let mapped = Q42MappedRecord {
            graph_iri: self.graph_iri.clone(),
            subject_iri: self.subject_iri.clone(),
            quins,
            lexicon,
        };
        Ok(mapped)
    }

    /// Decode losslessly from a [`Q42MappedRecord`] verifying every 48-byte `NQuin` XOR parity.
    pub fn from_q42_mapped(mapped: &Q42MappedRecord) -> Result<Self, DataboxBridgeError> {
        if mapped.quins.is_empty() {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "Q42MappedRecord has zero NQuins".into(),
            ));
        }
        let first = &mapped.quins[0];
        if !first.verify_parity() {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "primary NQuin failed XOR parity check".into(),
            ));
        }
        let mut rec = AnchorCustodyManifestRecord {
            graph_iri: mapped.graph_iri.clone(),
            subject_iri: mapped.subject_iri.clone(),
            rdf_types: Vec::new(),
            custody_state: None,
            custodian_did: None,
            anchor_commitment_hex: None,
            shard_id_12bit: None,
            fec_codec: None,
            sync_coset_hex: None,
            sensitivity: first.sensitivity(),
            routing_lane: first.routing_lane(),
            lamport_clock: ((first.metadata >> 32) & 0x1FFF_FFFF) as u32,
            payload_u32: (first.metadata & 0xFFFF_FFFF) as u32,
            extra_properties: BTreeMap::new(),
        };

        let pred_candidates = [
            "rdf:type",
            "custody:custodyState",
            "custody:custodianDid",
            "custody:anchorCommitment",
            "anchor:shardId12Bit",
            "anchor:fecCodec",
            "anchor:syncCosetHex",
        ];

        for q in &mapped.quins {
            if !q.verify_parity() {
                return Err(DataboxBridgeError::MalformedQ42Payload(
                    "NQuin failed XOR parity verification".into(),
                ));
            }
            let obj_str = mapped.lexicon.get(&q.object).ok_or_else(|| {
                DataboxBridgeError::MalformedQ42Payload(format!(
                    "missing lexicon entry for object token {:#018x}",
                    q.object
                ))
            })?;

            let mut matched_pred = None;
            for cand in pred_candidates {
                let p_perm = pack_predicate(cand, OP_PERMIT, false);
                let p_ob = pack_predicate(cand, OP_OBLIGATE, false);
                if q.predicate == p_perm || q.predicate == p_ob {
                    matched_pred = Some(cand.to_string());
                    break;
                }
            }
            if matched_pred.is_none() {
                for cand in mapped.lexicon.values() {
                    let p_perm = pack_predicate(cand, q.opcode(), false);
                    if q.predicate == p_perm {
                        matched_pred = Some(cand.clone());
                        break;
                    }
                }
            }
            let pred = matched_pred.ok_or_else(|| {
                DataboxBridgeError::MalformedQ42Payload(format!(
                    "unresolved predicate token {:#018x}",
                    q.predicate
                ))
            })?;

            match pred.as_str() {
                "rdf:type" => rec.rdf_types.push(obj_str.clone()),
                "custody:custodyState" => rec.custody_state = Some(obj_str.clone()),
                "custody:custodianDid" => rec.custodian_did = Some(obj_str.clone()),
                "custody:anchorCommitment" => rec.anchor_commitment_hex = Some(obj_str.clone()),
                "anchor:shardId12Bit" => {
                    let parsed: u16 = obj_str.parse().map_err(|_| {
                        DataboxBridgeError::MalformedQ42Payload(
                            "invalid shardId12Bit integer".into(),
                        )
                    })?;
                    rec.shard_id_12bit = Some(parsed);
                }
                "anchor:fecCodec" => rec.fec_codec = Some(obj_str.clone()),
                "anchor:syncCosetHex" => rec.sync_coset_hex = Some(obj_str.clone()),
                other => {
                    rec.extra_properties
                        .insert(other.to_string(), obj_str.clone());
                }
            }
        }

        rec.validate()?;
        Ok(rec)
    }
}

/// Lossless `.q42` (`NQuin48`) bundle pairing 48-byte parity-verified quads with exact string lexicon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Q42MappedRecord {
    pub graph_iri: String,
    pub subject_iri: String,
    pub quins: Vec<NQuin>,
    pub lexicon: BTreeMap<u64, String>,
}

impl Q42MappedRecord {
    /// Serialize to binary `.q42` mapped wire format (`Q42M` v1 + NQuin48s + lexicon + CRC-32C).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut body = Vec::new();
        push_len_str(&mut body, &self.graph_iri);
        push_len_str(&mut body, &self.subject_iri);
        body.extend_from_slice(&(self.quins.len() as u32).to_le_bytes());
        for q in &self.quins {
            body.extend_from_slice(&q.to_le_bytes());
        }
        body.extend_from_slice(&(self.lexicon.len() as u32).to_le_bytes());
        for (k, v) in &self.lexicon {
            body.extend_from_slice(&k.to_le_bytes());
            push_len_str(&mut body, v);
        }
        let crc = crc32c_bytes(&body);

        let mut out = Vec::with_capacity(10 + body.len());
        out.extend_from_slice(&Q42_MAPPED_RECORD_MAGIC);
        out.extend_from_slice(&Q42_MAPPED_RECORD_VERSION.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Deserialize from binary `.q42` mapped wire format verifying magic, CRC-32C, and NQuin parity.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DataboxBridgeError> {
        if bytes.len() < 10 {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "buffer shorter than 10-byte Q42M header".into(),
            ));
        }
        if bytes[0..4] != Q42_MAPPED_RECORD_MAGIC {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "invalid Q42M magic".into(),
            ));
        }
        let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        if ver != Q42_MAPPED_RECORD_VERSION {
            return Err(DataboxBridgeError::MalformedQ42Payload(format!(
                "unsupported Q42M version {ver}"
            )));
        }
        let expected_crc = u32::from_le_bytes(bytes[6..10].try_into().unwrap());
        let body = &bytes[10..];
        if crc32c_bytes(body) != expected_crc {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "Q42M payload CRC-32C mismatch".into(),
            ));
        }

        let mut cur = 0usize;
        let graph_iri = read_len_str(body, &mut cur)?;
        let subject_iri = read_len_str(body, &mut cur)?;
        let quin_count = read_u32(body, &mut cur)? as usize;
        let mut quins = Vec::with_capacity(quin_count);
        for _ in 0..quin_count {
            if cur + 48 > body.len() {
                return Err(DataboxBridgeError::MalformedQ42Payload(
                    "truncated NQuin48 entry".into(),
                ));
            }
            let raw: [u8; 48] = body[cur..cur + 48].try_into().unwrap();
            cur += 48;
            let q = NQuin::from_le_bytes(&raw);
            if !q.verify_parity() {
                return Err(DataboxBridgeError::MalformedQ42Payload(
                    "corrupted NQuin48 XOR parity".into(),
                ));
            }
            quins.push(q);
        }
        let lex_count = read_u32(body, &mut cur)? as usize;
        let mut lexicon = BTreeMap::new();
        for _ in 0..lex_count {
            let k = read_u64(body, &mut cur)?;
            let v = read_len_str(body, &mut cur)?;
            lexicon.insert(k, v);
        }
        if cur != body.len() {
            return Err(DataboxBridgeError::MalformedQ42Payload(
                "trailing bytes in Q42M payload".into(),
            ));
        }

        Ok(Self {
            graph_iri,
            subject_iri,
            quins,
            lexicon,
        })
    }

    /// Encode the primary `NQuin` into W3C CBOR-LD (`0xD9 0x05 0x01`, 74 bytes).
    pub fn encode_primary_cbor_ld(&self) -> Result<[u8; CBOR_LD_QUIN_WIRE_SIZE], DataboxBridgeError> {
        let first = self.quins.first().ok_or_else(|| {
            DataboxBridgeError::MalformedQ42Payload("missing primary NQuin".into())
        })?;
        let mut out = [0u8; CBOR_LD_QUIN_WIRE_SIZE];
        encode_quin_cbor_ld_zero_heap(first, &mut out)
            .map_err(|e| DataboxBridgeError::MalformedQ42Payload(e.to_string()))?;
        Ok(out)
    }

    /// Decode and parity-verify a 74-byte W3C CBOR-LD `NQuin` frame.
    pub fn decode_primary_cbor_ld(bytes: &[u8]) -> Result<NQuin, DataboxBridgeError> {
        decode_quin_cbor_ld_zero_heap(bytes)
            .map_err(|e| DataboxBridgeError::MalformedQ42Payload(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// 2. `/public/shards/{000..fff}.q42` Read-Only K-Anonymous Shard Endpoint
// ---------------------------------------------------------------------------

/// Parse and strictly validate `/public/shards/{000..fff}.q42` returning the 12-bit shard ID.
pub fn parse_shard_endpoint_path(path: &str) -> Result<u16, DataboxBridgeError> {
    if path.len() != KANON_SHARD_PATH_LEN || !path.starts_with("/public/shards/") || !path.ends_with(".q42") {
        return Err(DataboxBridgeError::InvalidShardPath(path.to_string()));
    }
    let hex = &path[15..18];
    if !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(DataboxBridgeError::InvalidShardPath(path.to_string()));
    }
    u16::from_str_radix(hex, 16)
        .map_err(|_| DataboxBridgeError::InvalidShardPath(path.to_string()))
}

/// Verified metadata parsed from a `Q42KSH01` 64-byte aligned shard header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedShardHeader {
    pub version: u16,
    pub shard_id: u16,
    pub entry_count: u32,
    pub min_k_anonymity: u32,
    pub flags: u32,
    pub payload_crc32c: u32,
}

/// Validate a raw `Q42KSH01` shard volume buffer fail-closed.
pub fn validate_kanon_shard_bytes(
    expected_shard_id: u16,
    bytes: &[u8],
) -> Result<VerifiedShardHeader, DataboxBridgeError> {
    if expected_shard_id > KANON_MAX_SHARD_ID {
        return Err(DataboxBridgeError::InvalidShardPath(format!(
            "shard_id {expected_shard_id} out of 12-bit range"
        )));
    }
    if bytes.len() < KANON_SHARD_HEADER_BYTES || bytes.len() % KANON_SHARD_ALIGN != 0 {
        return Err(DataboxBridgeError::ShardIntegrityFailed(
            "shard length must be >= 64 and a multiple of 64 bytes".into(),
        ));
    }
    if bytes[0..8] != KANON_SHARD_MAGIC {
        return Err(DataboxBridgeError::ShardIntegrityFailed(
            "invalid shard magic (expected Q42KSH01)".into(),
        ));
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != KANON_SHARD_VERSION {
        return Err(DataboxBridgeError::ShardIntegrityFailed(format!(
            "unsupported shard version {version}"
        )));
    }
    let shard_id = u16::from_le_bytes([bytes[10], bytes[11]]);
    if shard_id != expected_shard_id {
        return Err(DataboxBridgeError::ShardIntegrityFailed(format!(
            "shard header id {shard_id:#05x} != requested {expected_shard_id:#05x}"
        )));
    }
    let entry_count = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let min_k_anonymity = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let flags = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    let payload_crc32c = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
    if bytes[28..64].iter().any(|&b| b != 0) {
        return Err(DataboxBridgeError::ShardIntegrityFailed(
            "non-zero reserved header bytes".into(),
        ));
    }
    if min_k_anonymity < KANON_MIN_ANONYMITY_SET {
        return Err(DataboxBridgeError::AnonymitySetTooSmall {
            provided: min_k_anonymity,
            minimum: KANON_MIN_ANONYMITY_SET,
        });
    }
    if entry_count < min_k_anonymity {
        return Err(DataboxBridgeError::AnonymitySetTooSmall {
            provided: entry_count,
            minimum: min_k_anonymity,
        });
    }
    let expected_len = KANON_SHARD_HEADER_BYTES + (entry_count as usize) * KANON_SHARD_ENTRY_BYTES;
    if bytes.len() != expected_len {
        return Err(DataboxBridgeError::ShardIntegrityFailed(format!(
            "shard byte length {} != expected {expected_len}",
            bytes.len()
        )));
    }
    let actual_crc = crc32c_bytes(&bytes[KANON_SHARD_HEADER_BYTES..]);
    if actual_crc != payload_crc32c {
        return Err(DataboxBridgeError::ShardIntegrityFailed(format!(
            "shard CRC-32C mismatch: header {payload_crc32c:#010x} != actual {actual_crc:#010x}"
        )));
    }
    Ok(VerifiedShardHeader {
        version,
        shard_id,
        entry_count,
        min_k_anonymity,
        flags,
        payload_crc32c,
    })
}

/// Helper to construct a valid `Q42KSH01` 12-bit K-anonymous shard padded to `>= min_k` entries.
pub fn build_kanon_shard_bytes(
    shard_id: u16,
    real_entries: &[(u8, [u8; 16], [u8; 32], u32)],
    min_k: u32,
) -> Result<Vec<u8>, DataboxBridgeError> {
    if shard_id > KANON_MAX_SHARD_ID {
        return Err(DataboxBridgeError::InvalidShardPath(format!(
            "shard_id {shard_id} out of range"
        )));
    }
    if min_k < KANON_MIN_ANONYMITY_SET {
        return Err(DataboxBridgeError::AnonymitySetTooSmall {
            provided: min_k,
            minimum: KANON_MIN_ANONYMITY_SET,
        });
    }
    let total_entries = (real_entries.len() as u32).max(min_k);
    let mut records = Vec::with_capacity(total_entries as usize);

    for &(kind, anchor_bytes, route_pointer_hash, epoch_id) in real_entries {
        if kind != KANON_ANCHOR_KIND_ANCHOR_128 && kind != KANON_ANCHOR_KIND_ANCHOR_92 {
            return Err(DataboxBridgeError::ShardIntegrityFailed(format!(
                "invalid real anchor kind {kind}"
            )));
        }
        let mut entry = [0u8; KANON_SHARD_ENTRY_BYTES];
        entry[0..16].copy_from_slice(&anchor_bytes);
        entry[16..48].copy_from_slice(&route_pointer_hash);
        entry[48..52].copy_from_slice(&epoch_id.to_le_bytes());
        entry[54] = kind;
        records.push(entry);
    }

    let decoy_needed = (total_entries as usize).saturating_sub(records.len());
    for idx in 0..decoy_needed {
        let mut seed_in = Vec::with_capacity(32);
        seed_in.extend_from_slice(b"Q42KSH01-DECOY-V1");
        seed_in.extend_from_slice(&shard_id.to_le_bytes());
        seed_in.extend_from_slice(&(idx as u64).to_le_bytes());
        let d = sha256(&seed_in);
        let mut anchor_bytes = [0u8; 16];
        anchor_bytes.copy_from_slice(&d[0..16]);
        anchor_bytes[0] = (shard_id >> 4) as u8;
        anchor_bytes[1] = (((shard_id & 0x0F) as u8) << 4) | (anchor_bytes[1] & 0x0F);

        let mut rp_in = Vec::with_capacity(36);
        rp_in.extend_from_slice(&d);
        rp_in.extend_from_slice(b"RP");
        let route_pointer = sha256(&rp_in);

        let mut entry = [0u8; KANON_SHARD_ENTRY_BYTES];
        entry[0..16].copy_from_slice(&anchor_bytes);
        entry[16..48].copy_from_slice(&route_pointer);
        entry[54] = KANON_ANCHOR_KIND_DUMMY_DECOY;
        records.push(entry);
    }

    records.sort_by(|a, b| a[0..16].cmp(&b[0..16]));
    let mut payload = Vec::with_capacity(records.len() * KANON_SHARD_ENTRY_BYTES);
    for rec in &records {
        payload.extend_from_slice(rec);
    }
    let crc = crc32c_bytes(&payload);

    let mut out = Vec::with_capacity(KANON_SHARD_HEADER_BYTES + payload.len());
    let mut header = [0u8; KANON_SHARD_HEADER_BYTES];
    header[0..8].copy_from_slice(&KANON_SHARD_MAGIC);
    header[8..10].copy_from_slice(&KANON_SHARD_VERSION.to_le_bytes());
    header[10..12].copy_from_slice(&shard_id.to_le_bytes());
    header[12..16].copy_from_slice(&total_entries.to_le_bytes());
    header[16..20].copy_from_slice(&min_k.to_le_bytes());
    header[20..24].copy_from_slice(&(KANON_FLAG_SORTED_LEX | KANON_FLAG_K_PADDED).to_le_bytes());
    header[24..28].copy_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Read-only response returned by `/public/shards/{000..fff}.q42`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardEndpointResponse {
    pub status_code: u16,
    pub content_type: &'static str,
    pub cache_control: &'static str,
    pub allow_methods: &'static str,
    pub header: VerifiedShardHeader,
    /// `Some(bytes)` on `GET`, `None` on `HEAD`.
    pub body: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// 3. SHACL-Gated LDN Guardian Audit Inbox
// ---------------------------------------------------------------------------

/// Incoming Linked Data Notification carrying a responder TEE `DelayedStoreAndForwardAuditToken`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdnAuditNotification {
    pub notification_id: String,
    pub token_id: String,
    pub anvil_np64_device_uuid: String,
    pub responder_did: String,
    pub guardian_did: String,
    pub guardian_quorum_dids: Vec<String>,
    pub monotonic_counter: u64,
    pub epoch_subkey_id: String,
    pub capsule_id: String,
    pub capsule_digest_hex: String,
    pub decrypted_at_unix: u64,
    pub reconnected_at_unix: u64,
    pub unflushed_audit_age_hours: u64,
    pub tee_cosignature_hex: String,
    pub rdf_types: Vec<String>,
    pub subject_classes: Vec<String>,
    pub raw_template_export_permitted: bool,
    pub issuer_kind: Option<String>,
}

/// Signed acknowledgment receipt enabling `Anvil NP64` responder TEEs to lift their 72h audit lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataboxAuditFlushReceipt {
    pub flush_id: String,
    pub anvil_np64_device_uuid: String,
    pub guardian_did: String,
    pub acknowledged_token_ids: Vec<String>,
    pub flushed_at_unix: u64,
    pub databox_ack_signature: Vec<u8>,
    pub guardian_ed25519_pk: [u8; 32],
    pub overdue_beyond_72h_recorded: bool,
}

/// Guardian inbox audit entry (strictly contains zero shard-lookup telemetry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianInboxAuditRecord {
    pub notification_id: String,
    pub token_id: String,
    pub anvil_np64_device_uuid: String,
    pub responder_did: String,
    pub monotonic_counter: u64,
    pub flushed_at_unix: u64,
    pub overdue_beyond_72h: bool,
}

/// Encode the canonical `DATABOX-FLUSH-V1\0` payload matching `wellfair-core-q42`.
pub fn encode_databox_flush_payload(
    flush_id: &str,
    device_uuid: &str,
    guardian_did: &str,
    token_ids: &[String],
    flushed_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192 + token_ids.len() * 48);
    out.extend_from_slice(b"DATABOX-FLUSH-V1\0");
    push_len_str(&mut out, flush_id);
    push_len_str(&mut out, device_uuid);
    push_len_str(&mut out, guardian_did);
    out.extend_from_slice(&(token_ids.len() as u32).to_le_bytes());
    for id in token_ids {
        push_len_str(&mut out, id);
    }
    out.extend_from_slice(&flushed_at_unix.to_le_bytes());
    out
}

/// Encode the canonical `DelayedStoreAndForwardAuditToken` payload for TEE signature verification.
#[allow(clippy::too_many_arguments)]
pub fn encode_tee_audit_token_payload(
    token_id: &str,
    anvil_np64_device_uuid: &str,
    responder_did: &str,
    monotonic_counter: u64,
    epoch_subkey_id: &str,
    capsule_id: &str,
    capsule_digest: &[u8; 32],
    guardian_quorum_dids: &[String],
    decrypted_at_unix: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"TEE-AUDIT-TOKEN-V1\0");
    push_len_str(&mut out, token_id);
    push_len_str(&mut out, anvil_np64_device_uuid);
    push_len_str(&mut out, responder_did);
    out.extend_from_slice(&monotonic_counter.to_le_bytes());
    push_len_str(&mut out, epoch_subkey_id);
    push_len_str(&mut out, capsule_id);
    out.extend_from_slice(capsule_digest);
    out.extend_from_slice(&(guardian_quorum_dids.len() as u32).to_le_bytes());
    for g in guardian_quorum_dids {
        push_len_str(&mut out, g);
    }
    out.extend_from_slice(&decrypted_at_unix.to_le_bytes());
    out
}

/// `WebCivics-Databox` Solid Adapter, K-anonymous shard server, and SHACL-gated LDN guardian inbox.
#[derive(Clone, Debug)]
pub struct AnchorDataboxBridge {
    pub authorized_guardian_did: String,
    shards: BTreeMap<u16, Vec<u8>>,
    trusted_responder_tee_keys: BTreeMap<String, [u8; 32]>,
    device_last_counter: BTreeMap<String, u64>,
    pub guardian_audit_inbox: Vec<GuardianInboxAuditRecord>,
    /// Aggregate shard fetch count only; **zero** per-item/per-anchor/per-caller telemetry is ever logged.
    pub aggregate_shards_served: u64,
    flush_seq: u64,
}

impl AnchorDataboxBridge {
    pub fn new(authorized_guardian_did: impl Into<String>) -> Result<Self, DataboxBridgeError> {
        let did = authorized_guardian_did.into();
        if !is_valid_did_qi(&did) {
            return Err(DataboxBridgeError::InvalidDidQi(did));
        }
        Ok(Self {
            authorized_guardian_did: did,
            shards: BTreeMap::new(),
            trusted_responder_tee_keys: BTreeMap::new(),
            device_last_counter: BTreeMap::new(),
            guardian_audit_inbox: Vec::new(),
            aggregate_shards_served: 0,
            flush_seq: 0,
        })
    }

    pub fn register_responder_tee_key(
        &mut self,
        responder_did: impl Into<String>,
        ed25519_pk: [u8; 32],
    ) -> Result<(), DataboxBridgeError> {
        let did = responder_did.into();
        if !is_valid_did_qi(&did) {
            return Err(DataboxBridgeError::InvalidDidQi(did));
        }
        self.trusted_responder_tee_keys.insert(did, ed25519_pk);
        Ok(())
    }

    /// Provision a validated read-only `Q42KSH01` 12-bit K-anonymous shard (`k >= 1024`).
    pub fn install_kanon_shard(&mut self, shard_id: u16, bytes: Vec<u8>) -> Result<(), DataboxBridgeError> {
        let _hdr = validate_kanon_shard_bytes(shard_id, &bytes)?;
        self.shards.insert(shard_id, bytes);
        Ok(())
    }

    /// Content-negotiating Solid TriG / JSON-LD / `.q42` (`NQuin48`) lossless mapper.
    pub fn negotiate_and_transcode(
        payload: &[u8],
        source_format: AnchorContentFormat,
        target_format: AnchorContentFormat,
    ) -> Result<Vec<u8>, DataboxBridgeError> {
        let record = match source_format {
            AnchorContentFormat::Trig => {
                let text = core::str::from_utf8(payload)
                    .map_err(|_| DataboxBridgeError::MalformedTrig("invalid UTF-8".into()))?;
                AnchorCustodyManifestRecord::from_trig(text)?
            }
            AnchorContentFormat::JsonLd => {
                let text = core::str::from_utf8(payload)
                    .map_err(|_| DataboxBridgeError::MalformedJsonLd("invalid UTF-8".into()))?;
                AnchorCustodyManifestRecord::from_json_ld(text)?
            }
            AnchorContentFormat::Q42NQuin48 => {
                let mapped = Q42MappedRecord::from_wire_bytes(payload)?;
                AnchorCustodyManifestRecord::from_q42_mapped(&mapped)?
            }
            AnchorContentFormat::CborLd => {
                return Err(DataboxBridgeError::UnsupportedMediaType(
                    "application/cbor-ld requires Q42MappedRecord lexicon for full URI expansion"
                        .into(),
                ));
            }
        };

        match target_format {
            AnchorContentFormat::Trig => Ok(record.to_trig()?.into_bytes()),
            AnchorContentFormat::JsonLd => Ok(record.to_json_ld()?.into_bytes()),
            AnchorContentFormat::Q42NQuin48 => Ok(record.to_q42_mapped_bytes()?.to_wire_bytes()),
            AnchorContentFormat::CborLd => {
                let mapped = record.to_q42_mapped_bytes()?;
                Ok(mapped.encode_primary_cbor_ld()?.to_vec())
            }
        }
    }

    /// Serve `/public/shards/{000..fff}.q42` read-only with zero per-item lookup telemetry.
    pub fn handle_shard_request(
        &mut self,
        method: ShardHttpMethod,
        path: &str,
    ) -> Result<ShardEndpointResponse, DataboxBridgeError> {
        match method {
            ShardHttpMethod::Get | ShardHttpMethod::Head => {}
            other => return Err(DataboxBridgeError::MethodNotAllowed(other)),
        }
        let shard_id = parse_shard_endpoint_path(path)?;
        let bytes = self
            .shards
            .get(&shard_id)
            .ok_or(DataboxBridgeError::ShardNotFound(shard_id))?;
        let header = validate_kanon_shard_bytes(shard_id, bytes)?;
        self.aggregate_shards_served = self.aggregate_shards_served.saturating_add(1);
        Ok(ShardEndpointResponse {
            status_code: 200,
            content_type: "application/vnd.webcivics.q42-shard",
            cache_control: "public, max-age=300, immutable",
            allow_methods: "GET, HEAD",
            header,
            body: if method == ShardHttpMethod::Get {
                Some(bytes.clone())
            } else {
                None
            },
        })
    }

    /// SHACL-gated LDN guardian audit inbox (`ingest_ldn_audit_notification`).
    ///
    /// Rejects fail-closed:
    /// - malformed/empty fields, invalid `did:qi`, invalid 32-byte digest hex, or empty/invalid TEE signature
    /// - `owl:Thing` human typing (`owl:Thing` combined with human/natural-person/guardian/child/dependent classes)
    /// - `rawTemplateExportPermitted: true`
    /// - `vendorIssuer` or prohibited nomenclature
    /// - unauthorized guardian DID or monotonic counter replay
    ///
    /// On success, records the audit entry in `guardian_audit_inbox` and issues a signed
    /// `DataboxAuditFlushReceipt` so the responder TEE can clear its 72-hour audit lock.
    pub fn ingest_ldn_audit_notification(
        &mut self,
        notification: &LdnAuditNotification,
        guardian_ed25519_seed: &[u8; 32],
        flushed_at_unix: u64,
    ) -> Result<DataboxAuditFlushReceipt, DataboxBridgeError> {
        if notification.notification_id.trim().is_empty()
            || notification.token_id.trim().is_empty()
            || notification.anvil_np64_device_uuid.trim().is_empty()
            || notification.epoch_subkey_id.trim().is_empty()
            || notification.capsule_id.trim().is_empty()
        {
            return Err(DataboxBridgeError::ShaclViolation(
                "audit notification missing required non-empty identifiers".into(),
            ));
        }

        if notification.raw_template_export_permitted {
            return Err(DataboxBridgeError::RawTemplateExportForbidden);
        }

        if let Some(issuer_kind) = &notification.issuer_kind {
            if issuer_kind.eq_ignore_ascii_case("vendorIssuer") {
                return Err(DataboxBridgeError::ShaclViolation(
                    "vendorIssuer is forbidden by natural-order SHACL policy".into(),
                ));
            }
            validate_human_centric_nomenclature(issuer_kind)
                .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        }

        for field in [
            &notification.notification_id,
            &notification.token_id,
            &notification.epoch_subkey_id,
            &notification.capsule_id,
        ] {
            validate_human_centric_nomenclature(field)
                .map_err(DataboxBridgeError::NonHumanCentricNomenclature)?;
        }

        // SHACL Non-owl:Thing human typing gate
        let has_owl_thing = notification
            .rdf_types
            .iter()
            .chain(notification.subject_classes.iter())
            .any(|t| {
                let l = t.to_ascii_lowercase();
                l == "owl:thing" || l == format!("{NS_OWL}thing")
            });
        if has_owl_thing {
            return Err(DataboxBridgeError::OwlThingHumanTypingRejected(
                "LDN audit notification must not classify human/guardian/child subjects as owl:Thing"
                    .into(),
            ));
        }

        let has_token_type = notification.rdf_types.iter().any(|t| {
            t == "custody:DelayedStoreAndForwardAuditToken"
                || t == "https://ns.webcivics.net/custody#DelayedStoreAndForwardAuditToken"
        });
        if !has_token_type {
            return Err(DataboxBridgeError::ShaclViolation(
                "rdf:type must include custody:DelayedStoreAndForwardAuditToken".into(),
            ));
        }

        if !is_valid_did_qi(&notification.responder_did) {
            return Err(DataboxBridgeError::InvalidDidQi(
                notification.responder_did.clone(),
            ));
        }
        if !is_valid_did_qi(&notification.guardian_did) {
            return Err(DataboxBridgeError::InvalidDidQi(
                notification.guardian_did.clone(),
            ));
        }
        if notification.guardian_did != self.authorized_guardian_did
            || !notification
                .guardian_quorum_dids
                .iter()
                .any(|d| d == &notification.guardian_did)
        {
            return Err(DataboxBridgeError::UnauthorizedGuardian(
                notification.guardian_did.clone(),
            ));
        }

        if notification.monotonic_counter == 0 {
            return Err(DataboxBridgeError::ShaclViolation(
                "monotonic_counter must be >= 1".into(),
            ));
        }
        if let Some(&last_seen) = self
            .device_last_counter
            .get(&notification.anvil_np64_device_uuid)
        {
            if notification.monotonic_counter <= last_seen {
                return Err(DataboxBridgeError::MonotonicReplayRejected {
                    device_uuid: notification.anvil_np64_device_uuid.clone(),
                    counter: notification.monotonic_counter,
                    last_seen,
                });
            }
        }

        if flushed_at_unix < notification.decrypted_at_unix {
            return Err(DataboxBridgeError::ClockRollbackRejected {
                decrypted_at: notification.decrypted_at_unix,
                flushed_at: flushed_at_unix,
            });
        }

        let capsule_digest_vec = decode_hex_bytes(&notification.capsule_digest_hex)
            .map_err(|e| DataboxBridgeError::ShaclViolation(format!("capsule_digest_hex: {e}")))?;
        let capsule_digest: [u8; 32] = capsule_digest_vec.try_into().map_err(|_| {
            DataboxBridgeError::ShaclViolation("capsule_digest_hex must be 32 bytes (64 hex)".into())
        })?;

        let sig_bytes = decode_hex_bytes(&notification.tee_cosignature_hex).map_err(|e| {
            DataboxBridgeError::TeeSignatureInvalid(format!("invalid signature hex: {e}"))
        })?;
        if sig_bytes.is_empty() {
            return Err(DataboxBridgeError::TeeSignatureInvalid(
                "empty tee_cosignature_hex".into(),
            ));
        }
        if let Some(tee_pk) = self.trusted_responder_tee_keys.get(&notification.responder_did) {
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                DataboxBridgeError::TeeSignatureInvalid("expected 64-byte Ed25519 TEE signature".into())
            })?;
            let payload = encode_tee_audit_token_payload(
                &notification.token_id,
                &notification.anvil_np64_device_uuid,
                &notification.responder_did,
                notification.monotonic_counter,
                &notification.epoch_subkey_id,
                &notification.capsule_id,
                &capsule_digest,
                &notification.guardian_quorum_dids,
                notification.decrypted_at_unix,
            );
            if !ed25519_verify_detached(tee_pk, &payload, &sig_arr) {
                return Err(DataboxBridgeError::TeeSignatureInvalid(
                    "TEE Ed25519 co-signature verification failed".into(),
                ));
            }
        }

        self.device_last_counter.insert(
            notification.anvil_np64_device_uuid.clone(),
            notification.monotonic_counter,
        );
        let overdue = notification.unflushed_audit_age_hours > 72;
        self.guardian_audit_inbox.push(GuardianInboxAuditRecord {
            notification_id: notification.notification_id.clone(),
            token_id: notification.token_id.clone(),
            anvil_np64_device_uuid: notification.anvil_np64_device_uuid.clone(),
            responder_did: notification.responder_did.clone(),
            monotonic_counter: notification.monotonic_counter,
            flushed_at_unix,
            overdue_beyond_72h: overdue,
        });

        self.flush_seq += 1;
        let flush_id = format!("DBX-FLUSH-{:06}", self.flush_seq);
        let ack_tokens = vec![notification.token_id.clone()];
        let flush_payload = encode_databox_flush_payload(
            &flush_id,
            &notification.anvil_np64_device_uuid,
            &notification.guardian_did,
            &ack_tokens,
            flushed_at_unix,
        );
        let sig = ed25519_sign_detached(guardian_ed25519_seed, &flush_payload);
        let pk = ed25519_public_key_from_seed(guardian_ed25519_seed);

        Ok(DataboxAuditFlushReceipt {
            flush_id,
            anvil_np64_device_uuid: notification.anvil_np64_device_uuid.clone(),
            guardian_did: notification.guardian_did.clone(),
            acknowledged_token_ids: ack_tokens,
            flushed_at_unix,
            databox_ack_signature: sig.to_vec(),
            guardian_ed25519_pk: pk,
            overdue_beyond_72h_recorded: overdue,
        })
    }

    /// Parse a JSON-LD LDN notification string and pass it through the SHACL-gated inbox.
    pub fn ingest_ldn_audit_json_ld(
        &mut self,
        json_ld: &str,
        guardian_ed25519_seed: &[u8; 32],
        flushed_at_unix: u64,
    ) -> Result<DataboxAuditFlushReceipt, DataboxBridgeError> {
        let val = parse_json_value(json_ld).map_err(DataboxBridgeError::MalformedJsonLd)?;
        let JsonVal::Object(obj) = val else {
            return Err(DataboxBridgeError::MalformedJsonLd(
                "expected JSON-LD object".into(),
            ));
        };

        let rdf_types = match obj.get("@type") {
            Some(JsonVal::Array(arr)) => arr
                .iter()
                .filter_map(|v| match v {
                    JsonVal::Str(s) => Some(compact_iri(s)),
                    _ => None,
                })
                .collect(),
            Some(JsonVal::Str(s)) => vec![compact_iri(s)],
            _ => Vec::new(),
        };
        let subject_classes = match obj.get("custody:subjectClasses") {
            Some(JsonVal::Array(arr)) => arr
                .iter()
                .filter_map(|v| match v {
                    JsonVal::Str(s) => Some(compact_iri(s)),
                    _ => None,
                })
                .collect(),
            Some(JsonVal::Str(s)) => vec![compact_iri(s)],
            _ => Vec::new(),
        };
        let guardian_quorum_dids = match obj.get("custody:guardianQuorumDids") {
            Some(JsonVal::Array(arr)) => arr
                .iter()
                .filter_map(|v| match v {
                    JsonVal::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };

        let notif = LdnAuditNotification {
            notification_id: json_get_str(&obj, "@id").unwrap_or("").to_string(),
            token_id: json_get_str(&obj, "custody:tokenId").unwrap_or("").to_string(),
            anvil_np64_device_uuid: json_get_str(&obj, "custody:deviceUuid")
                .unwrap_or("")
                .to_string(),
            responder_did: json_get_str(&obj, "custody:responderDid")
                .unwrap_or("")
                .to_string(),
            guardian_did: json_get_str(&obj, "custody:guardianDid")
                .unwrap_or("")
                .to_string(),
            guardian_quorum_dids,
            monotonic_counter: json_get_u64(&obj, "custody:monotonicCounter").unwrap_or(0),
            epoch_subkey_id: json_get_str(&obj, "custody:epochSubkeyId")
                .unwrap_or("")
                .to_string(),
            capsule_id: json_get_str(&obj, "custody:capsuleId")
                .unwrap_or("")
                .to_string(),
            capsule_digest_hex: json_get_str(&obj, "custody:capsuleDigestHex")
                .unwrap_or("")
                .to_string(),
            decrypted_at_unix: json_get_u64(&obj, "custody:decryptedAtUnix").unwrap_or(0),
            reconnected_at_unix: json_get_u64(&obj, "custody:reconnectedAtUnix").unwrap_or(0),
            unflushed_audit_age_hours: json_get_u64(&obj, "custody:unflushedAuditAgeHours")
                .unwrap_or(0),
            tee_cosignature_hex: json_get_str(&obj, "custody:teeCosignatureHex")
                .unwrap_or("")
                .to_string(),
            rdf_types,
            subject_classes,
            raw_template_export_permitted: matches!(
                obj.get("rawTemplateExportPermitted"),
                Some(JsonVal::Bool(true))
            ) || matches!(
                obj.get("custody:rawTemplateExportPermitted"),
                Some(JsonVal::Bool(true))
            ),
            issuer_kind: json_get_str(&obj, "custody:issuerKind").map(str::to_string),
        };
        self.ingest_ldn_audit_notification(&notif, guardian_ed25519_seed, flushed_at_unix)
    }
}

// ---------------------------------------------------------------------------
// Internal Serialization / Parsing Helpers (Zero External Dependencies)
// ---------------------------------------------------------------------------

fn push_len_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32, DataboxBridgeError> {
    if *cur + 4 > buf.len() {
        return Err(DataboxBridgeError::MalformedQ42Payload("truncated u32".into()));
    }
    let val = u32::from_le_bytes(buf[*cur..*cur + 4].try_into().unwrap());
    *cur += 4;
    Ok(val)
}

fn read_u64(buf: &[u8], cur: &mut usize) -> Result<u64, DataboxBridgeError> {
    if *cur + 8 > buf.len() {
        return Err(DataboxBridgeError::MalformedQ42Payload("truncated u64".into()));
    }
    let val = u64::from_le_bytes(buf[*cur..*cur + 8].try_into().unwrap());
    *cur += 8;
    Ok(val)
}

fn read_len_str(buf: &[u8], cur: &mut usize) -> Result<String, DataboxBridgeError> {
    let len = read_u32(buf, cur)? as usize;
    if *cur + len > buf.len() {
        return Err(DataboxBridgeError::MalformedQ42Payload("truncated string".into()));
    }
    let s = core::str::from_utf8(&buf[*cur..*cur + len])
        .map_err(|_| DataboxBridgeError::MalformedQ42Payload("invalid UTF-8 string".into()))?
        .to_string();
    *cur += len;
    Ok(s)
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, &'static str> {
    if hex.len() % 2 != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = hex_nibble(b[i]).ok_or("invalid hex character")?;
        let lo = hex_nibble(b[i + 1]).ok_or("invalid hex character")?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn escape_iri(s: &str) -> String {
    s.replace('>', "%3E").replace('<', "%3C")
}

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_quote(s: &str) -> String {
    format!("\"{}\"", escape_str(s))
}

fn format_iri_or_qname(term: &str) -> String {
    if term.starts_with("http://") || term.starts_with("https://") || term.starts_with("urn:") {
        format!("<{}>", escape_iri(term))
    } else if term.contains(':') {
        term.to_string()
    } else {
        format!("<{}>", escape_iri(term))
    }
}

fn compact_iri(iri: &str) -> String {
    if let Some(rest) = iri.strip_prefix(NS_RDF) {
        format!("rdf:{rest}")
    } else if let Some(rest) = iri.strip_prefix(NS_XSD) {
        format!("xsd:{rest}")
    } else if let Some(rest) = iri.strip_prefix(NS_ANCHOR) {
        format!("anchor:{rest}")
    } else if let Some(rest) = iri.strip_prefix(NS_CUSTODY) {
        format!("custody:{rest}")
    } else if let Some(rest) = iri.strip_prefix(NS_OWL) {
        format!("owl:{rest}")
    } else {
        iri.to_string()
    }
}

fn parse_trig_prefixes(header: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("rdf".into(), NS_RDF.into());
    map.insert("xsd".into(), NS_XSD.into());
    map.insert("anchor".into(), NS_ANCHOR.into());
    map.insert("custody".into(), NS_CUSTODY.into());
    map.insert("owl".into(), NS_OWL.into());
    for line in header.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("@prefix") {
            let rest = rest.trim().strip_suffix('.').unwrap_or(rest).trim();
            if let Some((pfx, iri)) = rest.split_once(':') {
                let pfx = pfx.trim();
                let iri = iri.trim();
                if let Some(inner) = iri.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                    map.insert(pfx.to_string(), inner.to_string());
                }
            }
        }
    }
    map
}

fn expand_term(tok: &str, prefixes: &BTreeMap<String, String>) -> Result<String, DataboxBridgeError> {
    let t = tok.trim();
    if let Some(inner) = t.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        return Ok(inner.to_string());
    }
    if let Some((pfx, local)) = t.split_once(':') {
        if let Some(ns) = prefixes.get(pfx) {
            return Ok(format!("{ns}{local}"));
        }
        return Ok(t.to_string());
    }
    Err(DataboxBridgeError::MalformedTrig(format!(
        "expected IRI or prefixed name, got '{t}'"
    )))
}

fn parse_trig_object(raw: &str, prefixes: &BTreeMap<String, String>) -> Result<String, DataboxBridgeError> {
    let t = raw.trim();
    if t.starts_with('"') {
        let mut out = String::new();
        let mut chars = t[1..].chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let esc = chars.next().ok_or_else(|| {
                        DataboxBridgeError::MalformedTrig("dangling escape in literal".into())
                    })?;
                    match esc {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                '"' => {
                    closed = true;
                    break;
                }
                other => out.push(other),
            }
        }
        if !closed {
            return Err(DataboxBridgeError::MalformedTrig("unterminated literal".into()));
        }
        return Ok(out);
    }
    expand_term(t, prefixes)
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(|c: char| c.is_whitespace())?;
    let head = &s[..idx];
    let tail = s[idx..].trim_start();
    Some((head, tail))
}

fn split_top_level(s: &str, delim: char) -> Result<Vec<String>, DataboxBridgeError> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut in_angles = false;
    let mut escape = false;

    for c in s.chars() {
        if escape {
            cur.push(c);
            escape = false;
            continue;
        }
        if in_quotes {
            cur.push(c);
            if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_quotes = false;
            }
            continue;
        }
        if in_angles {
            cur.push(c);
            if c == '>' {
                in_angles = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_quotes = true;
                cur.push(c);
            }
            '<' => {
                in_angles = true;
                cur.push(c);
            }
            x if x == delim => {
                parts.push(core::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    if in_quotes || in_angles {
        return Err(DataboxBridgeError::MalformedTrig(
            "unterminated quote or IRI".into(),
        ));
    }
    parts.push(cur);
    Ok(parts)
}

// Minimal dependency-free JSON parser for Solid JSON-LD & LDN payloads.
#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Object(BTreeMap<String, JsonVal>),
    Array(Vec<JsonVal>),
    Str(String),
    Num(i64),
    Bool(bool),
    Null,
}

fn json_get_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> Option<&'a str> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn json_get_u64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<u64> {
    match obj.get(key) {
        Some(JsonVal::Num(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

fn parse_json_value(input: &str) -> Result<JsonVal, String> {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    let val = parse_json_at(bytes, &mut idx)?;
    skip_ws(bytes, &mut idx);
    if idx != bytes.len() {
        return Err("trailing characters after JSON document".into());
    }
    Ok(val)
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn parse_json_at(b: &[u8], i: &mut usize) -> Result<JsonVal, String> {
    skip_ws(b, i);
    if *i >= b.len() {
        return Err("unexpected EOF".into());
    }
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut map = BTreeMap::new();
            skip_ws(b, i);
            if *i < b.len() && b[*i] == b'}' {
                *i += 1;
                return Ok(JsonVal::Object(map));
            }
            loop {
                skip_ws(b, i);
                let key = parse_json_str(b, i)?;
                skip_ws(b, i);
                if *i >= b.len() || b[*i] != b':' {
                    return Err("expected ':' in JSON object".into());
                }
                *i += 1;
                let val = parse_json_at(b, i)?;
                map.insert(key, val);
                skip_ws(b, i);
                if *i >= b.len() {
                    return Err("unterminated JSON object".into());
                }
                if b[*i] == b'}' {
                    *i += 1;
                    break;
                }
                if b[*i] != b',' {
                    return Err("expected ',' or '}' in JSON object".into());
                }
                *i += 1;
            }
            Ok(JsonVal::Object(map))
        }
        b'[' => {
            *i += 1;
            let mut arr = Vec::new();
            skip_ws(b, i);
            if *i < b.len() && b[*i] == b']' {
                *i += 1;
                return Ok(JsonVal::Array(arr));
            }
            loop {
                let val = parse_json_at(b, i)?;
                arr.push(val);
                skip_ws(b, i);
                if *i >= b.len() {
                    return Err("unterminated JSON array".into());
                }
                if b[*i] == b']' {
                    *i += 1;
                    break;
                }
                if b[*i] != b',' {
                    return Err("expected ',' or ']' in JSON array".into());
                }
                *i += 1;
            }
            Ok(JsonVal::Array(arr))
        }
        b'"' => Ok(JsonVal::Str(parse_json_str(b, i)?)),
        b't' if b[*i..].starts_with(b"true") => {
            *i += 4;
            Ok(JsonVal::Bool(true))
        }
        b'f' if b[*i..].starts_with(b"false") => {
            *i += 5;
            Ok(JsonVal::Bool(false))
        }
        b'n' if b[*i..].starts_with(b"null") => {
            *i += 4;
            Ok(JsonVal::Null)
        }
        b'-' | b'0'..=b'9' => {
            let start = *i;
            if b[*i] == b'-' {
                *i += 1;
            }
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            let num_str = core::str::from_utf8(&b[start..*i]).map_err(|e| e.to_string())?;
            let n: i64 = num_str.parse().map_err(|_| "invalid integer".to_string())?;
            Ok(JsonVal::Num(n))
        }
        other => Err(format!("unexpected JSON token '{}'", other as char)),
    }
}

fn parse_json_str(b: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= b.len() || b[*i] != b'"' {
        return Err("expected '\"'".into());
    }
    *i += 1;
    let mut out = Vec::new();
    while *i < b.len() {
        let ch = b[*i];
        *i += 1;
        if ch == b'"' {
            return String::from_utf8(out).map_err(|e| e.to_string());
        }
        if ch == b'\\' {
            if *i >= b.len() {
                return Err("dangling JSON escape".into());
            }
            let esc = b[*i];
            *i += 1;
            match esc {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'/' => out.push(b'/'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                other => out.push(other),
            }
        } else {
            out.push(ch);
        }
    }
    Err("unterminated JSON string".into())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const GUARDIAN_DID: &str = "did:qi:z6MkGuardianParent555555555555555555555555";
    const RESPONDER_DID: &str = "did:qi:z6MkParamedicTee44444444444444444444444444";
    const CUSTODIAN_DID: &str = "did:qi:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn sample_manifest() -> AnchorCustodyManifestRecord {
        let mut extra = BTreeMap::new();
        extra.insert("custody:batchId".to_string(), "BATCH-2026-042A".to_string());
        AnchorCustodyManifestRecord {
            graph_iri: "https://databox.webcivics.net/custody/graph/042a".to_string(),
            subject_iri: "https://databox.webcivics.net/custody/item/item-001".to_string(),
            rdf_types: vec![
                "anchor:Anchor128".to_string(),
                "custody:CustodyRecord".to_string(),
            ],
            custody_state: Some("custody:Active".to_string()),
            custodian_did: Some(CUSTODIAN_DID.to_string()),
            anchor_commitment_hex: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ),
            shard_id_12bit: Some(0x042A),
            fec_codec: Some("RS(64,32)".to_string()),
            sync_coset_hex: Some("0xF9AD".to_string()),
            sensitivity: SensitivityClass::Restricted,
            routing_lane: PermissiveRoutingLane::EnforceBilateralMicroCommons,
            lamport_clock: 19,
            payload_u32: 1066,
            extra_properties: extra,
        }
    }

    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn lossless_trig_jsonld_q42_nquin48_content_negotiation_roundtrip() {
        let original = sample_manifest();
        let trig_bytes = original.to_trig().unwrap().into_bytes();

        // TriG -> .q42 (NQuin48) -> JSON-LD -> TriG
        let q42_bytes = AnchorDataboxBridge::negotiate_and_transcode(
            &trig_bytes,
            AnchorContentFormat::Trig,
            AnchorContentFormat::Q42NQuin48,
        )
        .expect("TriG -> .q42 succeeds");

        let mapped = Q42MappedRecord::from_wire_bytes(&q42_bytes).unwrap();
        let cbor_ld = mapped.encode_primary_cbor_ld().unwrap();
        let decoded_quin = Q42MappedRecord::decode_primary_cbor_ld(&cbor_ld).unwrap();
        assert_eq!(decoded_quin, mapped.quins[0]);
        assert!(decoded_quin.verify_parity());

        let jsonld_bytes = AnchorDataboxBridge::negotiate_and_transcode(
            &q42_bytes,
            AnchorContentFormat::Q42NQuin48,
            AnchorContentFormat::JsonLd,
        )
        .expect(".q42 -> JSON-LD succeeds");

        let roundtripped_trig = AnchorDataboxBridge::negotiate_and_transcode(
            &jsonld_bytes,
            AnchorContentFormat::JsonLd,
            AnchorContentFormat::Trig,
        )
        .expect("JSON-LD -> TriG succeeds");

        let decoded = AnchorCustodyManifestRecord::from_trig(
            core::str::from_utf8(&roundtripped_trig).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, original);

        // Reject owl:Thing human typing fail-closed
        let mut bad = original.clone();
        bad.rdf_types = vec!["owl:Thing".to_string(), "custody:NaturalPerson".to_string()];
        assert!(matches!(
            bad.validate(),
            Err(DataboxBridgeError::OwlThingHumanTypingRejected(_))
        ));
    }

    #[test]
    fn public_shard_endpoint_enforces_12bit_hex_min_k_and_zero_item_telemetry() {
        let mut bridge = AnchorDataboxBridge::new(GUARDIAN_DID).unwrap();
        let shard_id = 0x042Au16;
        let anchor_bytes = [0x42, 0xA1, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let route_ptr = sha256(b"route-ptr-042a");
        let shard_bytes = build_kanon_shard_bytes(
            shard_id,
            &[(KANON_ANCHOR_KIND_ANCHOR_128, anchor_bytes, route_ptr, 7)],
            KANON_MIN_ANONYMITY_SET,
        )
        .unwrap();
        bridge.install_kanon_shard(shard_id, shard_bytes).unwrap();

        let resp = bridge
            .handle_shard_request(ShardHttpMethod::Get, "/public/shards/42a.q42")
            .expect("GET valid 12-bit shard succeeds");
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.header.shard_id, shard_id);
        assert!(resp.header.min_k_anonymity >= 1024);
        assert!(resp.header.entry_count >= 1024);
        assert!(resp.body.is_some());
        assert_eq!(bridge.aggregate_shards_served, 1);
        // Zero per-item lookup telemetry logged anywhere in the inbox
        assert!(bridge.guardian_audit_inbox.is_empty());

        // Reject uppercase / traversal / non-GET/HEAD methods / below-k shards fail-closed
        assert!(matches!(
            bridge.handle_shard_request(ShardHttpMethod::Get, "/public/shards/42A.q42"),
            Err(DataboxBridgeError::InvalidShardPath(_))
        ));
        assert!(matches!(
            bridge.handle_shard_request(ShardHttpMethod::Get, "/public/shards/../42a.q42"),
            Err(DataboxBridgeError::InvalidShardPath(_))
        ));
        assert!(matches!(
            bridge.handle_shard_request(ShardHttpMethod::Post, "/public/shards/42a.q42"),
            Err(DataboxBridgeError::MethodNotAllowed(ShardHttpMethod::Post))
        ));
        assert!(matches!(
            build_kanon_shard_bytes(shard_id, &[], 512),
            Err(DataboxBridgeError::AnonymitySetTooSmall {
                provided: 512,
                minimum: 1024
            })
        ));
    }

    #[test]
    fn shacl_gated_ldn_guardian_inbox_rejects_invalid_and_issues_flush_receipt() {
        let mut bridge = AnchorDataboxBridge::new(GUARDIAN_DID).unwrap();
        let tee_seed = [0x33u8; 32];
        let tee_pk = ed25519_public_key_from_seed(&tee_seed);
        bridge
            .register_responder_tee_key(RESPONDER_DID, tee_pk)
            .unwrap();

        let guardian_seed = [0x77u8; 32];
        let capsule_digest = sha256(b"child-capsule-001");
        let quorum = vec![GUARDIAN_DID.to_string()];
        let token_payload = encode_tee_audit_token_payload(
            "AUD-ANVIL-0001",
            "anvil-np64-uuid-01",
            RESPONDER_DID,
            1,
            "epoch-2026-w49",
            "CAP-CHILD-001",
            &capsule_digest,
            &quorum,
            1_765_000_000,
        );
        let tee_sig = ed25519_sign_detached(&tee_seed, &token_payload);

        let valid_notif = LdnAuditNotification {
            notification_id: "urn:ldn:audit:0001".to_string(),
            token_id: "AUD-ANVIL-0001".to_string(),
            anvil_np64_device_uuid: "anvil-np64-uuid-01".to_string(),
            responder_did: RESPONDER_DID.to_string(),
            guardian_did: GUARDIAN_DID.to_string(),
            guardian_quorum_dids: quorum.clone(),
            monotonic_counter: 1,
            epoch_subkey_id: "epoch-2026-w49".to_string(),
            capsule_id: "CAP-CHILD-001".to_string(),
            capsule_digest_hex: hex_lower(&capsule_digest),
            decrypted_at_unix: 1_765_000_000,
            reconnected_at_unix: 1_765_010_000,
            unflushed_audit_age_hours: 3,
            tee_cosignature_hex: hex_lower(&tee_sig),
            rdf_types: vec!["custody:DelayedStoreAndForwardAuditToken".to_string()],
            subject_classes: vec!["custody:ChildSafeguardingCapsule".to_string()],
            raw_template_export_permitted: false,
            issuer_kind: None,
        };

        // Fail-closed rejection: owl:Thing human typing
        let mut owl_bad = valid_notif.clone();
        owl_bad.subject_classes.push("owl:Thing".to_string());
        assert!(matches!(
            bridge.ingest_ldn_audit_notification(&owl_bad, &guardian_seed, 1_765_010_010),
            Err(DataboxBridgeError::OwlThingHumanTypingRejected(_))
        ));

        // Fail-closed rejection: rawTemplateExportPermitted: true
        let mut export_bad = valid_notif.clone();
        export_bad.raw_template_export_permitted = true;
        assert!(matches!(
            bridge.ingest_ldn_audit_notification(&export_bad, &guardian_seed, 1_765_010_010),
            Err(DataboxBridgeError::RawTemplateExportForbidden)
        ));

        // Fail-closed rejection: malformed JSON-LD payload
        assert!(matches!(
            bridge.ingest_ldn_audit_json_ld("{not valid json", &guardian_seed, 1_765_010_010),
            Err(DataboxBridgeError::MalformedJsonLd(_))
        ));

        // Valid notification succeeds and issues signed DataboxAuditFlushReceipt
        let receipt = bridge
            .ingest_ldn_audit_notification(&valid_notif, &guardian_seed, 1_765_010_010)
            .expect("valid LDN audit token accepted");
        assert_eq!(receipt.acknowledged_token_ids, vec!["AUD-ANVIL-0001"]);
        assert_eq!(bridge.guardian_audit_inbox.len(), 1);

        let flush_payload = encode_databox_flush_payload(
            &receipt.flush_id,
            &receipt.anvil_np64_device_uuid,
            &receipt.guardian_did,
            &receipt.acknowledged_token_ids,
            receipt.flushed_at_unix,
        );
        let sig_arr: [u8; 64] = receipt.databox_ack_signature.as_slice().try_into().unwrap();
        assert!(ed25519_verify_detached(
            &receipt.guardian_ed25519_pk,
            &flush_payload,
            &sig_arr
        ));

        // Replay of counter=1 must fail closed
        assert!(matches!(
            bridge.ingest_ldn_audit_notification(&valid_notif, &guardian_seed, 1_765_010_020),
            Err(DataboxBridgeError::MonotonicReplayRejected {
                counter: 1,
                last_seen: 1,
                ..
            })
        ));
    }
}
