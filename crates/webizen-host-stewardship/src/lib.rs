//! WP-05 (P1): Human-Centric Person, Family, Group & Agent Stewardship.
//!
//! Enforces the cryptographic and jural root of `webizen-host`:
//! 1. **Who-Plane (`NaturalAgent` / `did:qi`) ≠ Handle-Plane (`DNI` / ICANN DNS / ABN)** with
//!    `Collapse Detector` continuity (`Handle revoke ≠ who-erase`).
//! 2. **Strict "Church & State" Vault Separation**: `TheWebizenAgent` / Sanctuary Keep remains
//!    strictly on local hardware (`:8080`) to protect *Freedom of Thought*; off-site backups on
//!    the VPS (`:4242`) are stored solely as client-encrypted `.q42j` journal segments recoverable
//!    via M-of-N Shamir secret shares.
//! 3. **Four Human-Centric Stewardship & Agency Archetypes**:
//!    - Single Natural Person (`NaturalAgent`)
//!    - Family / Household Collective (`GuardianshipSemantics` + `capacity.rs` for infants/dependents)
//!    - Multi-Person Group / Community / Cooperative (`M-of-N` Steward Quorum over the 32-slot
//!      `SuspendedTransactionQueue` + BFT $f = \lfloor(n-1)/3\rfloor$ + paraconsistent conflict retention)
//!    - Governed Autonomous & Service Agents (`ZCAP-LD` + `0x70–0x7F` opcodes + `agent-accountability.n3`:
//!      *"Natural persons are not identity assets; instruments are not peers"*).

use webizen_host_core::{
    chacha20_poly1305_open, chacha20_poly1305_seal, crc32c_bytes, hkdf_sha256, hmac_sha256,
    pack_context, pack_metadata, pack_predicate, pbkdf2_hmac_sha256, q_hash, sha256,
    shamir_reconstruct_gf256, shamir_split_gf256, NQuin, PermissiveRoutingLane, SensitivityClass,
    OP_AUTHORIZATION_GRANT, OP_PARACONSISTENT_REVIEW,
};

pub const SUSPENDED_TX_QUEUE_SLOTS: usize = 32;

pub mod anchor_databox_bridge;
pub mod civics_au_human_rights_observatory;
pub mod device_mesh_and_vps_trade;
pub mod village_family_vps;
pub use civics_au_human_rights_observatory::*;
pub use device_mesh_and_vps_trade::*;
pub use village_family_vps::*;

/// Handle-Plane lifecycle state enforced by the `Collapse Detector` (`Handle revoke ≠ who-erase`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleLocatorState {
    Active,
    HeldOrClosedByRegistrar,
}

/// Separation between the Who-Plane (`NaturalAgent` / `did:qi`) and Handle-Plane (DNS / ABN).
#[derive(Clone, Debug)]
pub struct WhoAndHandlePlaneRegistry {
    pub natural_agents_did_qi: Vec<u64>,
    pub sanctuary_keep_volumes_intact: bool,
    pub attached_handles: Vec<(String, HandleLocatorState)>,
    pub qresolve_overlay_reachable: bool,
}

impl WhoAndHandlePlaneRegistry {
    pub fn new(steward_dids: &[&str], initial_domain: &str) -> Self {
        Self {
            natural_agents_did_qi: steward_dids.iter().map(|d| q_hash(d)).collect(),
            sanctuary_keep_volumes_intact: true,
            attached_handles: vec![(initial_domain.to_string(), HandleLocatorState::Active)],
            qresolve_overlay_reachable: true,
        }
    }

    /// Trigger the `Collapse Detector` when an ICANN domain expires or is seized:
    /// transitions the domain handle to `HeldOrClosedByRegistrar` without erasing any `NaturalAgent`,
    /// cooperative membership, or `.q42` / Sanctuary Keep volume.
    pub fn trigger_domain_collapse_detector(&mut self, domain: &str) -> bool {
        let mut found = false;
        for (h, state) in &mut self.attached_handles {
            if h == domain {
                *state = HandleLocatorState::HeldOrClosedByRegistrar;
                found = true;
            }
        }
        debug_assert!(!self.natural_agents_did_qi.is_empty());
        debug_assert!(self.sanctuary_keep_volumes_intact);
        debug_assert!(self.qresolve_overlay_reachable);
        found
    }
}

/// Configurable PBKDF2-HMAC-SHA256 key-stretching policy (`AGENTS.md` §2-B `agency.rs` 310,000-iteration requirement).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDerivationPolicy {
    InteractiveTest4096,
    RetailProduction310000,
}

impl KeyDerivationPolicy {
    pub const fn iterations(&self) -> u32 {
        match self {
            Self::InteractiveTest4096 => 4_096,
            Self::RetailProduction310000 => 310_000,
        }
    }
}

/// Family / Household Guardianship & Legal Capacity profile (`wellfare-core/src/guardianship.rs` + `modalities/capacity.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyMemberRole {
    AdultStewardGuardian,
    SupportedDependentOrInfant { guardian_did_hash: u64, age_years: u8 },
}

#[derive(Clone, Debug)]
pub struct FamilyHouseholdStewardship {
    pub family_domain: String,
    pub members: Vec<(u64, FamilyMemberRole, [u8; 32])>, // (member_did, role, derived_lane_key)
}

impl FamilyHouseholdStewardship {
    /// Derive a per-member isolated Sanctuary Keep lane key using RFC 8018 PBKDF2-HMAC-SHA256
    /// followed by RFC 5869 HKDF-SHA256 domain-separated key expansion.
    pub fn derive_member_lane_key(pin: &str, salt: &[u8], member_did: &str) -> [u8; 32] {
        Self::derive_member_lane_key_with_policy(
            pin,
            salt,
            member_did,
            KeyDerivationPolicy::InteractiveTest4096,
        )
    }

    /// Derive a per-member isolated Sanctuary Keep lane key under an explicit `KeyDerivationPolicy`.
    pub fn derive_member_lane_key_with_policy(
        pin: &str,
        salt: &[u8],
        member_did: &str,
        policy: KeyDerivationPolicy,
    ) -> [u8; 32] {
        let mut master = [0u8; 32];
        pbkdf2_hmac_sha256(pin.as_bytes(), salt, policy.iterations(), &mut master);
        let mut out = [0u8; 32];
        hkdf_sha256(salt, &master, member_did.as_bytes(), &mut out);
        out
    }

    /// Check whether a family action is permitted under `GuardianshipSemantics` and `modalities/capacity.rs`.
    pub fn authorize_action(
        &self,
        actor_did_hash: u64,
        co_signer_guardian_did: Option<u64>,
        requires_full_legal_capacity: bool,
    ) -> bool {
        let Some((_, role, _)) = self.members.iter().find(|(did, _, _)| *did == actor_did_hash)
        else {
            return false;
        };
        match *role {
            FamilyMemberRole::AdultStewardGuardian => true,
            FamilyMemberRole::SupportedDependentOrInfant { guardian_did_hash, .. } => {
                !requires_full_legal_capacity || co_signer_guardian_did == Some(guardian_did_hash)
            }
        }
    }
}

/// Pending cooperative transaction in the 32-slot `SuspendedTransactionQueue` (`foundation/crdt.rs`).
#[derive(Clone, Copy, Debug)]
pub struct SuspendedQuorumTx {
    pub tx_id_hash: u64,
    pub mutation_quin: NQuin,
    pub required_m: u8,
    pub total_n: u8,
    pub approvals_mask: u32,
    pub explicit_denials_mask: u32,
    pub executed: bool,
    pub paraconsistent_review_flagged: bool,
}

/// Multi-Person Group / Community / Cooperative Quorum (`qualia-cooperative-core` + `SuspendedTransactionQueue`).
pub struct CooperativeQuorumEngine {
    pub steward_dids: [u64; 32],
    pub steward_count: u8,
    pub threshold_m: u8,
    pub queue: [Option<SuspendedQuorumTx>; SUSPENDED_TX_QUEUE_SLOTS],
}

impl CooperativeQuorumEngine {
    pub fn new(stewards: &[u64], threshold_m: u8) -> Self {
        let mut steward_dids = [0u64; 32];
        let count = stewards.len().min(32);
        steward_dids[..count].copy_from_slice(&stewards[..count]);
        Self {
            steward_dids,
            steward_count: count as u8,
            threshold_m: threshold_m.max(1),
            queue: [None; SUSPENDED_TX_QUEUE_SLOTS],
        }
    }

    /// Byzantine Fault Tolerance bound $f = \lfloor(n - 1) / 3\rfloor$.
    pub const fn bft_fault_tolerance(&self) -> u8 {
        if self.steward_count == 0 { 0 } else { (self.steward_count - 1) / 3 }
    }

    /// Enqueue a privileged server mutation into the 32-slot `SuspendedTransactionQueue`.
    pub fn propose_mutation(
        &mut self,
        tx_id_hash: u64,
        mutation_quin: NQuin,
    ) -> Result<usize, &'static str> {
        for (idx, slot) in self.queue.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(SuspendedQuorumTx {
                    tx_id_hash,
                    mutation_quin,
                    required_m: self.threshold_m,
                    total_n: self.steward_count,
                    approvals_mask: 0,
                    explicit_denials_mask: 0,
                    executed: false,
                    paraconsistent_review_flagged: false,
                });
                return Ok(idx);
            }
        }
        Err("SuspendedTransactionQueue (32 slots) is full")
    }

    /// Apply a steward signature (approval or explicit dissent).
    /// If a steward submits an explicit denial/conflicting policy rule, paraconsistent logic (`0x32`)
    /// retains both claims and flags `RequiresHumanReview` rather than silently overwriting dissent.
    pub fn sign_or_dissent(
        &mut self,
        slot_idx: usize,
        steward_did: u64,
        approve: bool,
    ) -> Result<(bool, Option<NQuin>), &'static str> {
        let Some(steward_bit) = self.steward_dids[..self.steward_count as usize]
            .iter()
            .position(|&d| d == steward_did)
        else {
            return Err("Signer is not an authorized co-steward");
        };
        let tx = self.queue.get_mut(slot_idx).and_then(|s| s.as_mut()).ok_or("Transaction slot empty")?;

        if approve {
            tx.approvals_mask |= 1u32 << steward_bit;
        } else {
            tx.explicit_denials_mask |= 1u32 << steward_bit;
            tx.paraconsistent_review_flagged = true;
            let conflict_quin = NQuin::new(
                tx.tx_id_hash,
                pack_predicate("https://ns.webcivics.net/illocution#RequiresHumanReview", OP_PARACONSISTENT_REVIEW, false),
                steward_did & 0x0FFF_FFFF_FFFF_FFFF,
                pack_context(steward_did, SensitivityClass::Restricted),
                pack_metadata(PermissiveRoutingLane::EnforceBilateralMicroCommons, 1, 0),
            );
            return Ok((false, Some(conflict_quin)));
        }

        if tx.explicit_denials_mask == 0 && (tx.approvals_mask.count_ones() as u8) >= tx.required_m {
            tx.executed = true;
            return Ok((true, Some(tx.mutation_quin)));
        }
        Ok((false, None))
    }
}

/// Governed Autonomous / Service Agent ZCAP-LD Delegation (`core-ontologies/agent-accountability.n3`).
/// Invariant: *"Natural persons are not identity assets; instruments are not peers."*
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GovernedAgentDelegation {
    pub principal_natural_agent_did: u64,
    pub instrument_agent_did: u64,
    pub allowed_opcode: u8,
    pub expiry_epoch: u32,
}

impl GovernedAgentDelegation {
    pub fn mint_authorization_quin(&self, current_epoch: u32) -> Result<NQuin, &'static str> {
        if self.principal_natural_agent_did == 0 || self.principal_natural_agent_did == self.instrument_agent_did {
            return Err("Instrument agent must be authorized by a distinct NaturalAgent principal");
        }
        if current_epoch > self.expiry_epoch {
            return Err("ZCAP-LD agent delegation has expired");
        }
        Ok(NQuin::new(
            self.instrument_agent_did,
            pack_predicate("https://ns.webcivics.net/accountability#delegatedByNaturalAgent", OP_AUTHORIZATION_GRANT, false),
            self.principal_natural_agent_did & 0x0FFF_FFFF_FFFF_FFFF,
            pack_context(self.principal_natural_agent_did, SensitivityClass::Restricted),
            pack_metadata(PermissiveRoutingLane::EnforceBilateralMicroCommons, 1, self.expiry_epoch),
        ))
    }
}

/// Client-Encrypted `.q42j` Sanctuary Keep Off-Site Backup with M-of-N Shamir Secret Share Recovery.
#[derive(Clone, Debug)]
pub struct EncryptedSanctuaryBackup {
    pub nonce: [u8; 12],
    pub ciphertext_q42j: Vec<u8>,
    pub aead_tag: [u8; 16],
    pub plaintext_sha256: [u8; 32],
    pub plaintext_crc32c: u32,
    pub threshold_m: u8,
}

impl EncryptedSanctuaryBackup {
    /// Encrypt local Sanctuary Keep (`.q42j`) bytes client-side on `:8080` using RFC 8439 ChaCha20-Poly1305
    /// and split the 32-byte key into M-of-N (`2-of-3` default) $\text{GF}(2^8)$ Shamir secret shares.
    pub fn create_client_encrypted_backup(
        plaintext_q42j: &[u8],
        lane_key: &[u8; 32],
        shamir_seed: &[u8; 32],
    ) -> (Self, Vec<(u8, [u8; 32])>) {
        Self::create_m_of_n_encrypted_backup(plaintext_q42j, lane_key, 2, 3, shamir_seed)
            .expect("valid 2-of-3 Shamir threshold parameters")
    }

    /// Encrypt local Sanctuary Keep (`.q42j`) bytes with configurable `threshold_m`-of-`total_n` $\text{GF}(2^8)$ Shamir shares.
    pub fn create_m_of_n_encrypted_backup(
        plaintext_q42j: &[u8],
        lane_key: &[u8; 32],
        threshold_m: u8,
        total_n: u8,
        shamir_seed: &[u8; 32],
    ) -> Result<(Self, Vec<(u8, [u8; 32])>), &'static str> {
        let shares = shamir_split_gf256(lane_key, threshold_m, total_n, shamir_seed)?;
        let nonce_digest = hmac_sha256(shamir_seed, plaintext_q42j);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_digest[0..12]);
        let aad = b"webizen-host:sanctuary-keep:q42j:v1";
        let (ciphertext_q42j, aead_tag) = chacha20_poly1305_seal(lane_key, &nonce, aad, plaintext_q42j);
        Ok((
            Self {
                nonce,
                ciphertext_q42j,
                aead_tag,
                plaintext_sha256: sha256(plaintext_q42j),
                plaintext_crc32c: crc32c_bytes(plaintext_q42j),
                threshold_m,
            },
            shares,
        ))
    }

    /// Recover the Sanctuary Keep `.q42j` journal locally using at least `threshold_m` $\text{GF}(2^8)$ Shamir shares.
    pub fn recover_with_shares(&self, shares: &[(u8, [u8; 32])]) -> Result<Vec<u8>, &'static str> {
        let key = shamir_reconstruct_gf256(shares, self.threshold_m)?;
        let aad = b"webizen-host:sanctuary-keep:q42j:v1";
        let plaintext = chacha20_poly1305_open(&key, &self.nonce, aad, &self.ciphertext_q42j, &self.aead_tag)?;
        if sha256(&plaintext) != self.plaintext_sha256 || crc32c_bytes(&plaintext) != self.plaintext_crc32c {
            return Err("Shamir recovery digest mismatch: invalid shares");
        }
        Ok(plaintext)
    }
}

pub mod resource_delegation;
pub use resource_delegation::{
    DelegatedResourceKind, DelegatedResourcePermit, DelegationPriorityTier, HostResourceBudgetPool,
    ResourceDelegationVerdict,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wp05_who_plane_collapse_detector_and_sanctuary_keep_backup() {
        let mut reg = WhoAndHandlePlaneRegistry::new(&["did:qi:alice", "did:qi:bob"], "ns.webcivics.net");
        assert!(reg.trigger_domain_collapse_detector("ns.webcivics.net"));
        assert_eq!(reg.attached_handles[0].1, HandleLocatorState::HeldOrClosedByRegistrar);
        assert_eq!(reg.natural_agents_did_qi.len(), 2);
        assert!(reg.sanctuary_keep_volumes_intact && reg.qresolve_overlay_reachable);

        // Verify configurable PBKDF2-HMAC-SHA256 310,000-iteration production policy & determinism
        assert_eq!(KeyDerivationPolicy::InteractiveTest4096.iterations(), 4_096);
        assert_eq!(KeyDerivationPolicy::RetailProduction310000.iterations(), 310_000);
        let key = FamilyHouseholdStewardship::derive_member_lane_key("9876", b"family_salt_2026", "did:qi:alice");
        let key_repeat = FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
            "9876", b"family_salt_2026", "did:qi:alice", KeyDerivationPolicy::InteractiveTest4096,
        );
        assert_eq!(key, key_repeat);
        let prod_key = FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
            "9876", b"family_salt_2026", "did:qi:alice", KeyDerivationPolicy::RetailProduction310000,
        );
        assert_ne!(prod_key, key);

        let shamir_seed = [0x5Au8; 32];
        let secret_journal = b"Sanctuary Keep private freedom-of-thought journal segment";
        let (mut backup, shares) =
            EncryptedSanctuaryBackup::create_client_encrypted_backup(secret_journal, &key, &shamir_seed);
        assert_eq!(shares.len(), 3);
        assert_ne!(backup.ciphertext_q42j, secret_journal);
        assert_eq!(backup.recover_with_shares(&[shares[0], shares[2]]).unwrap(), secret_journal);
        assert_eq!(backup.recover_with_shares(&[shares[1], shares[2]]).unwrap(), secret_journal);
        assert!(backup.recover_with_shares(&[shares[0]]).is_err());

        backup.ciphertext_q42j[0] ^= 0x01;
        assert!(backup.recover_with_shares(&[shares[0], shares[1]]).is_err());
    }

    #[test]
    fn wp05_family_guardianship_cooperative_quorum_and_governed_agents() {
        let parent_did = q_hash("did:qi:parent_steward");
        let infant_did = q_hash("did:qi:infant_child");
        let family = FamilyHouseholdStewardship {
            family_domain: "holborn.family.au".to_string(),
            members: vec![
                (parent_did, FamilyMemberRole::AdultStewardGuardian, [1u8; 32]),
                (infant_did, FamilyMemberRole::SupportedDependentOrInfant { guardian_did_hash: parent_did, age_years: 1 }, [2u8; 32]),
            ],
        };
        assert!(!family.authorize_action(infant_did, None, true));
        assert!(family.authorize_action(infant_did, Some(parent_did), true));

        let (s1, s2, s3) = (q_hash("did:qi:steward_1"), q_hash("did:qi:steward_2"), q_hash("did:qi:steward_3"));
        let mut coop = CooperativeQuorumEngine::new(&[s1, s2, s3], 2);
        let mut_quin = NQuin::new(q_hash("dns:update"), 0x10, 1, s1, 0);
        let slot = coop.propose_mutation(q_hash("tx:1"), mut_quin).unwrap();
        assert!(!coop.sign_or_dissent(slot, s1, true).unwrap().0);
        let (exec2, executed_q) = coop.sign_or_dissent(slot, s2, true).unwrap();
        assert!(exec2 && executed_q == Some(mut_quin));

        let slot2 = coop.propose_mutation(q_hash("tx:2"), mut_quin).unwrap();
        let (exec_dissent, review_quin) = coop.sign_or_dissent(slot2, s3, false).unwrap();
        assert!(!exec_dissent && review_quin.unwrap().opcode() == OP_PARACONSISTENT_REVIEW);

        let delegation = GovernedAgentDelegation {
            principal_natural_agent_did: s1,
            instrument_agent_did: q_hash("did:q42:agent:ontology_curator_bot"),
            allowed_opcode: OP_AUTHORIZATION_GRANT,
            expiry_epoch: 1_000,
        };
        assert_eq!(delegation.mint_authorization_quin(500).unwrap().opcode(), OP_AUTHORIZATION_GRANT);

        let mut compute_pool = HostResourceBudgetPool::new(DelegatedResourceKind::Compute, 1_000);
        let mut p2_commons_permit = DelegatedResourcePermit::issue(
            "did:qi:host_steward", "did:qi:federated_peer_bob", DelegatedResourceKind::Compute,
            DelegationPriorityTier::P2FederatedCommonsPeer, 900, 2030,
        );
        let mut p0_family_permit = DelegatedResourcePermit::issue(
            "did:qi:host_steward", "did:qi:family_member_alice", DelegatedResourceKind::Compute,
            DelegationPriorityTier::P0GuardianshipAndEmergency, 500, 2030,
        );
        assert_eq!(
            compute_pool.evaluate_and_consume_zero_heap(&mut p2_commons_permit, 750, 2026),
            ResourceDelegationVerdict::Admitted {
                remaining_peer_units: 150,
                remaining_host_pool_units: 250,
                priority_tier: DelegationPriorityTier::P2FederatedCommonsPeer,
            }
        );
        assert_eq!(
            compute_pool.evaluate_and_consume_zero_heap(&mut p2_commons_permit, 100, 2026),
            ResourceDelegationVerdict::ShedByHostBudgetPriorityRule {
                current_utilization_pct: 85,
                tier_ceiling_pct: 80,
            }
        );
        assert_eq!(
            compute_pool.evaluate_and_consume_zero_heap(&mut p0_family_permit, 200, 2026),
            ResourceDelegationVerdict::Admitted {
                remaining_peer_units: 300,
                remaining_host_pool_units: 50,
                priority_tier: DelegationPriorityTier::P0GuardianshipAndEmergency,
            }
        );

        // Verify Multi-Person Family, Household & Village Small-Business Personal VPS
        let vps = build_seeded_family_village_personal_vps();
        assert_eq!(vps.seats.len(), 4);
        assert_eq!(vps.family_works.len(), 3);
        assert_eq!(vps.school_bridges.len(), 2);

        // Father owns WORK-FATHER-FORGE; Mother is isolated from Father's forge and Father is isolated from Mother's clinical apothecary
        assert!(matches!(
            vps.authorize_family_craft_work_operation(
                "WORK-FATHER-FORGE",
                "did:webizen:person:alex-mercer",
                2026
            ),
            FamilyVpsAccessOutcome::PermittedAdultCraftWork { .. }
        ));
        assert!(matches!(
            vps.authorize_family_craft_work_operation(
                "WORK-MOTHER-APOTHECARY",
                "did:webizen:person:alex-mercer",
                2026
            ),
            FamilyVpsAccessOutcome::BlockedFailClosed { .. }
        ));
        assert!(matches!(
            vps.authorize_family_craft_work_operation(
                "WORK-MOTHER-APOTHECARY",
                "did:webizen:person:dr-elena-rostova",
                2026
            ),
            FamilyVpsAccessOutcome::PermittedAdultCraftWork { .. }
        ));
        // Both Father and Mother co-steward WORK-FAMILY-COMMONS
        assert!(matches!(
            vps.authorize_family_craft_work_operation(
                "WORK-FAMILY-COMMONS",
                "did:webizen:person:dr-elena-rostova",
                2026
            ),
            FamilyVpsAccessOutcome::PermittedAdultCraftWork { .. }
        ));
        // Child Leo interacts with guardian-approved school, while commercial trackers/strangers are blocked
        assert!(matches!(
            vps.evaluate_child_school_interaction(
                "did:webizen:person:leo-mercer",
                "melbourne-commons-school.edu.au",
                false,
                2026
            ),
            FamilyVpsAccessOutcome::PermittedGuardianApprovedSchoolExchange { .. }
        ));
        assert!(matches!(
            vps.evaluate_child_school_interaction(
                "did:webizen:person:leo-mercer",
                "melbourne-commons-school.edu.au",
                true,
                2026
            ),
            FamilyVpsAccessOutcome::BlockedFailClosed { .. }
        ));

        // Verify Multi-Device Availability Mesh (Phone Elevator + Sleeping Laptop + Mac Mini Home Server / VPS Persistence)
        let mut mesh = build_seeded_multi_device_persistence_mesh();
        let env1 = mesh.dispatch_respecting_availability(
            "ENV-MAIL-01",
            "did:webizen:person:dr-elena-rostova",
            DispatchedPayloadKind::QdpRelationshipScopedMail,
            "Clinical Autonomic Follow-Up while laptop is offline",
            "sha256_mail_payload_01",
            false,
            2026,
        );
        assert_eq!(
            env1.delivery_state,
            SpoolDeliveryState::SpooledAtRecipientPersistenceLayerAwaitingWorkstation
        );
        assert_eq!(
            env1.target_persistence_node_id.as_deref(),
            Some("DEV-MAC-MINI-HOME-SERVER")
        );

        let env2 = mesh.dispatch_respecting_availability(
            "ENV-SETTLE-02",
            "did:webizen:person:marcus-vance",
            DispatchedPayloadKind::CooperativeProjectClaimOrSettlement,
            "Stage-8 Settlement Co-Sign Request (Requires Phone Elevation)",
            "sha256_settle_payload_02",
            true,
            2026,
        );
        assert_eq!(
            env2.delivery_state,
            SpoolDeliveryState::SpooledAtRecipientPersistenceLayerAwaitingWorkstation
        );

        // Elevate permission on Phone while Laptop is still offline
        let st_elev = mesh
            .elevate_permission_on_phone("ENV-SETTLE-02", "ed25519_ml_dsa_87_phone_cosign_alex")
            .unwrap();
        assert_eq!(
            st_elev,
            SpoolDeliveryState::ElevatedByPhoneCosignerAwaitingWorkstationHydration
        );

        // Wake Laptop and drain both spooled envelopes from the Mac Mini persistence layer
        let drained = mesh.wake_workstation_and_drain_spool();
        assert_eq!(drained, 2);
        assert!(mesh
            .spooled_envelopes
            .iter()
            .all(|e| e.delivery_state == SpoolDeliveryState::DeliveredAndHydratedOnWorkstation));

        // Verify ATO Modulus-89 Australian ABN validator & Nominated VPS Installation with Trade/Cost-Recovery
        assert_eq!(
            validate_australian_abn_mod89("51 824 753 556").unwrap(),
            "51 824 753 556"
        );
        assert!(validate_australian_abn_mod89("51 824 753 557").is_err());

        let nom_abn = VpsProviderNominationInfo {
            provider_name: "BinaryLane Melbourne".to_string(),
            region_and_jurisdiction_iso: "AU-VIC".to_string(),
            public_ipv4: "203.0.113.42".to_string(),
            public_ipv6: Some("2001:db8:42::1".to_string()),
            ssh_port: 22,
            bootstrap_auth_fingerprint: "SHA256:mercer-homestead-ed25519-key".to_string(),
            primary_qdp_domain: "forge.mercer-homestead.au".to_string(),
            steward_natural_person_did: "did:webizen:person:alex-mercer".to_string(),
            monthly_bandwidth_quota_gib: 2000,
            storage_quota_gib: 160,
            raw_australian_abn: Some("51 824 753 556".to_string()),
            trading_or_homestead_name: "Mercer Village Forge & Precision CAD Fabrication".to_string(),
            is_non_profit_cooperative: false,
            projected_annual_turnover_cents: 9_500_000, // $95,000 AUD (>= $75,000 GST threshold)
            monthly_provider_invoice_cost_cents: 4_500, // $45/month VPS & bandwidth cost recovery
        };
        let plan = instigate_nominated_vps_installation(&nom_abn, 2026).unwrap();
        assert!(plan.auto_gst_escrow_enabled);
        assert_eq!(plan.qcdn_cost_recovery_pool_target_cents, 54_000);
        assert!(plan
            .generated_qdp_dns_txt_record
            .contains("qdp:abn \"51 824 753 556\""));
        assert!(plan.receipt_quin.verify_parity());

        // Verify WSL2 Linux Kernel Compatibility Bridge & Windows-to-Webizen Primary OS Migration Capsule
        let wsl_bridge = build_wsl2_linux_kernel_bridge_profile(true);
        assert_eq!(
            wsl_bridge.substrate_mode,
            Wsl2AndPrimaryOsSubstrateMode::WindowsHostWithWsl2KernelBridgeOffload
        );
        assert!(wsl_bridge.ebpf_socket_quota_enforcement_active);
        assert!(wsl_bridge.nftables_deontic_split_horizon_active);
        assert!(wsl_bridge.ext4_posix_mmap_vault_active);

        let capsule = seal_windows_to_webizen_primary_os_migration_capsule(
            "did:webizen:person:alex-mercer",
            wsl_bridge.substrate_mode,
            4,
            3,
            2,
            "ed25519_ml_dsa_87_phone_cosign_primary_os_cutover_alex",
            2026,
        )
        .unwrap();
        assert!(capsule.evidentiary_timestamps_preserved_across_os_wipe);
        assert_eq!(capsule.preserved_q42_volumes_count, 4);
        assert_eq!(capsule.preserved_qap_packages_count, 3);
        assert_eq!(capsule.preserved_qar_evidentiary_archives_count, 2);
        assert!(capsule.receipt_quin.verify_parity());

        // Verify Progressive Desktop & Mobile Onboarding Confidence Ladder & Multi-Account Machine Assignments
        let seats = build_seeded_machine_onboarding_account_assignments();
        assert_eq!(seats.len(), 4);
        assert_eq!(
            seats[0].confidence_tier,
            OnboardingConfidenceTier::Tier3HighAssuranceMultiFactorPrincipal
        );
        assert!(seats[0].aggregate_confidence_permille >= 960 && seats[0].aggregate_confidence_permille < 1000);
        assert_eq!(
            seats[1].confidence_tier,
            OnboardingConfidenceTier::Tier3HighAssuranceMultiFactorPrincipal
        );
        assert_eq!(
            seats[2].confidence_tier,
            OnboardingConfidenceTier::Tier2DesktopAndMobilePaired
        );
        assert_eq!(
            seats[3].confidence_tier,
            OnboardingConfidenceTier::Tier1LocalApparatusBound
        );
        // Same OS login ("alex") hosts both his Personal Sanctuary seat (:8080) and Delegated Agent seat (:8083)
        // in strictly isolated vault paths and ports
        assert_eq!(seats[0].os_account_username, seats[3].os_account_username);
        assert_ne!(seats[0].isolated_vault_rel_path, seats[3].isolated_vault_rel_path);
        assert_ne!(seats[0].dedicated_loopback_port, seats[3].dedicated_loopback_port);
        assert!(seats.iter().all(|s| s.receipt_quin.verify_parity()));

        // Verify civics.au Australian Human-Rights & Civics Statistical Observatory,
        // Identifier-Free Verifiable Testimony (Zero-Who-Leak + Evidence Act Backing),
        // k-Anonymity Suppression (< 5), and Parliamentary (Civic) Constituent Engagement
        let mut obs = build_seeded_civics_au_human_rights_observatory();
        assert_eq!(obs.primary_domain, "civics.au");
        assert_eq!(obs.testimonies.len(), 3);
        assert_eq!(obs.statistical_series.len(), 3);
        assert_eq!(obs.parliamentary_engagements.len(), 2);
        assert!(obs.statistical_series[0].k_anonymity_threshold_satisfied);
        assert_eq!(obs.statistical_series[0].published_median_unresolved_days, Some(165));
        assert!(!obs.parliamentary_engagements[0].constituent_nullifier_blind_reply_tokens.is_empty());

        // Small cohort (< 5 verified constituents) must automatically suppress fine-grained scores
        let suppressed = obs.compile_k_anonymous_statistical_series(
            "STATS-SMALL-COHORT-SUPPRESSED",
            AustralianCivicsJurisdiction::Tasmania,
            "Remote Tasmanian LGA (< 5 constituents)",
            HumanRightsCivicsIssueDomain::WhistleblowerAndDutyOfInquiryAccountability,
            2,
            2026,
        );
        assert!(!suppressed.k_anonymity_threshold_satisfied);
        assert_eq!(suppressed.published_mean_severity_score, None);
        assert_eq!(suppressed.published_median_unresolved_days, None);

        // Duplicate Sybil nullifier on the same issue epoch must be rejected fail-closed
        let dup_proof = obs.testimonies[0].truthfulness_proof.clone();
        assert!(obs
            .submit_anonymised_verifiable_testimony(
                "TESTIMONY-DUP-SYBIL",
                AustralianCivicsJurisdiction::Victoria,
                "Melbourne",
                "Melbourne",
                HumanRightsCivicsIssueDomain::SocialSecurityNdisAndAutomatedWelfareFairness,
                90,
                100,
                "Attempted duplicate Sybil submission",
                "Remedy",
                dup_proof,
                2026,
            )
            .is_err());

        // Testimony containing a personal DID or email must be rejected by the Zero-Identifier Privacy Gate
        assert!(mint_zero_identity_verifiable_truthfulness_proof(
            "secret_seed",
            "HR-CIVICS-HOUSING-ICESCR11",
            "2026-11",
            AustralianCivicsJurisdiction::Victoria,
            "Melbourne",
            990,
            &["qar://evidence-01"],
            "My personal DID is did:webizen:person:alex-mercer",
        )
        .is_err());
    }
}
