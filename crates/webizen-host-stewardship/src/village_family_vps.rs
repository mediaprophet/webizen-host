//! Multi-Person Family, Household & Village Small-Business Personal VPS (`webizen-host`).
//!
//! Models the enduring human pattern of the village family homestead — where a household
//! operates both a shared family home and distinct craft, trade, or professional works
//! (such as a father's blacksmith/engineering workshop and a mother's clinical/apothecary
//! practice), alongside dedicated, guardian-stewarded services for children interacting
//! with schools — deployed either on a local home server (`:8080`), an online cloud VPS
//! (`:4242`), or a hybrid paired topology.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use crate::{FamilyHouseholdStewardship, KeyDerivationPolicy};
use webizen_host_core::{
    pack_context, pack_metadata, pack_predicate, q_hash, NQuin, PermissiveRoutingLane,
    SensitivityClass,
};

/// Deployment topology for a Personal & Family `webizen-host` VPS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonalVpsTopologyMode {
    /// Local household hardware appliance (`:8080` LAN / mesh homestead server).
    LocalHomesteadAppliance,
    /// Online cloud VPS (`:4242` public front-door relay + encrypted `.q42j` Shamir backup shards).
    OnlineCloudVpsRelay,
    /// Hybrid paired topology: local Sanctuary Keep hardware (`:8080`) paired with an online
    /// cloud VPS front-door (`:4242`) via Noise_XX + ML-KEM-768/1024 + QDNF tunnel.
    HybridPairedLocalAndCloudVps,
}

impl PersonalVpsTopologyMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalHomesteadAppliance => "Local Homestead Appliance (:8080 LAN/Mesh Sanctuary Keep)",
            Self::OnlineCloudVpsRelay => "Online Cloud VPS Front-Door (:4242 Encrypted .q42j Relay)",
            Self::HybridPairedLocalAndCloudVps => "Hybrid Paired Local Homestead (:8080) + Online Cloud VPS (:4242)",
        }
    }
}

/// Role of a natural person seat on a Family & Village Personal VPS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HouseholdSeatRole {
    /// Adult parent/steward operating independent craft, trade, or fiduciary works (e.g. Father / Mother).
    AdultStewardAndCraftPrincipal {
        kinship_label: String,
        fiduciary_or_trade_title: String,
    },
    /// Child or adolescent dependent protected by `GuardianshipSemantics` (`UNCRC` + `spc:GuardianshipArrangement`).
    ChildOrAdolescentDependent {
        age_years: u8,
        guardian_dids: Vec<String>,
        enrolled_school_domain: Option<String>,
    },
    /// Supported elder or extended family member with optional co-signatory advocate.
    SupportedElderOrKin {
        kinship_label: String,
        advocate_guardian_did: Option<String>,
    },
}

/// An isolated natural-person seat on the Family & Village Personal VPS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HouseholdVpsMemberSeat {
    pub seat_id: String,
    pub natural_person_did: String,
    pub display_name: String,
    pub personal_subdomain: String,
    pub role: HouseholdSeatRole,
    pub isolated_slg_arena_mib: u32,
    pub derived_sanctuary_lane_key: [u8; 32],
}

/// A distinct craft, small-business shopfront, or professional practice hosted on the Family VPS
/// (e.g. Father's Blacksmith/Engineering Forge vs. Mother's Clinical Apothecary/Practice).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VillageShopfrontOrCraftWork {
    pub work_id: String,
    pub title: String,
    pub craft_archetype: String,
    pub shopfront_subdomain: String,
    pub owner_principal_did: String,
    pub co_steward_dids: Vec<String>,
    pub treasury_account_id: String,
    pub hosted_qap_ids: Vec<String>,
    pub public_qcdn_catalog_enabled: bool,
    pub isolated_from_other_family_works: bool,
}

/// A guardian-authorized educational bridge connecting a child's seat on the Family VPS
/// (`school.<child>.<family-domain>`) with an external school (`<school-domain>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildSchoolFederationBridge {
    pub bridge_id: String,
    pub child_did: String,
    pub child_school_subdomain: String,
    pub school_institution_domain: String,
    pub school_institution_name: String,
    pub approving_guardian_dids: Vec<String>,
    pub required_guardian_quorum: usize,
    pub retain_learning_claims_in_family_vps: bool,
    pub block_unconsented_commercial_or_stranger_contact: bool,
    pub active: bool,
}

/// Outcome of evaluating an inbound or outbound request to a Child/School service or Family Work on the VPS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FamilyVpsAccessOutcome {
    /// Permitted adult craft/shopfront operation in the owner's isolated compartment.
    PermittedAdultCraftWork {
        work_id: String,
        shopfront_subdomain: String,
        receipt_quin: NQuin,
    },
    /// Permitted child-school interaction under verified parental guardian quorum; learning
    /// portfolio & `cap:LearningClaim` credentials stay anchored in the child's family VPS vault.
    PermittedGuardianApprovedSchoolExchange {
        bridge_id: String,
        child_school_subdomain: String,
        receipt_quin: NQuin,
    },
    /// Blocked fail-closed: cross-tenant interference, missing guardian quorum, or unconsented contact with a minor.
    BlockedFailClosed {
        reason: String,
        receipt_quin: NQuin,
    },
}

/// Complete Multi-Tenant Family, Household & Village Small-Business Personal VPS Node (`webizen-host`).
#[derive(Clone, Debug)]
pub struct FamilyVillagePersonalVps {
    pub vps_node_id: String,
    pub homestead_root_domain: String,
    pub topology: PersonalVpsTopologyMode,
    pub local_sanctuary_bind: String,
    pub online_relay_bind: Option<String>,
    pub seats: Vec<HouseholdVpsMemberSeat>,
    pub family_works: Vec<VillageShopfrontOrCraftWork>,
    pub school_bridges: Vec<ChildSchoolFederationBridge>,
}

impl FamilyVillagePersonalVps {
    /// Evaluates whether `caller_did` is permitted to manage or publish to a specific
    /// `VillageShopfrontOrCraftWork` on the Family VPS, enforcing compartment isolation
    /// between Father's works, Mother's works, and children's seats.
    pub fn authorize_family_craft_work_operation(
        &self,
        work_id: &str,
        caller_did: &str,
        now_epoch: u32,
    ) -> FamilyVpsAccessOutcome {
        let make_quin = |code: u64| {
            NQuin::new(
                q_hash(work_id),
                pack_predicate("vps:familyCraftWorkAccess", 0x71, code == 0),
                q_hash(caller_did),
                pack_context(
                    q_hash(&self.homestead_root_domain),
                    SensitivityClass::Restricted,
                ),
                pack_metadata(PermissiveRoutingLane::EnforceBilateralMicroCommons, now_epoch, 1),
            )
        };

        let Some(work) = self.family_works.iter().find(|w| w.work_id == work_id) else {
            return FamilyVpsAccessOutcome::BlockedFailClosed {
                reason: format!("Work '{work_id}' not found on Family VPS '{}'", self.homestead_root_domain),
                receipt_quin: make_quin(0),
            };
        };

        // Minor seats cannot administer adult commercial/clinical shopfronts
        if let Some(seat) = self.seats.iter().find(|s| s.natural_person_did == caller_did) {
            if matches!(seat.role, HouseholdSeatRole::ChildOrAdolescentDependent { .. }) {
                return FamilyVpsAccessOutcome::BlockedFailClosed {
                    reason: format!(
                        "Blocked: minor dependent seat '{}' cannot administer adult shopfront '{}'",
                        seat.display_name, work.shopfront_subdomain
                    ),
                    receipt_quin: make_quin(0),
                };
            }
        }

        if work.owner_principal_did == caller_did
            || work.co_steward_dids.iter().any(|d| d == caller_did)
        {
            FamilyVpsAccessOutcome::PermittedAdultCraftWork {
                work_id: work.work_id.clone(),
                shopfront_subdomain: work.shopfront_subdomain.clone(),
                receipt_quin: make_quin(1),
            }
        } else {
            FamilyVpsAccessOutcome::BlockedFailClosed {
                reason: format!(
                    "Compartment Isolation: '{}' is owned by '{}' and isolated from caller '{}'",
                    work.shopfront_subdomain, work.owner_principal_did, caller_did
                ),
                receipt_quin: make_quin(0),
            }
        }
    }

    /// Evaluates an educational interaction between an external school (`caller_school_domain`)
    /// and a child's seat (`child_did`) on the Family VPS.
    pub fn evaluate_child_school_interaction(
        &self,
        child_did: &str,
        caller_school_domain: &str,
        is_commercial_tracker_or_unverified_stranger: bool,
        now_epoch: u32,
    ) -> FamilyVpsAccessOutcome {
        let make_quin = |code: u64| {
            NQuin::new(
                q_hash(child_did),
                pack_predicate("vps:childSchoolFederationGate", 0x72, code == 0),
                q_hash(caller_school_domain),
                pack_context(
                    q_hash(&self.homestead_root_domain),
                    SensitivityClass::Restricted,
                ),
                pack_metadata(PermissiveRoutingLane::EnforceBilateralMicroCommons, now_epoch, 1),
            )
        };

        if is_commercial_tracker_or_unverified_stranger {
            return FamilyVpsAccessOutcome::BlockedFailClosed {
                reason: "Child Protection Gate: blocked unconsented commercial tracker or unverified stranger contact with minor seat".to_string(),
                receipt_quin: make_quin(0),
            };
        }

        let Some(bridge) = self
            .school_bridges
            .iter()
            .find(|b| b.child_did == child_did && b.school_institution_domain.eq_ignore_ascii_case(caller_school_domain))
        else {
            return FamilyVpsAccessOutcome::BlockedFailClosed {
                reason: format!(
                    "Child Protection Gate: domain '{caller_school_domain}' has no guardian-approved school federation bridge for '{child_did}'"
                ),
                receipt_quin: make_quin(0),
            };
        };

        if !bridge.active || bridge.approving_guardian_dids.len() < bridge.required_guardian_quorum {
            return FamilyVpsAccessOutcome::BlockedFailClosed {
                reason: format!(
                    "Child Protection Gate: school bridge '{}' lacks required parental guardian quorum ({}/{})",
                    bridge.bridge_id,
                    bridge.approving_guardian_dids.len(),
                    bridge.required_guardian_quorum
                ),
                receipt_quin: make_quin(0),
            };
        }

        FamilyVpsAccessOutcome::PermittedGuardianApprovedSchoolExchange {
            bridge_id: bridge.bridge_id.clone(),
            child_school_subdomain: bridge.child_school_subdomain.clone(),
            receipt_quin: make_quin(1),
        }
    }
}

/// Builds a canonical seeded Family & Village Small-Business Personal VPS (`mercer-homestead.au`)
/// demonstrating:
/// - Hybrid paired local homestead appliance (`:8080`) + online cloud VPS relay (`:4242`),
/// - Father's work (`forge.mercer-homestead.au` — Village Blacksmith & Precision CAD Fabrication Shop),
/// - Mother's work (`apothecary.mercer-homestead.au` — Clinical Sanctuary & Autonomic Practice),
/// - Shared Household Commons (`commons.mercer-homestead.au`),
/// - Two children (`leo.mercer-homestead.au`, age 11, and `maya.mercer-homestead.au`, age 15)
///   with parental guardian-approved school federation bridges to `melbourne-commons-school.edu.au`.
pub fn build_seeded_family_village_personal_vps() -> FamilyVillagePersonalVps {
    let salt = b"mercer-homestead-2026-salt";
    let alex_did = "did:webizen:person:alex-mercer";
    let elena_did = "did:webizen:person:dr-elena-rostova";
    let leo_did = "did:webizen:person:leo-mercer";
    let maya_did = "did:webizen:person:maya-mercer";

    let seats = vec![
        HouseholdVpsMemberSeat {
            seat_id: "SEAT-FATHER-ALEX".to_string(),
            natural_person_did: alex_did.to_string(),
            display_name: "Alex Mercer (Father · Master Blacksmith & Precision CAD Fabricator)".to_string(),
            personal_subdomain: "alex.mercer-homestead.au".to_string(),
            role: HouseholdSeatRole::AdultStewardAndCraftPrincipal {
                kinship_label: "Father & Co-Steward Guardian".to_string(),
                fiduciary_or_trade_title: "Master Blacksmith, Toolmaker & Systems Engineer".to_string(),
            },
            isolated_slg_arena_mib: 42,
            derived_sanctuary_lane_key: FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
                "4210",
                salt,
                alex_did,
                KeyDerivationPolicy::InteractiveTest4096,
            ),
        },
        HouseholdVpsMemberSeat {
            seat_id: "SEAT-MOTHER-ELENA".to_string(),
            natural_person_did: elena_did.to_string(),
            display_name: "Dr. Elena Rostova-Mercer (Mother · Clinical Psychiatrist & Apothecary)".to_string(),
            personal_subdomain: "elena.mercer-homestead.au".to_string(),
            role: HouseholdSeatRole::AdultStewardAndCraftPrincipal {
                kinship_label: "Mother & Co-Steward Guardian".to_string(),
                fiduciary_or_trade_title: "Specialist Medical Practitioner (AHPRA MED0001849201)".to_string(),
            },
            isolated_slg_arena_mib: 42,
            derived_sanctuary_lane_key: FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
                "7742",
                salt,
                elena_did,
                KeyDerivationPolicy::InteractiveTest4096,
            ),
        },
        HouseholdVpsMemberSeat {
            seat_id: "SEAT-CHILD-LEO".to_string(),
            natural_person_did: leo_did.to_string(),
            display_name: "Leo Mercer (Child · Age 11 · Year 6 Student)".to_string(),
            personal_subdomain: "leo.mercer-homestead.au".to_string(),
            role: HouseholdSeatRole::ChildOrAdolescentDependent {
                age_years: 11,
                guardian_dids: vec![alex_did.to_string(), elena_did.to_string()],
                enrolled_school_domain: Some("melbourne-commons-school.edu.au".to_string()),
            },
            isolated_slg_arena_mib: 42,
            derived_sanctuary_lane_key: FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
                "1106",
                salt,
                leo_did,
                KeyDerivationPolicy::InteractiveTest4096,
            ),
        },
        HouseholdVpsMemberSeat {
            seat_id: "SEAT-CHILD-MAYA".to_string(),
            natural_person_did: maya_did.to_string(),
            display_name: "Maya Mercer (Adolescent · Age 15 · Year 10 STEM & Music Apprentice)".to_string(),
            personal_subdomain: "maya.mercer-homestead.au".to_string(),
            role: HouseholdSeatRole::ChildOrAdolescentDependent {
                age_years: 15,
                guardian_dids: vec![alex_did.to_string(), elena_did.to_string()],
                enrolled_school_domain: Some("melbourne-commons-school.edu.au".to_string()),
            },
            isolated_slg_arena_mib: 42,
            derived_sanctuary_lane_key: FamilyHouseholdStewardship::derive_member_lane_key_with_policy(
                "1510",
                salt,
                maya_did,
                KeyDerivationPolicy::InteractiveTest4096,
            ),
        },
    ];

    let family_works = vec![
        VillageShopfrontOrCraftWork {
            work_id: "WORK-FATHER-FORGE".to_string(),
            title: "Mercer Village Forge & Precision CAD Fabrication Workshop".to_string(),
            craft_archetype: "Village Blacksmith, Custom Joinery & Precision Engineering Shopfront".to_string(),
            shopfront_subdomain: "forge.mercer-homestead.au".to_string(),
            owner_principal_did: alex_did.to_string(),
            co_steward_dids: vec![],
            treasury_account_id: "acct-father-forge-trade".to_string(),
            hosted_qap_ids: vec!["poet".to_string(), "cooperative-projects".to_string()],
            public_qcdn_catalog_enabled: true,
            isolated_from_other_family_works: true,
        },
        VillageShopfrontOrCraftWork {
            work_id: "WORK-MOTHER-APOTHECARY".to_string(),
            title: "Rostova Village Clinical Practice & Autonomic Sanctuary Dispensary".to_string(),
            craft_archetype: "Family Doctor, Autonomic Telehealth & Herbal/Pharmacokinetic Apothecary".to_string(),
            shopfront_subdomain: "apothecary.mercer-homestead.au".to_string(),
            owner_principal_did: elena_did.to_string(),
            co_steward_dids: vec![],
            treasury_account_id: "acct-mother-clinical-practice".to_string(),
            hosted_qap_ids: vec!["wellfair".to_string()],
            public_qcdn_catalog_enabled: true,
            isolated_from_other_family_works: true,
        },
        VillageShopfrontOrCraftWork {
            work_id: "WORK-FAMILY-COMMONS".to_string(),
            title: "Mercer Household Commons, Kitchen Ledger & Solar Microgrid".to_string(),
            craft_archetype: "Shared Family Homestead Calendar, Nutrition & Mutual Stewardship".to_string(),
            shopfront_subdomain: "commons.mercer-homestead.au".to_string(),
            owner_principal_did: alex_did.to_string(),
            co_steward_dids: vec![elena_did.to_string()],
            treasury_account_id: "acct-family-household-commons".to_string(),
            hosted_qap_ids: vec!["wellfair".to_string(), "cooperative-projects".to_string()],
            public_qcdn_catalog_enabled: false,
            isolated_from_other_family_works: true,
        },
    ];

    let school_bridges = vec![
        ChildSchoolFederationBridge {
            bridge_id: "BRIDGE-SCHOOL-LEO-01".to_string(),
            child_did: leo_did.to_string(),
            child_school_subdomain: "school.leo.mercer-homestead.au".to_string(),
            school_institution_domain: "melbourne-commons-school.edu.au".to_string(),
            school_institution_name: "Melbourne Cooperative & Civic Grammar School".to_string(),
            approving_guardian_dids: vec![alex_did.to_string(), elena_did.to_string()],
            required_guardian_quorum: 1,
            retain_learning_claims_in_family_vps: true,
            block_unconsented_commercial_or_stranger_contact: true,
            active: true,
        },
        ChildSchoolFederationBridge {
            bridge_id: "BRIDGE-SCHOOL-MAYA-02".to_string(),
            child_did: maya_did.to_string(),
            child_school_subdomain: "school.maya.mercer-homestead.au".to_string(),
            school_institution_domain: "melbourne-commons-school.edu.au".to_string(),
            school_institution_name: "Melbourne Cooperative & Civic Grammar School".to_string(),
            approving_guardian_dids: vec![alex_did.to_string(), elena_did.to_string()],
            required_guardian_quorum: 1,
            retain_learning_claims_in_family_vps: true,
            block_unconsented_commercial_or_stranger_contact: true,
            active: true,
        },
    ];

    FamilyVillagePersonalVps {
        vps_node_id: "VPS-MERCER-HOMESTEAD-AU-01".to_string(),
        homestead_root_domain: "mercer-homestead.au".to_string(),
        topology: PersonalVpsTopologyMode::HybridPairedLocalAndCloudVps,
        local_sanctuary_bind: "192.168.1.42:8080".to_string(),
        online_relay_bind: Some("vps.mercer-homestead.au:4242".to_string()),
        seats,
        family_works,
        school_bridges,
    }
}
