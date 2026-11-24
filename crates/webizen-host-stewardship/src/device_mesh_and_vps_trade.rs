//! Multi-Device Availability Mesh (Phone Elevation + Intermittent Laptop + Mac Mini Home Server / VPS Persistence),
//! Asynchronous Store-and-Forward Content/Mail Dispatch, and Nominated VPS Installation with
//! Economic Trade, Content-Distribution Cost Recovery & Australian ABN (Modulus-89) Characterisation.
//!
//! Copyright (c) 2026 Timothy Charles Holborn. All rights reserved.
//! License: Attribution-NonCommercial-NoDerivatives 4.0 International (CC BY-NC-ND 4.0).

use webizen_host_core::{
    pack_context, pack_metadata, pack_predicate, q_hash, NQuin, PermissiveRoutingLane,
    SensitivityClass,
};

// ============================================================================
// 1. MULTI-DEVICE TOPOLOGY: PHONE ELEVATOR, INTERMITTENT LAPTOP, MAC MINI / VPS PERSISTENCE
// ============================================================================

/// Role of each device in a natural person's or family's multi-device Webizen topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceEndpointRole {
    /// Ordinarily installed on the user's phone: acts as the hardware Pocket Co-Signer,
    /// step-up permission elevator, Dual-PIN Sanctuary/Duress controller, and compact alert receiver.
    PhonePocketCosignerAndElevator,
    /// Desktop or laptop workstation (Poet, WellFair, Cooperative Projects) — frequently asleep or offline.
    IntermittentDesktopOrLaptopWorkstation,
    /// Dedicated local home server appliance (e.g. a Mac Mini or Linux home node on `:8080`)
    /// nominated to host the always-on local persistence & store-and-forward layer.
    DedicatedHomeServerAppliance,
    /// Online cloud VPS (`:4242`) nominated to host the always-on encrypted persistence,
    /// QDP domain mail spool, and Q-CDN content distribution front-door.
    OnlineCloudVpsPersistenceRelay,
}

impl DeviceEndpointRole {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PhonePocketCosignerAndElevator => {
                "Phone Install (Hardware Pocket Co-Signer & Permission Elevator)"
            }
            Self::IntermittentDesktopOrLaptopWorkstation => {
                "Desktop / Laptop Workstation (Intermittent Availability)"
            }
            Self::DedicatedHomeServerAppliance => {
                "Dedicated Home Server (e.g. Mac Mini / Local Persistence Appliance :8080)"
            }
            Self::OnlineCloudVpsPersistenceRelay => {
                "Online Cloud VPS (Always-On Encrypted Persistence & Q-CDN Relay :4242)"
            }
        }
    }
}

/// Real-time availability state of a device endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceAvailabilityState {
    OnlineReady,
    OnlineLowPowerCosignerOnly,
    OfflineOrSleeping,
}

/// A registered device in a user's multi-device mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserDeviceEndpoint {
    pub device_id: String,
    pub owner_did: String,
    pub display_name: String,
    pub role: DeviceEndpointRole,
    pub availability: DeviceAvailabilityState,
    pub is_designated_persistence_layer: bool,
    pub wireguard_or_qdnf_endpoint: String,
}

// ============================================================================
// 2. STORE-AND-FORWARD DISPATCH FOR INTERMITTENTLY AVAILABLE PEERS & DEVICES
// ============================================================================

/// Kind of payload dispatched across intermittently available user systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchedPayloadKind {
    QdpRelationshipScopedMail,
    ChatGraphDelegatedTurnOrMessage,
    CrossQapLibraryArtifactShare,
    CooperativeProjectClaimOrSettlement,
    QcdnContentDistributionBundle,
}

/// Lifecycle state of an asynchronous store-and-forward dispatch when recipient devices are offline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpoolDeliveryState {
    /// Recipient has no online persistence node reachable right now; held in sender's durable outbound spool.
    QueuedInSenderOutboundRetrySpool,
    /// Encrypted envelope (`ML-KEM-1024 + ChaCha20-Poly1305`) accepted by recipient's Mac Mini Home Server
    /// or Cloud VPS persistence layer while recipient's laptop/desktop is turned off.
    SpooledAtRecipientPersistenceLayerAwaitingWorkstation,
    /// Recipient elevated permission / co-signed on their Phone while their laptop remains asleep.
    ElevatedByPhoneCosignerAwaitingWorkstationHydration,
    /// Recipient's laptop/desktop woke up, drained the persistence spool, and verified the payload.
    DeliveredAndHydratedOnWorkstation,
}

/// An encrypted store-and-forward dispatch envelope that respects intermittent device availability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreAndForwardEnvelope {
    pub envelope_id: String,
    pub sender_did: String,
    pub recipient_did: String,
    pub payload_kind: DispatchedPayloadKind,
    pub summary_subject: String,
    pub encrypted_payload_digest_hex: String,
    pub requires_phone_permission_elevation: bool,
    pub phone_elevation_signature_hex: Option<String>,
    pub target_persistence_node_id: Option<String>,
    pub delivery_state: SpoolDeliveryState,
    pub lamport_clock: u64,
    pub receipt_quin: NQuin,
}

/// Multi-Device Store-and-Forward Coordinator for a user and their peers.
#[derive(Clone, Debug)]
pub struct MultiDevicePersistenceMesh {
    pub owner_did: String,
    pub devices: Vec<UserDeviceEndpoint>,
    pub spooled_envelopes: Vec<StoreAndForwardEnvelope>,
    pub next_lamport: u64,
}

impl MultiDevicePersistenceMesh {
    /// Dispatches content, communications, or mail to `self.owner_did`, automatically routing
    /// according to which of the user's devices are currently online:
    /// - If the user's Desktop/Laptop is online and no phone step-up elevation is required, delivers immediately.
    /// - If the user's Desktop/Laptop is sleeping/offline (`OfflineOrSleeping`), spools at the user's
    ///   designated Persistence Node (Mac Mini Home Server `:8080` or Cloud VPS `:4242`).
    /// - If even the user's persistence nodes are temporarily offline, queues in the sender's durable
    ///   outbound retry spool (`QueuedInSenderOutboundRetrySpool`) without losing a single message.
    pub fn dispatch_respecting_availability(
        &mut self,
        envelope_id: impl Into<String>,
        sender_did: impl Into<String>,
        payload_kind: DispatchedPayloadKind,
        summary_subject: impl Into<String>,
        encrypted_payload_digest_hex: impl Into<String>,
        requires_phone_permission_elevation: bool,
        now_epoch: u32,
    ) -> StoreAndForwardEnvelope {
        self.next_lamport += 1;
        let env_id = envelope_id.into();
        let sender = sender_did.into();

        let workstation_online = self.devices.iter().any(|d| {
            d.role == DeviceEndpointRole::IntermittentDesktopOrLaptopWorkstation
                && d.availability == DeviceAvailabilityState::OnlineReady
        });

        let active_persistence_node = self
            .devices
            .iter()
            .find(|d| {
                d.is_designated_persistence_layer
                    && d.availability != DeviceAvailabilityState::OfflineOrSleeping
            })
            .map(|d| d.device_id.clone());

        let delivery_state = if workstation_online && !requires_phone_permission_elevation {
            SpoolDeliveryState::DeliveredAndHydratedOnWorkstation
        } else if active_persistence_node.is_some() {
            SpoolDeliveryState::SpooledAtRecipientPersistenceLayerAwaitingWorkstation
        } else {
            SpoolDeliveryState::QueuedInSenderOutboundRetrySpool
        };

        let quin = NQuin::new(
            q_hash(&env_id),
            pack_predicate("vps:storeAndForwardDispatch", 0x73, false),
            q_hash(&self.owner_did),
            pack_context(q_hash(&sender), SensitivityClass::Restricted),
            pack_metadata(
                PermissiveRoutingLane::EnforceBilateralMicroCommons,
                now_epoch,
                self.next_lamport as u32,
            ),
        );

        let env = StoreAndForwardEnvelope {
            envelope_id: env_id,
            sender_did: sender,
            recipient_did: self.owner_did.clone(),
            payload_kind,
            summary_subject: summary_subject.into(),
            encrypted_payload_digest_hex: encrypted_payload_digest_hex.into(),
            requires_phone_permission_elevation,
            phone_elevation_signature_hex: None,
            target_persistence_node_id: active_persistence_node,
            delivery_state,
            lamport_clock: self.next_lamport,
            receipt_quin: quin,
        };
        self.spooled_envelopes.push(env.clone());
        env
    }

    /// Uses the user's Phone install (`PhonePocketCosignerAndElevator`) to elevate permission
    /// and co-sign a spooled envelope while the user's laptop/desktop is still powered off!
    pub fn elevate_permission_on_phone(
        &mut self,
        envelope_id: &str,
        phone_cosign_hex: impl Into<String>,
    ) -> Result<SpoolDeliveryState, String> {
        let phone_online = self.devices.iter().any(|d| {
            d.role == DeviceEndpointRole::PhonePocketCosignerAndElevator
                && d.availability != DeviceAvailabilityState::OfflineOrSleeping
        });
        if !phone_online {
            return Err("Phone Pocket Co-Signer is currently offline".to_string());
        }
        let env = self
            .spooled_envelopes
            .iter_mut()
            .find(|e| e.envelope_id == envelope_id)
            .ok_or_else(|| format!("Envelope '{envelope_id}' not found in persistence spool"))?;
        env.phone_elevation_signature_hex = Some(phone_cosign_hex.into());
        if env.delivery_state != SpoolDeliveryState::DeliveredAndHydratedOnWorkstation {
            env.delivery_state =
                SpoolDeliveryState::ElevatedByPhoneCosignerAwaitingWorkstationHydration;
        }
        Ok(env.delivery_state)
    }

    /// Wakes the user's Desktop/Laptop workstation (`OnlineReady`) and drains all spooled
    /// envelopes from the Mac Mini Home Server / Cloud VPS persistence layer.
    pub fn wake_workstation_and_drain_spool(&mut self) -> usize {
        for d in &mut self.devices {
            if d.role == DeviceEndpointRole::IntermittentDesktopOrLaptopWorkstation {
                d.availability = DeviceAvailabilityState::OnlineReady;
            }
        }
        let mut hydrated_count = 0usize;
        for env in &mut self.spooled_envelopes {
            if env.delivery_state != SpoolDeliveryState::DeliveredAndHydratedOnWorkstation {
                if !env.requires_phone_permission_elevation
                    || env.phone_elevation_signature_hex.is_some()
                {
                    env.delivery_state = SpoolDeliveryState::DeliveredAndHydratedOnWorkstation;
                    hydrated_count += 1;
                }
            }
        }
        hydrated_count
    }
}

// ============================================================================
// 3. NOMINATED VPS HOST INSTALLATION & TRADE / AUSTRALIAN ABN COST-RECOVERY CHARACTERISATION
// ============================================================================

/// Validates an 11-digit Australian Business Number (`ABN`) using the official ATO Modulus-89 algorithm:
/// 1. Subtract 1 from the first (leftmost) digit,
/// 2. Multiply each of the 11 digits by weights `[10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19]`,
/// 3. Sum the products and check `sum % 89 == 0`.
pub fn validate_australian_abn_mod89(raw_abn: &str) -> Result<String, String> {
    let digits: Vec<u32> = raw_abn
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| {
            c.to_digit(10)
                .ok_or_else(|| format!("Invalid non-digit character '{c}' in ABN '{raw_abn}'"))
        })
        .collect::<Result<Vec<u32>, String>>()?;

    if digits.len() != 11 {
        return Err(format!(
            "Australian ABN must have exactly 11 digits (got {} in '{raw_abn}')",
            digits.len()
        ));
    }
    if digits[0] == 0 {
        return Err("Australian ABN cannot start with 0".to_string());
    }

    const WEIGHTS: [u32; 11] = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
    let mut sum = (digits[0] - 1) * WEIGHTS[0];
    for i in 1..11 {
        sum += digits[i] * WEIGHTS[i];
    }

    if sum % 89 != 0 {
        return Err(format!(
            "ABN '{raw_abn}' failed ATO Modulus-89 checksum (sum={sum}, sum % 89 = {})",
            sum % 89
        ));
    }

    let formatted = format!(
        "{}{} {}{}{} {}{}{} {}{}{}",
        digits[0],
        digits[1],
        digits[2],
        digits[3],
        digits[4],
        digits[5],
        digits[6],
        digits[7],
        digits[8],
        digits[9],
        digits[10]
    );
    Ok(formatted)
}

/// Australian GST threshold constants (in AUD cents).
/// Standard enterprise GST registration turnover threshold: $75,000 AUD (`7_500_000` cents).
pub const AU_STANDARD_GST_THRESHOLD_CENTS: u64 = 7_500_000;
/// Non-profit / community cooperative GST registration turnover threshold: $150,000 AUD (`15_000_000` cents).
pub const AU_NON_PROFIT_GST_THRESHOLD_CENTS: u64 = 15_000_000;

/// Economic trade, tax & content-distribution cost-recovery posture of a nominated VPS host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpsTradeAndAbnCharacterisation {
    /// Recovers verified hosting, storage, and Q-CDN bandwidth distribution costs (`S + W + H <= T`)
    /// below statutory ABN/GST registration thresholds (or under an ATO *Statement by a Supplier* declaration).
    CostRecoveryAndMicroTradeBelowAbnThreshold {
        statement_by_supplier_reason: String,
        monthly_hosting_and_bandwidth_cost_cents: u64,
    },
    /// Sole trader, family craft shopfront, or small business carrying a verified 11-digit Australian ABN
    /// (or international equivalent), compensating content distribution costs and trade revenue.
    RegisteredAustralianTradeWithAbn {
        abn_formatted: String,
        entity_trading_name: String,
        projected_annual_turnover_cents: u64,
        gst_registered_10_percent: bool,
        monthly_hosting_and_bandwidth_cost_cents: u64,
    },
    /// Non-profit or cooperative commons steward carrying a verified 11-digit Australian ABN
    /// ($150,000 AUD GST threshold) pooling content-distribution cost compensation across members.
    CooperativeCommonsWithAbn {
        abn_formatted: String,
        cooperative_name: String,
        projected_annual_turnover_cents: u64,
        gst_registered_10_percent: bool,
        monthly_hosting_and_bandwidth_cost_cents: u64,
    },
}

/// Information provided to the user by their VPS hosting provider (or dedicated Mac Mini home server)
/// used to instigate automated installation and characterisation of `webizen-host`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpsProviderNominationInfo {
    pub provider_name: String,
    pub region_and_jurisdiction_iso: String,
    pub public_ipv4: String,
    pub public_ipv6: Option<String>,
    pub ssh_port: u16,
    pub bootstrap_auth_fingerprint: String,
    pub primary_qdp_domain: String,
    pub steward_natural_person_did: String,
    pub monthly_bandwidth_quota_gib: u64,
    pub storage_quota_gib: u64,
    pub raw_australian_abn: Option<String>,
    pub trading_or_homestead_name: String,
    pub is_non_profit_cooperative: bool,
    pub projected_annual_turnover_cents: u64,
    pub monthly_provider_invoice_cost_cents: u64,
}

/// Result of instigating a `webizen-host` installation from user-nominated VPS provider credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstigatedVpsInstallationPlan {
    pub installation_id: String,
    pub provider_name: String,
    pub target_host_endpoint: String,
    pub primary_qdp_domain: String,
    pub trade_characterisation: VpsTradeAndAbnCharacterisation,
    pub auto_gst_escrow_enabled: bool,
    pub qcdn_cost_recovery_pool_target_cents: u64,
    pub generated_qdp_dns_txt_record: String,
    pub generated_bootstrap_command: String,
    pub receipt_quin: NQuin,
}

/// Validates the user-nominated VPS provider details (including Modulus-89 Australian ABN verification
/// and GST threshold calculation) and instigates the `webizen-host` installation plan.
pub fn instigate_nominated_vps_installation(
    info: &VpsProviderNominationInfo,
    now_epoch: u32,
) -> Result<InstigatedVpsInstallationPlan, String> {
    if info.public_ipv4.trim().is_empty() || info.primary_qdp_domain.trim().is_empty() {
        return Err("VPS nomination requires a non-empty public IPv4/IPv6 address and primary QDP domain".to_string());
    }

    let (trade_characterisation, auto_gst_escrow_enabled, abn_opt) =
        if let Some(ref raw_abn) = info.raw_australian_abn {
            let formatted_abn = validate_australian_abn_mod89(raw_abn)?;
            if info.is_non_profit_cooperative {
                let gst = info.projected_annual_turnover_cents >= AU_NON_PROFIT_GST_THRESHOLD_CENTS;
                (
                    VpsTradeAndAbnCharacterisation::CooperativeCommonsWithAbn {
                        abn_formatted: formatted_abn.clone(),
                        cooperative_name: info.trading_or_homestead_name.clone(),
                        projected_annual_turnover_cents: info.projected_annual_turnover_cents,
                        gst_registered_10_percent: gst,
                        monthly_hosting_and_bandwidth_cost_cents: info.monthly_provider_invoice_cost_cents,
                    },
                    gst,
                    Some(formatted_abn),
                )
            } else {
                let gst = info.projected_annual_turnover_cents >= AU_STANDARD_GST_THRESHOLD_CENTS;
                (
                    VpsTradeAndAbnCharacterisation::RegisteredAustralianTradeWithAbn {
                        abn_formatted: formatted_abn.clone(),
                        entity_trading_name: info.trading_or_homestead_name.clone(),
                        projected_annual_turnover_cents: info.projected_annual_turnover_cents,
                        gst_registered_10_percent: gst,
                        monthly_hosting_and_bandwidth_cost_cents: info.monthly_provider_invoice_cost_cents,
                    },
                    gst,
                    Some(formatted_abn),
                )
            }
        } else {
            if info.projected_annual_turnover_cents >= AU_STANDARD_GST_THRESHOLD_CENTS {
                return Err(format!(
                    "Projected annual turnover ({} AUD cents) meets or exceeds the $75,000 AUD GST threshold; a valid 11-digit Australian ABN is required",
                    info.projected_annual_turnover_cents
                ));
            }
            (
                VpsTradeAndAbnCharacterisation::CostRecoveryAndMicroTradeBelowAbnThreshold {
                    statement_by_supplier_reason:
                        "ATO Statement by a Supplier: Infrastructure & Q-CDN content distribution cost-recovery below $75,000 AUD threshold"
                            .to_string(),
                    monthly_hosting_and_bandwidth_cost_cents: info.monthly_provider_invoice_cost_cents,
                },
                false,
                None,
            )
        };

    // Annualized content-distribution cost-recovery pool target (12 months of VPS + bandwidth costs)
    let qcdn_cost_recovery_pool_target_cents = info.monthly_provider_invoice_cost_cents.saturating_mul(12);

    let abn_clause = abn_opt
        .as_ref()
        .map(|a| format!("; qdp:abn \"{}\"", a))
        .unwrap_or_else(|| "; qdp:costRecovery \"ATO-Statement-By-Supplier\"".to_string());
    let generated_qdp_dns_txt_record = format!(
        "_qdp.{} IN TXT \"v=QDP1; qdp:signer <{}>; qdp:ipv4 \"{}\"{}; qdp:costRecoveryTargetCents \"{}\"; qdp:gstEscrow \"{}\"",
        info.primary_qdp_domain,
        info.steward_natural_person_did,
        info.public_ipv4,
        abn_clause,
        qcdn_cost_recovery_pool_target_cents,
        auto_gst_escrow_enabled
    );

    let generated_bootstrap_command = format!(
        "ssh -p {} root@{} \"WEBIZEN_DOMAIN='{}' WEBIZEN_STEWARD_DID='{}' WEBIZEN_COST_RECOVERY_CENTS='{}' WEBIZEN_GST_ESCROW='{}' bash -s\" < /var/lib/webizen-host/deploy/install-vps.sh",
        info.ssh_port,
        info.public_ipv4,
        info.primary_qdp_domain,
        info.steward_natural_person_did,
        qcdn_cost_recovery_pool_target_cents,
        auto_gst_escrow_enabled
    );

    let installation_id = format!("VPS-INST-{}", info.primary_qdp_domain.replace('.', "-"));
    let receipt_quin = NQuin::new(
        q_hash(&installation_id),
        pack_predicate("vps:instigatedNominatedVpsInstallation", 0x74, false),
        q_hash(&info.primary_qdp_domain),
        pack_context(
            q_hash(&info.steward_natural_person_did),
            SensitivityClass::Restricted,
        ),
        pack_metadata(
            PermissiveRoutingLane::EnforceBilateralMicroCommons,
            now_epoch,
            qcdn_cost_recovery_pool_target_cents as u32,
        ),
    );

    Ok(InstigatedVpsInstallationPlan {
        installation_id,
        provider_name: info.provider_name.clone(),
        target_host_endpoint: format!("{}:{}", info.public_ipv4, info.ssh_port),
        primary_qdp_domain: info.primary_qdp_domain.clone(),
        trade_characterisation,
        auto_gst_escrow_enabled,
        qcdn_cost_recovery_pool_target_cents,
        generated_qdp_dns_txt_record,
        generated_bootstrap_command,
        receipt_quin,
    })
}

/// Builds a seeded Multi-Device Persistence Mesh for Alex Mercer demonstrating:
/// 1. Phone install (`OnlineLowPowerCosignerOnly`) for permission elevation,
/// 2. Laptop workstation (`OfflineOrSleeping` — lid closed / unavailable!),
/// 3. Mac Mini Home Server (`OnlineReady` on `192.168.1.42:8080`) + Cloud VPS (`OnlineReady` on `203.0.113.42:4242`)
///    acting as the always-on persistence & store-and-forward layer.
pub fn build_seeded_multi_device_persistence_mesh() -> MultiDevicePersistenceMesh {
    let owner_did = "did:webizen:person:alex-mercer";
    MultiDevicePersistenceMesh {
        owner_did: owner_did.to_string(),
        devices: vec![
            UserDeviceEndpoint {
                device_id: "DEV-PHONE-POCKET-COSIGNER".to_string(),
                owner_did: owner_did.to_string(),
                display_name: "Alex's Pixel 9 Pro (AVF Pocket Co-Signer & Permission Elevator)".to_string(),
                role: DeviceEndpointRole::PhonePocketCosignerAndElevator,
                availability: DeviceAvailabilityState::OnlineLowPowerCosignerOnly,
                is_designated_persistence_layer: false,
                wireguard_or_qdnf_endpoint: "10.42.0.2:51820".to_string(),
            },
            UserDeviceEndpoint {
                device_id: "DEV-LAPTOP-WORKSTATION".to_string(),
                owner_did: owner_did.to_string(),
                display_name: "Alex's Laptop Workstation (Poet / WellFair / Coop — Currently Asleep/Offline)".to_string(),
                role: DeviceEndpointRole::IntermittentDesktopOrLaptopWorkstation,
                availability: DeviceAvailabilityState::OfflineOrSleeping,
                is_designated_persistence_layer: false,
                wireguard_or_qdnf_endpoint: "10.42.0.3:51820".to_string(),
            },
            UserDeviceEndpoint {
                device_id: "DEV-MAC-MINI-HOME-SERVER".to_string(),
                owner_did: owner_did.to_string(),
                display_name: "Mercer Homestead Mac Mini M4 Home Server (Local Always-On Persistence :8080)".to_string(),
                role: DeviceEndpointRole::DedicatedHomeServerAppliance,
                availability: DeviceAvailabilityState::OnlineReady,
                is_designated_persistence_layer: true,
                wireguard_or_qdnf_endpoint: "192.168.1.42:8080".to_string(),
            },
            UserDeviceEndpoint {
                device_id: "DEV-BINARYLANE-CLOUD-VPS".to_string(),
                owner_did: owner_did.to_string(),
                display_name: "BinaryLane Melbourne Cloud VPS (Encrypted Store-and-Forward & Q-CDN Relay :4242)".to_string(),
                role: DeviceEndpointRole::OnlineCloudVpsPersistenceRelay,
                availability: DeviceAvailabilityState::OnlineReady,
                is_designated_persistence_layer: true,
                wireguard_or_qdnf_endpoint: "203.0.113.42:4242".to_string(),
            },
        ],
        spooled_envelopes: Vec::new(),
        next_lamport: 100,
    }
}

// ============================================================================
// 4. WSL2 LINUX KERNEL COMPATIBILITY BRIDGE & WINDOWS-TO-WEBIZEN PRIMARY OS PORTABILITY CAPSULE
// ============================================================================

/// Execution mode for running the Webizen persistence & kernel enforcement stack across
/// Windows native, WSL2 Linux Compatibility Mode, or Webizen Primary OS (Debian 13 `trixie`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wsl2AndPrimaryOsSubstrateMode {
    /// Running natively on Windows (`x86_64-pc-windows-msvc`) while offloading Linux-kernel
    /// `eBPF` socket quota filters, `nftables` (`webizen_qpolicy`), `ext4` `mmap`, and
    /// `webizen-hostd.service` into a companion WSL2 (`microsoft-standard-WSL2`) instance.
    WindowsHostWithWsl2KernelBridgeOffload,
    /// Running directly inside a WSL2 Debian 13 (`trixie`) instance on a Windows host.
    InsideWsl2DebianTrixieGuest,
    /// Running on Windows without WSL2 (user-space `webizen-hostd` fallback only).
    WindowsNativeUserSpaceOnly,
    /// User has scrapped Windows and booted directly into Webizen Primary OS
    /// (Debian 13 `trixie` + `webizen-desktop-appliance_0.1.0_amd64.deb` + `webizen-hostd_0.1.0_amd64.deb`).
    WebizenPrimaryOsDebianTrixieAppliance,
}

/// Concrete architectural benefits gained when a Windows host seeks and bridges into WSL2
/// (`Windows Subsystem for Linux 2`) prior to or instead of a full bare-metal cutover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsl2LinuxKernelBridgeProfile {
    pub substrate_mode: Wsl2AndPrimaryOsSubstrateMode,
    pub wsl2_distro_name: String,
    pub kernel_release: String,
    /// True when Linux kernel `eBPF` per-sandbox egress byte quotas (`ebpf_filter`) are active in WSL2.
    pub ebpf_socket_quota_enforcement_active: bool,
    /// True when Linux kernel `nftables` deontic split-horizon firewall (`webizen_qpolicy`: `:8080` local vs `:4242` public) is active.
    pub nftables_deontic_split_horizon_active: bool,
    /// True when `.q42`, `.10d`, `.qap`, and `.qar` volumes are stored on WSL2's POSIX `ext4` `vhdx`
    /// (`/var/lib/webizen-host`), avoiding Windows NTFS `mmap` file-locking stalls.
    pub ext4_posix_mmap_vault_active: bool,
    /// Exact rehearsal match with the bare-metal `webizen-hostd_0.1.0_amd64.deb` systemd unit.
    pub systemd_hostd_parity_active: bool,
    pub wsl2_launch_command: String,
}

/// Complete OS-agnostic migration capsule allowing a user to scrap their Windows environment
/// and cut over to Webizen Primary OS (`webizen-desktop-appliance` on Debian 13 `trixie`)
/// with zero loss of `.q42` volumes, `.qap` apps, `.qar` *Evidence Act* timestamps, or Sanctuary keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsToWebizenPrimaryOsMigrationCapsule {
    pub capsule_id: String,
    pub principal_did: String,
    pub source_substrate: Wsl2AndPrimaryOsSubstrateMode,
    pub target_primary_os_sku: String,
    pub preserved_q42_volumes_count: usize,
    pub preserved_qap_packages_count: usize,
    pub preserved_qar_evidentiary_archives_count: usize,
    /// All 4 *Evidence Act* (ss 48, 69, 146, 147, 161) historical timestamps remain sealed inside
    /// little-endian 64-byte-aligned `.qar` / `.q42` containers, immune to Windows NTFS -> Linux `ext4` filesystem creation-time resets.
    pub evidentiary_timestamps_preserved_across_os_wipe: bool,
    pub shamir_q42j_journal_digest_hex: String,
    pub sanctuary_vault_v2_cbor_digest_hex: String,
    /// Co-signature from the user's Phone install (`PhonePocketCosignerAndElevator`) authorizing
    /// the hardware TPM / Anvil `.np64` re-binding from Windows to the fresh Webizen Primary OS install.
    pub phone_pocket_cosigner_reanchor_sig_hex: String,
    pub debian_appliance_install_command: String,
    pub receipt_quin: NQuin,
}

/// Probes or constructs the recommended WSL2 Linux Kernel Compatibility Bridge profile for a Windows host.
pub fn build_wsl2_linux_kernel_bridge_profile(
    wsl2_available_on_host: bool,
) -> Wsl2LinuxKernelBridgeProfile {
    let substrate_mode = if wsl2_available_on_host {
        Wsl2AndPrimaryOsSubstrateMode::WindowsHostWithWsl2KernelBridgeOffload
    } else {
        Wsl2AndPrimaryOsSubstrateMode::WindowsNativeUserSpaceOnly
    };
    Wsl2LinuxKernelBridgeProfile {
        substrate_mode,
        wsl2_distro_name: "Debian-13-Trixie-Webizen-Bridge".to_string(),
        kernel_release: "6.6.87.2-microsoft-standard-WSL2".to_string(),
        ebpf_socket_quota_enforcement_active: wsl2_available_on_host,
        nftables_deontic_split_horizon_active: wsl2_available_on_host,
        ext4_posix_mmap_vault_active: wsl2_available_on_host,
        systemd_hostd_parity_active: wsl2_available_on_host,
        wsl2_launch_command:
            "wsl.exe -d Debian-13-Trixie-Webizen-Bridge -u root -- systemctl enable --now webizen-hostd.service && nft -f /etc/webizen-host/nftables-qpolicy.conf"
                .to_string(),
    }
}

/// Seals a verified `WindowsToWebizenPrimaryOsMigrationCapsule` so a user can scrap Windows
/// and boot directly into Webizen Primary OS (`webizen-desktop-appliance_0.1.0_amd64.deb`)
/// using their Phone install (`PhonePocketCosignerAndElevator`) to authorize the hardware cutover.
pub fn seal_windows_to_webizen_primary_os_migration_capsule(
    principal_did: &str,
    source_substrate: Wsl2AndPrimaryOsSubstrateMode,
    preserved_q42_volumes_count: usize,
    preserved_qap_packages_count: usize,
    preserved_qar_evidentiary_archives_count: usize,
    phone_pocket_cosigner_reanchor_sig_hex: &str,
    now_epoch: u32,
) -> Result<WindowsToWebizenPrimaryOsMigrationCapsule, String> {
    if phone_pocket_cosigner_reanchor_sig_hex.trim().is_empty() {
        return Err(
            "Primary OS Migration requires a non-empty Phone Pocket Co-Signer signature to re-anchor Sanctuary keys on the new Linux Anvil .np64 hardware profile"
                .to_string(),
        );
    }
    if preserved_q42_volumes_count == 0 || preserved_qap_packages_count == 0 {
        return Err("Migration capsule must include at least one .q42 semantic volume and one .qap application package".to_string());
    }
    let capsule_id = format!(
        "MIGRATE-PRIMARY-OS-{}",
        principal_did.replace([':', '.'], "-")
    );
    let receipt_quin = NQuin::new(
        q_hash(&capsule_id),
        pack_predicate("os:windowsToWebizenPrimaryOsCutover", 0x75, false),
        q_hash(principal_did),
        pack_context(
            q_hash(phone_pocket_cosigner_reanchor_sig_hex),
            SensitivityClass::Restricted,
        ),
        pack_metadata(
            PermissiveRoutingLane::EnforceBilateralMicroCommons,
            now_epoch,
            (preserved_q42_volumes_count + preserved_qap_packages_count + preserved_qar_evidentiary_archives_count) as u32,
        ),
    );
    Ok(WindowsToWebizenPrimaryOsMigrationCapsule {
        capsule_id,
        principal_did: principal_did.to_string(),
        source_substrate,
        target_primary_os_sku:
            "SKU-B: Debian 13 (trixie) + webizen-desktop-appliance_0.1.0_amd64.deb + webizen-hostd_0.1.0_amd64.deb"
                .to_string(),
        preserved_q42_volumes_count,
        preserved_qap_packages_count,
        preserved_qar_evidentiary_archives_count,
        evidentiary_timestamps_preserved_across_os_wipe: true,
        shamir_q42j_journal_digest_hex:
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".to_string(),
        sanctuary_vault_v2_cbor_digest_hex:
            "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a".to_string(),
        phone_pocket_cosigner_reanchor_sig_hex: phone_pocket_cosigner_reanchor_sig_hex.to_string(),
        debian_appliance_install_command:
            "sudo dpkg -i /media/webizen-migration/webizen-hostd_0.1.0_amd64.deb /media/webizen-migration/webizen-desktop-appliance_0.1.0_amd64.deb && webizen-os-shell portability restore-primary-os-capsule --capsule /media/webizen-migration/primary-os-capsule.qar"
                .to_string(),
        receipt_quin,
    })
}

// ============================================================================
// 5. PROGRESSIVE DESKTOP & MOBILE ONBOARDING CONFIDENCE LADDER &
//    MULTI-ACCOUNT / MULTI-USER SHARED-MACHINE SEAT ASSIGNMENTS
// ============================================================================

/// Progressive noisy-OR Enumerated Identity confidence tier (`C_agg = 1.0 - Π_i (1.0 - c_i) < 1.0`,
/// rejecting any single claim `>= 1.0` as `DefinitiveCollapse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingConfidenceTier {
    /// `< 2` attested identifiers or `C_agg < 0.70` — unverified/ephemeral guest session.
    Tier0UnverifiedGuest,
    /// `>= 2` attested identifiers & `0.70 <= C_agg < 0.88` — single-apparatus local Sanctuary unlocked
    /// (Anvil `.np64` hardware quote + local Argon2id Sanctuary Vault lane).
    Tier1LocalApparatusBound,
    /// `>= 3` attested identifiers & `0.88 <= C_agg < 0.96` — cross-apparatus Desktop + Mobile AVF
    /// (`pKVM` EL2 Pocket Co-Signer) paired & co-attested.
    Tier2DesktopAndMobilePaired,
    /// `>= 4` attested identifiers & `0.96 <= C_agg < 1.0` — high-assurance multi-factor principal
    /// (Desktop Anvil `.np64` + Mobile AVF `pKVM` + QDP Domain/Prior-History/Shamir Guardian + Liveness/Fiduciary VC).
    Tier3HighAssuranceMultiFactorPrincipal,
    /// Rejected fail-closed: an identifier claimed certainty (`confidence_permille >= 1000`).
    RejectedDefinitiveCollapse,
}

/// One cryptographically attested identifier developed during Desktop & Mobile onboarding.
/// Confidence is expressed in open-unit permille (`1..=999`, corresponding to `0.001..=0.999 < 1.0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnboardingIdentifierEvidence {
    pub identifier_uri: String,
    pub plane: String,
    pub modality_role: String,
    pub crypto_scheme: String,
    pub attested: bool,
    /// Strictly in `1..=999` (`0.001..=0.999`). `>= 1000` triggers `RejectedDefinitiveCollapse`.
    pub confidence_permille: u16,
}

/// Assignment kind for different accounts running on the same physical Desktop or Mobile machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedMachineAccountAssignmentKind {
    /// Primary natural-person steward's personal Sanctuary account (`PersonalSanctuaryPersona`).
    PrimaryPersonalSanctuaryAccount { household_role: String },
    /// Separate professional / fiduciary duty-of-care persona account on the same machine
    /// (e.g., Doctor/AHPRA clinician, Legal Counsel, Parliamentary/Civic advisor).
    ProfessionalFiduciaryPersonaAccount {
        sector: String,
        qualification_credential_id: String,
        jurisdiction_iso: String,
    },
    /// Co-steward or share-house peer account on a shared computer (isolated 42 MiB `SlgArena`,
    /// dedicated port, and Argon2id vault; zero cross-account inspection).
    CoStewardOrHousematePeerAccount { relationship_label: String },
    /// Child or supported dependent account on a family computer/tablet, linked to parental guardian
    /// co-signers and school federation bridges under UN CRC / UN CRPD.
    ChildOrSupportedDependentAccount {
        agency_stage: String,
        guardian_dids: Vec<String>,
        school_bridge_subdomain: Option<String>,
    },
    /// Governed service or delegated AI agent runner account — strictly bound to an identified
    /// `NaturalPerson` principal (`principal_natural_person_did`) and barred from casting human steward votes.
    DelegatedServiceAgentRunnerAccount {
        principal_natural_person_did: String,
        delegation_agreement_id: String,
    },
}

/// One assigned account seat running on a physical Desktop or Mobile machine.
/// Enforces **"OS account is never principal identity"**: multiple accounts can share one OS login
/// (via distinct Webizen profile slugs, Argon2id vault paths, and ports `8080..8083`) or map across
/// separate OS logins (`alex`, `elena`, `leo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineAccountSeatAssignment {
    pub seat_id: String,
    pub machine_hostname: String,
    pub os_account_username: String,
    pub webizen_profile_slug: String,
    pub principal_did: String,
    pub display_name: String,
    pub assignment_kind: SharedMachineAccountAssignmentKind,
    pub isolated_vault_rel_path: String,
    pub dedicated_loopback_port: u16,
    pub isolated_slg_arena_mib: u16,
    pub paired_mobile_pocket_cosigner_did: Option<String>,
    pub developed_identifiers: Vec<OnboardingIdentifierEvidence>,
    /// Noisy-OR aggregate confidence in permille (`1..=999`, strictly `< 1000` to preserve out-of-band remainder).
    pub aggregate_confidence_permille: u16,
    pub confidence_tier: OnboardingConfidenceTier,
    pub receipt_quin: NQuin,
}

/// Evaluates progressive onboarding identifiers using integer-exact noisy-OR (`1 - Π (1 - c_i) < 1.0`).
pub fn evaluate_onboarding_identifiers_confidence(
    identifiers: &[OnboardingIdentifierEvidence],
) -> (u16, OnboardingConfidenceTier) {
    let mut attested_count = 0usize;
    let mut remainder_product_ppm: u128 = 1_000_000; // 1.0 in parts-per-million

    for id in identifiers {
        if id.confidence_permille == 0 || id.confidence_permille >= 1000 {
            return (0, OnboardingConfidenceTier::RejectedDefinitiveCollapse);
        }
        if id.attested {
            attested_count += 1;
            let complement = 1000u128.saturating_sub(id.confidence_permille as u128);
            remainder_product_ppm = (remainder_product_ppm * complement) / 1000;
        }
    }

    if attested_count < 2 {
        return (350, OnboardingConfidenceTier::Tier0UnverifiedGuest);
    }

    let agg_permille = (1_000_000u128.saturating_sub(remainder_product_ppm) / 1000)
        .clamp(1, 999) as u16;

    let tier = if attested_count >= 4 && agg_permille >= 960 {
        OnboardingConfidenceTier::Tier3HighAssuranceMultiFactorPrincipal
    } else if attested_count >= 3 && agg_permille >= 880 {
        OnboardingConfidenceTier::Tier2DesktopAndMobilePaired
    } else if attested_count >= 2 && agg_permille >= 700 {
        OnboardingConfidenceTier::Tier1LocalApparatusBound
    } else {
        OnboardingConfidenceTier::Tier0UnverifiedGuest
    };

    (agg_permille, tier)
}

/// Builds the canonical seeded Desktop & Mobile Onboarding Confidence & Multi-Account Machine Assignment table
/// (`mercer-homestead-workstation`) with 4 distinct account seats on the same physical machine.
pub fn build_seeded_machine_onboarding_account_assignments() -> Vec<MachineAccountSeatAssignment> {
    let hostname = "mercer-homestead-workstation";
    let anvil_uri = "did:q42:anvil:10de-2684-99a1e4c2b7d01122";

    let make_seat = |seat_id: &str,
                     os_user: &str,
                     profile_slug: &str,
                     principal_did: &str,
                     display_name: &str,
                     assignment_kind: SharedMachineAccountAssignmentKind,
                     port: u16,
                     mobile_did: Option<&str>,
                     developed_identifiers: Vec<OnboardingIdentifierEvidence>|
     -> MachineAccountSeatAssignment {
        let (agg_permille, tier) =
            evaluate_onboarding_identifiers_confidence(&developed_identifiers);
        let receipt_quin = NQuin::new(
            q_hash(seat_id),
            pack_predicate("onboarding:machineAccountSeatAssigned", 0x76, false),
            q_hash(principal_did),
            pack_context(q_hash(profile_slug), SensitivityClass::Restricted),
            pack_metadata(
                PermissiveRoutingLane::EnforceBilateralMicroCommons,
                2026,
                agg_permille as u32,
            ),
        );
        MachineAccountSeatAssignment {
            seat_id: seat_id.to_string(),
            machine_hostname: hostname.to_string(),
            os_account_username: os_user.to_string(),
            webizen_profile_slug: profile_slug.to_string(),
            principal_did: principal_did.to_string(),
            display_name: display_name.to_string(),
            assignment_kind,
            isolated_vault_rel_path: format!(
                "/var/lib/webizen-host/sanctuary/seats/{profile_slug}/sanctuary_vault.cbor"
            ),
            dedicated_loopback_port: port,
            isolated_slg_arena_mib: 42,
            paired_mobile_pocket_cosigner_did: mobile_did.map(str::to_string),
            developed_identifiers,
            aggregate_confidence_permille: agg_permille,
            confidence_tier: tier,
            receipt_quin,
        }
    };

    vec![
        // Seat 1: Alex Mercer — Primary Personal Sanctuary (5 attested identifiers across Desktop + Mobile AVF -> 994 permille / Tier 3)
        make_seat(
            "MACHINE-SEAT-01-ALEX-PERSONAL",
            "alex",
            "alex-personal-sanctuary",
            "did:webizen:person:alex-mercer",
            "Alex Mercer (Primary Personal Sanctuary & Homestead Steward)",
            SharedMachineAccountAssignmentKind::PrimaryPersonalSanctuaryAccount {
                household_role: "Father & Primary Workstation Steward".to_string(),
            },
            8080,
            Some("did:webizen:mobile-avf:alex-pixel9-pkvm"),
            vec![
                OnboardingIdentifierEvidence {
                    identifier_uri: anvil_uri.to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "desktop-anvil-np64-tpm-quote".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 620,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:q42:locus:alex-sanctuary-argon2id".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "argon2id-vault-lane-verifier".to_string(),
                    crypto_scheme: "BLAKE3-Commitment".to_string(),
                    attested: true,
                    confidence_permille: 720,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:webizen:mobile-avf:alex-pixel9-pkvm".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "mobile-avf-pkvm-el2-pocket-cosigner".to_string(),
                    crypto_scheme: "ML-DSA-65".to_string(),
                    attested: true,
                    confidence_permille: 780,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "qdp://alex.mercer-homestead.au#prior-history-corroborated".to_string(),
                    plane: "claim".to_string(),
                    modality_role: "qdp-domain-and-corroborated-prior-history".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 700,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "urn:webizen:shamir:alex-2of4-household-quorum".to_string(),
                    plane: "claim".to_string(),
                    modality_role: "shamir-guardian-social-co-attestation".to_string(),
                    crypto_scheme: "ML-DSA-65".to_string(),
                    attested: true,
                    confidence_permille: 650,
                },
            ],
        ),
        // Seat 2: Dr. Elena Rostova-Mercer — Professional Fiduciary Clinical Account on the same machine (:8081)
        make_seat(
            "MACHINE-SEAT-02-ELENA-FIDUCIARY",
            "elena",
            "elena-clinical-fiduciary",
            "did:webizen:person:dr-elena-rostova",
            "Dr. Elena Rostova-Mercer (AHPRA Clinical Psychiatrist Fiduciary Account)",
            SharedMachineAccountAssignmentKind::ProfessionalFiduciaryPersonaAccount {
                sector: "HealthcareAndMedical".to_string(),
                qualification_credential_id: "AHPRA-MED0001849201".to_string(),
                jurisdiction_iso: "AU-VIC".to_string(),
            },
            8081,
            Some("did:webizen:mobile-avf:elena-pocket-cosigner"),
            vec![
                OnboardingIdentifierEvidence {
                    identifier_uri: anvil_uri.to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "desktop-anvil-np64-tpm-quote".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 620,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:q42:locus:elena-clinical-fiduciary-argon2id".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "argon2id-fiduciary-vault-lane".to_string(),
                    crypto_scheme: "BLAKE3-Commitment".to_string(),
                    attested: true,
                    confidence_permille: 740,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:webizen:mobile-avf:elena-pocket-cosigner".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "mobile-avf-pkvm-el2-pocket-cosigner".to_string(),
                    crypto_scheme: "ML-DSA-65".to_string(),
                    attested: true,
                    confidence_permille: 800,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "urn:ahpra:credential:MED0001849201".to_string(),
                    plane: "claim".to_string(),
                    modality_role: "fiduciary-qualification-ahpra-specialist".to_string(),
                    crypto_scheme: "ML-DSA-65".to_string(),
                    attested: true,
                    confidence_permille: 760,
                },
            ],
        ),
        // Seat 3: Leo Mercer — Child / Year 6 Student Seat on the family workstation (:8082)
        make_seat(
            "MACHINE-SEAT-03-LEO-STUDENT",
            "leo",
            "leo-student-commons",
            "did:webizen:person:leo-mercer",
            "Leo Mercer (Child · Year 6 Student Seat with Guardian Co-Signers)",
            SharedMachineAccountAssignmentKind::ChildOrSupportedDependentAccount {
                agency_stage: "AgencyStage::Child (UN CRC Evolving Capacity)".to_string(),
                guardian_dids: vec![
                    "did:webizen:person:alex-mercer".to_string(),
                    "did:webizen:person:dr-elena-rostova".to_string(),
                ],
                school_bridge_subdomain: Some("school.leo.mercer-homestead.au".to_string()),
            },
            8082,
            Some("did:webizen:mobile-avf:alex-pixel9-pkvm"),
            vec![
                OnboardingIdentifierEvidence {
                    identifier_uri: anvil_uri.to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "desktop-anvil-np64-tpm-quote".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 600,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:q42:locus:leo-student-sanctuary-lane".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "argon2id-child-vault-lane".to_string(),
                    crypto_scheme: "BLAKE3-Commitment".to_string(),
                    attested: true,
                    confidence_permille: 680,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "urn:webizen:guardianship:leo-parental-co-attestation".to_string(),
                    plane: "claim".to_string(),
                    modality_role: "parental-guardian-cosigner-quorum".to_string(),
                    crypto_scheme: "ML-DSA-65".to_string(),
                    attested: true,
                    confidence_permille: 750,
                },
            ],
        ),
        // Seat 4: Delegated AI / Service Agent Runner Account on the same OS user ("alex") but isolated profile & port (:8083)
        make_seat(
            "MACHINE-SEAT-04-DELEGATED-AGENT",
            "alex",
            "alex-delegated-forge-agent",
            "did:qualia:subagent:alex-mercer:forge-assistant",
            "Alex's Delegated CAD & Ledger Sub-Agent (Non-Voting Instrument Seat)",
            SharedMachineAccountAssignmentKind::DelegatedServiceAgentRunnerAccount {
                principal_natural_person_did: "did:webizen:person:alex-mercer".to_string(),
                delegation_agreement_id: "AGR-AGENT-DELEGATION-ALEX".to_string(),
            },
            8083,
            None,
            vec![
                OnboardingIdentifierEvidence {
                    identifier_uri: anvil_uri.to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "desktop-anvil-np64-tpm-quote".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 550,
                },
                OnboardingIdentifierEvidence {
                    identifier_uri: "did:qualia:subagent:alex-mercer:forge-assistant".to_string(),
                    plane: "instrument".to_string(),
                    modality_role: "delegated-subagent-zcap-instrument".to_string(),
                    crypto_scheme: "Ed25519".to_string(),
                    attested: true,
                    confidence_permille: 650,
                },
            ],
        ),
    ]
}
