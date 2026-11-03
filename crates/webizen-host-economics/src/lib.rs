//! WP-07 (P1/P2) & WP-CP-05B: Permissive Commons Toll Gate, 9-Stage Contribution Settlement Gate
//! (`Pool Funded != Contributor Paid`), Multi-Blockchain Settlement Router, Multi-Exchange Coin Swap
//! Connectors, & Energy-Cheap Post-Quantum Native Ledger.

pub mod swap_and_pq_ledger;
pub use swap_and_pq_ledger::*;

use webizen_host_core::{
    ed25519_public_key_from_seed, ed25519_sign_detached, ed25519_verify_detached, pack_context,
    pack_metadata, pack_predicate, q_hash, NQuin, PermissiveRoutingLane, SensitivityClass,
    INLINE_TAG_INTEGER, OP_COMMONS_OBLIGATION_POOL,
};

pub const MAX_TEN_X_ROI_PERCENT: u64 = 900;

/// Supported blockchain and micropayment settlement rails (pluggable, zero single-chain lock-in).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockchainRail {
    ECashXec,
    XrplLedger,
    EvmL2StablecoinUsdc,
    BitcoinLightning,
    IlpStreamSpsp,
    QualiaPqNative,
}

impl BlockchainRail {
    pub const fn ticker(&self) -> &'static str {
        match self {
            Self::ECashXec => "XEC",
            Self::XrplLedger => "XRP",
            Self::EvmL2StablecoinUsdc => "USDC",
            Self::BitcoinLightning => "BTC-LN",
            Self::IlpStreamSpsp => "ILP-USD",
            Self::QualiaPqNative => "QPQ",
        }
    }

    pub const fn is_post_quantum_secure(&self) -> bool {
        matches!(self, Self::QualiaPqNative)
    }
}

/// Cryptographically Signed Commons Payment Voucher (`Ed25519` asymmetric proof + replay-protection nonce).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPaymentVoucher {
    pub payer_public_key: [u8; 32],
    pub asset_uri: String,
    pub amount_cents: u64,
    pub rail: BlockchainRail,
    pub tx_nonce: u64,
    pub signature_ed25519: [u8; 64],
}

impl SignedPaymentVoucher {
    pub fn canonical_signing_bytes(
        payer_public_key: &[u8; 32],
        asset_uri: &str,
        amount_cents: u64,
        rail: BlockchainRail,
        tx_nonce: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64 + asset_uri.len());
        buf.extend_from_slice(b"WEBIZEN-VOUCHER-V1:");
        buf.extend_from_slice(payer_public_key);
        buf.extend_from_slice(&(asset_uri.len() as u32).to_le_bytes());
        buf.extend_from_slice(asset_uri.as_bytes());
        buf.extend_from_slice(&amount_cents.to_le_bytes());
        buf.extend_from_slice(rail.ticker().as_bytes());
        buf.extend_from_slice(&tx_nonce.to_le_bytes());
        buf
    }

    pub fn sign_new(
        payer_seed: &[u8; 32],
        asset_uri: &str,
        amount_cents: u64,
        rail: BlockchainRail,
        tx_nonce: u64,
    ) -> Self {
        let payer_public_key = ed25519_public_key_from_seed(payer_seed);
        let canonical =
            Self::canonical_signing_bytes(&payer_public_key, asset_uri, amount_cents, rail, tx_nonce);
        let signature_ed25519 = ed25519_sign_detached(payer_seed, &canonical);
        Self {
            payer_public_key,
            asset_uri: asset_uri.to_string(),
            amount_cents,
            rail,
            tx_nonce,
            signature_ed25519,
        }
    }

    pub fn verify_signature(&self) -> bool {
        let canonical = Self::canonical_signing_bytes(
            &self.payer_public_key,
            &self.asset_uri,
            self.amount_cents,
            self.rail,
            self.tx_nonce,
        );
        ed25519_verify_detached(&self.payer_public_key, &canonical, &self.signature_ed25519)
    }
}

#[inline]
pub fn commons_cost(production_cost_cents: u64, roi_cap_percent: u64, max_roi_percent: u64) -> u64 {
    let roi = roi_cap_percent.min(max_roi_percent);
    production_cost_cents.saturating_add(production_cost_cents.saturating_mul(roi) / 100)
}

#[inline]
pub fn is_commons_discharged(pool_cents: u64, capped_cost_cents: u64) -> bool {
    pool_cents >= capped_cost_cents && capped_cost_cents > 0
}

#[inline]
pub fn usury_ceiling(budget: u64, overage_percent: u64) -> u64 {
    budget.saturating_add(budget.saturating_mul(overage_percent) / 100)
}

#[inline]
pub fn check_usury(projected: u64, budget: u64, overage_percent: u64) -> Result<(), &'static str> {
    if projected > usury_ceiling(budget, overage_percent) {
        Err("ERROR_USURY_LIMIT_EXCEEDED: fee or spread exceeds anti-usury ceiling")
    } else {
        Ok(())
    }
}

/// Persistent Loop 1 `CommonsObligation` Pool bound to `.q42j` `NQuin` journals and the
/// `licence-transition-readiness` Semantic Instrument (`Pool Funded != Contributor Paid`).
#[derive(Clone, Debug)]
pub struct PersistentCommonsPool {
    pub asset_did_hash: u64,
    pub production_cost_cents: u64,
    pub roi_cap_percent: u64,
    pub accumulated_pool_cents: u64,
    pub registered_contributor_obligations_cents: u64,
    pub settled_contributor_allocations_cents: u64,
    pub waived_obligation_cents: u64,
    pub has_unresolved_challenge: bool,
    pub dependencies_compatible: bool,
    pub authorised_release_steward_did_hash: Option<u64>,
    pub routing_lane: PermissiveRoutingLane,
    pub lamport_clock: u32,
    pub journal_quins: Vec<NQuin>,
    pub seen_tx_nonces: Vec<u64>,
}

impl PersistentCommonsPool {
    pub fn new(asset_uri: &str, production_cost_cents: u64, roi_cap_percent: u64) -> Self {
        let capped = commons_cost(production_cost_cents, roi_cap_percent, MAX_TEN_X_ROI_PERCENT);
        let lane = if capped == 0 {
            PermissiveRoutingLane::EnforcePermissiveCommons
        } else {
            PermissiveRoutingLane::EnforceBilateralMicroCommons
        };
        Self {
            asset_did_hash: q_hash(asset_uri),
            production_cost_cents,
            roi_cap_percent: roi_cap_percent.min(MAX_TEN_X_ROI_PERCENT),
            accumulated_pool_cents: 0,
            registered_contributor_obligations_cents: 0,
            settled_contributor_allocations_cents: 0,
            waived_obligation_cents: 0,
            has_unresolved_challenge: false,
            dependencies_compatible: true,
            authorised_release_steward_did_hash: None,
            routing_lane: lane,
            lamport_clock: 0,
            journal_quins: Vec::new(),
            seen_tx_nonces: Vec::new(),
        }
    }

    pub fn capped_obligation_cents(&self) -> u64 {
        commons_cost(self.production_cost_cents, self.roi_cap_percent, MAX_TEN_X_ROI_PERCENT)
    }

    pub fn register_contributor_obligation(&mut self, obligation_cents: u64) {
        self.registered_contributor_obligations_cents = self
            .registered_contributor_obligations_cents
            .saturating_add(obligation_cents);
        if self.registered_contributor_obligations_cents > 0
            && self.settled_contributor_allocations_cents.saturating_add(self.waived_obligation_cents)
                < self.registered_contributor_obligations_cents
        {
            self.routing_lane = PermissiveRoutingLane::EnforceBilateralMicroCommons;
        }
    }

    pub fn record_contributor_settlement(
        &mut self,
        contributor_did: &str,
        settled_cents: u64,
        beneficiary_receipt_sig_ok: bool,
    ) -> Result<NQuin, &'static str> {
        if contributor_did.trim().is_empty() {
            return Err("Contributor DID must not be empty");
        }
        if settled_cents == 0 {
            return Err("Settlement allocation amount_cents must be > 0");
        }
        if !beneficiary_receipt_sig_ok {
            return Err("Pool Funded != Contributor Paid: beneficiary settlement receipt signature not verified");
        }
        self.settled_contributor_allocations_cents = self
            .settled_contributor_allocations_cents
            .saturating_add(settled_cents);
        self.lamport_clock += 1;

        let quin = NQuin::new(
            q_hash(contributor_did),
            pack_predicate(
                "https://ns.webcivics.net/economics#settledContributorAllocation",
                OP_COMMONS_OBLIGATION_POOL,
                false,
            ),
            INLINE_TAG_INTEGER | (settled_cents & 0x0FFF_FFFF_FFFF_FFFF),
            pack_context(self.asset_did_hash, SensitivityClass::Restricted),
            pack_metadata(
                self.routing_lane,
                self.lamport_clock,
                self.settled_contributor_allocations_cents.min(u32::MAX as u64) as u32,
            ),
        );
        self.journal_quins.push(quin);
        Ok(quin)
    }

    pub fn is_transition_ready_for_commons(&self) -> bool {
        let capped = self.capped_obligation_cents();
        if !is_commons_discharged(
            self.accumulated_pool_cents.saturating_add(self.waived_obligation_cents),
            capped,
        ) || !self.dependencies_compatible
            || self.has_unresolved_challenge
        {
            return false;
        }
        let required_payout = if self.registered_contributor_obligations_cents > 0 {
            self.registered_contributor_obligations_cents.max(capped)
        } else if self.settled_contributor_allocations_cents > 0 {
            capped
        } else {
            return true;
        };
        self.settled_contributor_allocations_cents
            .saturating_add(self.waived_obligation_cents)
            >= required_payout
            && self.authorised_release_steward_did_hash.is_some()
    }

    pub fn authorize_licence_transition(
        &mut self,
        steward_did: &str,
        dependencies_compatible: bool,
        has_unresolved_challenge: bool,
    ) -> Result<PermissiveRoutingLane, &'static str> {
        if steward_did.trim().is_empty() {
            return Err("Licence transition requires an authorised human steward DID");
        }
        self.dependencies_compatible = dependencies_compatible;
        self.has_unresolved_challenge = has_unresolved_challenge;
        if !dependencies_compatible {
            self.routing_lane = PermissiveRoutingLane::EnforceBilateralMicroCommons;
            return Err("Licence transition blocked: incompatible third-party dependency licence");
        }
        if has_unresolved_challenge {
            self.routing_lane = PermissiveRoutingLane::EnforceBilateralMicroCommons;
            return Err("Licence transition blocked: unresolved material valuation or rights challenge");
        }
        let capped = self.capped_obligation_cents();
        if !is_commons_discharged(
            self.accumulated_pool_cents.saturating_add(self.waived_obligation_cents),
            capped,
        ) {
            return Err("Licence transition blocked: finite commons pool target not yet funded");
        }
        let required_payout = self.registered_contributor_obligations_cents.max(capped);
        if self
            .settled_contributor_allocations_cents
            .saturating_add(self.waived_obligation_cents)
            < required_payout
        {
            self.routing_lane = PermissiveRoutingLane::EnforceBilateralMicroCommons;
            return Err("Pool Funded != Contributor Paid: contributor SettlementAllocation receipts are incomplete");
        }
        self.authorised_release_steward_did_hash = Some(q_hash(steward_did));
        self.routing_lane = PermissiveRoutingLane::EnforcePermissiveCommons;
        Ok(self.routing_lane)
    }

    pub fn verify_and_record_signed_voucher(
        &mut self,
        voucher: &SignedPaymentVoucher,
    ) -> Result<(PermissiveRoutingLane, Option<NQuin>), &'static str> {
        if q_hash(&voucher.asset_uri) != self.asset_did_hash {
            return Err("Voucher asset_uri does not match PersistentCommonsPool asset_did_hash");
        }
        if voucher.amount_cents == 0 {
            return Err("Voucher amount_cents must be > 0");
        }
        if self.seen_tx_nonces.contains(&voucher.tx_nonce) {
            return Err("Replay attack rejected: voucher tx_nonce already recorded");
        }
        if !voucher.verify_signature() {
            return Err("Cryptographic Ed25519 voucher signature verification failed");
        }
        self.seen_tx_nonces.push(voucher.tx_nonce);
        self.evaluate_access_or_record_commercial_payment(
            false,
            voucher.amount_cents,
            Some(voucher.rail),
        )
        .map_err(|_| "HTTP 402 Payment Required")
    }

    pub fn evaluate_access_or_record_commercial_payment(
        &mut self,
        is_natural_person_or_humanitarian: bool,
        attached_payment_cents: u64,
        payment_rail: Option<BlockchainRail>,
    ) -> Result<(PermissiveRoutingLane, Option<NQuin>), u16> {
        if self.routing_lane == PermissiveRoutingLane::EnforcePermissiveCommons
            || is_natural_person_or_humanitarian
        {
            return Ok((self.routing_lane, None));
        }
        if attached_payment_cents == 0 || payment_rail.is_none() {
            return Err(402);
        }

        self.accumulated_pool_cents = self
            .accumulated_pool_cents
            .saturating_add(attached_payment_cents);
        self.lamport_clock += 1;

        let capped = self.capped_obligation_cents();
        if self.is_transition_ready_for_commons() {
            self.routing_lane = PermissiveRoutingLane::EnforcePermissiveCommons;
        }

        let receipt_quin = NQuin::new(
            self.asset_did_hash,
            pack_predicate(
                "https://ns.webcivics.net/economics#obligationPoolState",
                OP_COMMONS_OBLIGATION_POOL,
                false,
            ),
            INLINE_TAG_INTEGER | (self.accumulated_pool_cents & 0x0FFF_FFFF_FFFF_FFFF),
            pack_context(self.asset_did_hash, SensitivityClass::Public),
            pack_metadata(
                self.routing_lane,
                self.lamport_clock,
                capped.min(u32::MAX as u64) as u32,
            ),
        );
        self.journal_quins.push(receipt_quin);
        Ok((self.routing_lane, Some(receipt_quin)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wp07_permissive_commons_10x_sunset_and_natural_person_exemption() {
        let mut pool =
            PersistentCommonsPool::new("https://ns.webcivics.net/volumes/webcivics_ns.q42", 1_000, 1_500);
        assert_eq!(pool.capped_obligation_cents(), 10_000);
        let (lane, rec) = pool.evaluate_access_or_record_commercial_payment(true, 0, None).unwrap();
        assert_eq!(lane, PermissiveRoutingLane::EnforceBilateralMicroCommons);
        assert!(rec.is_none());
        assert_eq!(pool.evaluate_access_or_record_commercial_payment(false, 0, None), Err(402));

        let _ = pool.evaluate_access_or_record_commercial_payment(false, 4_000, Some(BlockchainRail::ECashXec)).unwrap();
        let _ = pool.evaluate_access_or_record_commercial_payment(false, 4_000, Some(BlockchainRail::EvmL2StablecoinUsdc)).unwrap();
        assert_eq!(pool.routing_lane, PermissiveRoutingLane::EnforceBilateralMicroCommons);

        let (final_lane, final_quin) = pool
            .evaluate_access_or_record_commercial_payment(false, 2_000, Some(BlockchainRail::BitcoinLightning))
            .unwrap();
        assert_eq!(final_lane, PermissiveRoutingLane::EnforcePermissiveCommons);
        assert_eq!(final_quin.unwrap().routing_lane(), PermissiveRoutingLane::EnforcePermissiveCommons);
    }

    #[test]
    fn wp_cp_05b_pool_funded_is_not_contributor_paid_and_transition_readiness_gate() {
        let mut pool =
            PersistentCommonsPool::new("https://ns.webcivics.net/volumes/coop_project.q42", 1_000, 0);
        pool.register_contributor_obligation(1_000);

        let (lane_after_pool_funded, _) = pool
            .evaluate_access_or_record_commercial_payment(false, 1_000, Some(BlockchainRail::EvmL2StablecoinUsdc))
            .unwrap();
        assert_eq!(pool.accumulated_pool_cents, 1_000);
        assert!(!pool.is_transition_ready_for_commons());
        assert_eq!(lane_after_pool_funded, PermissiveRoutingLane::EnforceBilateralMicroCommons);

        assert!(pool.record_contributor_settlement("did:qi:alice", 700, false).is_err());
        let q1 = pool.record_contributor_settlement("did:qi:alice", 700, true).unwrap();
        assert!(q1.verify_parity());
        assert!(pool.authorize_licence_transition("did:qi:steward_1", true, false).is_err());
        assert!(!pool.is_transition_ready_for_commons());

        let _ = pool.record_contributor_settlement("did:qi:alice", 300, true).unwrap();
        assert!(pool.authorize_licence_transition("did:qi:steward_1", false, false).is_err());
        assert!(pool.authorize_licence_transition("did:qi:steward_1", true, true).is_err());

        let transitioned = pool.authorize_licence_transition("did:qi:steward_1", true, false).unwrap();
        assert_eq!(transitioned, PermissiveRoutingLane::EnforcePermissiveCommons);
        assert!(pool.is_transition_ready_for_commons());
    }

    #[test]
    fn wp14_signed_payment_voucher_and_swap_hub_and_pq_ledger() {
        let asset_uri = "https://ns.webcivics.net/volumes/webcivics_ns.q42";
        let mut pool = PersistentCommonsPool::new(asset_uri, 1_000, 900);
        let payer_seed = [0x33u8; 32];
        let voucher = SignedPaymentVoucher::sign_new(&payer_seed, asset_uri, 5_000, BlockchainRail::ECashXec, 1001);
        assert!(voucher.verify_signature());
        assert!(pool.verify_and_record_signed_voucher(&voucher).is_ok());
        assert!(pool.verify_and_record_signed_voucher(&voucher).is_err());

        let mut hub = MultiExchangeSwapHub::new(100);
        hub.register_exchange_quote(ExchangeQuote {
            exchange_site_name: "NonCustodialDexAggregator".to_string(),
            from_rail: BlockchainRail::EvmL2StablecoinUsdc,
            to_rail: BlockchainRail::ECashXec,
            rate_micros: 24_900_000_000,
            total_fee_bps: 15,
            exchange_online: true,
        });
        let (venue, net_out) = hub.execute_best_coin_exchange(BlockchainRail::EvmL2StablecoinUsdc, BlockchainRail::ECashXec, 100).unwrap();
        assert_eq!(venue, "NonCustodialDexAggregator");
        assert!(net_out > 2_480_000);

        let sample_q = NQuin::new(q_hash("seeder:alice"), 0x58, 500, q_hash("ctx"), 0);
        let pq_batch = PostQuantumLedgerBatch::finalize_pq_bft_batch(1, 4, 3, &[sample_q], &[0x42u8; 32]).unwrap();
        assert!(pq_batch.slg_arena_rules_verified);
    }
}
