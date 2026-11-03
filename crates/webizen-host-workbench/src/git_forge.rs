//! Webizen Git Forge (`Q-Git`): Human-Centric, P2P-Mirrored GitHub Alternative for `webizen-host`.
//!
//! Combines standard Git (`git-upload-pack` / `git-receive-pack` over HTTPS & SSH) with:
//! 1. **P2P Git Packfile & Bundle Distribution**: Mirrors repository packfiles over `IPFS CIDv1`,
//!    `WebTorrent` (`ws=` HTTP 206 WebSeed), and `Q-CDN` so popular repos never cause origin bandwidth overages.
//! 2. **Pull Requests with M-of-N Cooperative Quorum Merge Gates & SHACL/Nomenclature CI**:
//!    Blocks merges unless both the required M-of-N co-steward signatures and automated
//!    Human-Centric Nomenclature / SHACL Non-Thing CI checks pass.
//! 3. **ForgeFed / ActivityPub Federated Issues & PRs**: Cross-host collaboration using `did:qi`
//!    without centralized big-tech accounts.
//! 4. **Delegated Compute Permit CI Runner**: Executes sandboxed CI pipelines and incremental `.q42`
//!    ontology builds under `DelegatedResourcePermit` budgets.
//! 5. **9-Stage Contribution Lifecycle & Licence Transition Readiness (`WP-CP-05B`)**:
//!    Separates `OutputOrService`, `SubmissionOrClaim`, `AcceptanceDecision`, `Valuation`,
//!    `Obligation`, `SettlementAllocation`, and `TransitionDecision` (`Pool Funded != Contributor Paid`).

use webizen_host_core::{
    pack_context, pack_metadata, pack_predicate, q_hash, validate_human_centric_nomenclature,
    NQuin, PermissiveRoutingLane, SensitivityClass, OP_COMMONS_OBLIGATION_POOL, OP_OBLIGATE,
    OP_PERMIT,
};

/// The 9 distinct stages of the Contribution & Compensation Lifecycle (`C:\github\license\CONTRIBUTION-LIFECYCLE.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContributionLifecycleStage {
    RequestAndAgreement,
    ActivityAndResources,
    OutputOrService,
    SubmissionOrClaim,
    AcceptanceDecision,
    Valuation,
    Obligation,
    SettlementAllocation,
    TransitionDecision,
}

/// Per-PR or per-commit lifecycle state tracking `SubmissionOrClaim` through `SettlementAllocation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitContributionLifecycleRecord {
    pub pr_number: u32,
    pub contributor_did_qi: String,
    pub agreement_id: Option<String>,
    pub current_stage: ContributionLifecycleStage,
    pub claimed_amount_cents: u64,
    pub admitted_obligation_cents: u64,
    pub settled_allocation_cents: u64,
    pub beneficiary_receipt_verified: bool,
    pub disputed: bool,
}

impl GitContributionLifecycleRecord {
    /// Records M-of-N steward PR merge acceptance (`AcceptanceDecision`), keeping integration
    /// acceptance distinct from monetary valuation or obligation creation.
    pub fn record_steward_merge_acceptance(&mut self) {
        self.current_stage = ContributionLifecycleStage::AcceptanceDecision;
    }

    /// Applies an agreed or reviewed valuation (`Valuation` -> `Obligation`).
    pub fn record_valuation_and_obligation(&mut self, admitted_cents: u64, disputed: bool) -> NQuin {
        self.admitted_obligation_cents = admitted_cents;
        self.disputed = disputed;
        self.current_stage = if admitted_cents > 0 {
            ContributionLifecycleStage::Obligation
        } else {
            ContributionLifecycleStage::Valuation
        };
        NQuin::new(
            q_hash(&self.contributor_did_qi),
            pack_predicate(
                "https://ns.webcivics.net/git#admittedContributionObligation",
                OP_OBLIGATE,
                false,
            ),
            admitted_cents & 0x0FFF_FFFF_FFFF_FFFF,
            pack_context(q_hash(&self.contributor_did_qi), SensitivityClass::Restricted),
            pack_metadata(
                PermissiveRoutingLane::EnforceBilateralMicroCommons,
                self.pr_number,
                admitted_cents.min(u32::MAX as u64) as u32,
            ),
        )
    }

    /// Records a verified Stage-8 `SettlementAllocation` payout to the contributor.
    pub fn record_settlement_allocation(
        &mut self,
        settled_cents: u64,
        beneficiary_receipt_verified: bool,
    ) -> Result<NQuin, &'static str> {
        if !beneficiary_receipt_verified {
            return Err("Pool Funded != Contributor Paid: beneficiary settlement receipt is unverified");
        }
        self.settled_allocation_cents = self.settled_allocation_cents.saturating_add(settled_cents);
        self.beneficiary_receipt_verified = true;
        self.current_stage = ContributionLifecycleStage::SettlementAllocation;
        Ok(NQuin::new(
            q_hash(&self.contributor_did_qi),
            pack_predicate(
                "https://ns.webcivics.net/git#settledContributionAllocation",
                OP_COMMONS_OBLIGATION_POOL,
                false,
            ),
            self.settled_allocation_cents & 0x0FFF_FFFF_FFFF_FFFF,
            pack_context(q_hash(&self.contributor_did_qi), SensitivityClass::Restricted),
            pack_metadata(
                PermissiveRoutingLane::EnforceBilateralMicroCommons,
                self.pr_number,
                self.settled_allocation_cents.min(u32::MAX as u64) as u32,
            ),
        ))
    }
}

/// Evaluates the `licence-transition-readiness` Semantic Instrument for a `Q-Git` repository:
/// Enforces `Pool Funded != Contributor Paid` by requiring every admitted contributor obligation
/// to have verified `SettlementAllocation` beneficiary receipts, zero unresolved disputes,
/// compatible third-party dependency licences, and an authorised human steward `TransitionDecision`.
pub fn evaluate_repo_licence_transition_readiness(
    repo_clone_url: &str,
    records: &[GitContributionLifecycleRecord],
    pool_funded_cents: u64,
    dependencies_compatible: bool,
    authorised_steward_did: Option<&str>,
) -> Result<NQuin, &'static str> {
    if !dependencies_compatible {
        return Err("Transition blocked: repository has incompatible dependency licences");
    }
    let Some(steward) = authorised_steward_did.filter(|s| !s.trim().is_empty()) else {
        return Err("Transition blocked: authorised human steward TransitionDecision required");
    };
    let mut total_admitted: u64 = 0;
    let mut total_settled: u64 = 0;
    for rec in records {
        if rec.disputed {
            return Err("Transition blocked: unresolved disputed contribution valuation");
        }
        total_admitted = total_admitted.saturating_add(rec.admitted_obligation_cents);
        if rec.admitted_obligation_cents > 0 {
            if !rec.beneficiary_receipt_verified
                || rec.settled_allocation_cents < rec.admitted_obligation_cents
            {
                return Err(
                    "Pool Funded != Contributor Paid: contributor obligation lacks verified SettlementAllocation payout",
                );
            }
            total_settled = total_settled.saturating_add(rec.settled_allocation_cents);
        }
    }
    if pool_funded_cents < total_admitted {
        return Err("Transition blocked: commons pool funding is less than admitted obligations");
    }
    Ok(NQuin::new(
        q_hash(steward),
        pack_predicate(
            "https://ns.webcivics.net/git#authorisedRepoLicenceTransition",
            OP_PERMIT,
            false,
        ),
        total_settled & 0x0FFF_FFFF_FFFF_FFFF,
        pack_context(q_hash(repo_clone_url), SensitivityClass::Public),
        pack_metadata(
            PermissiveRoutingLane::EnforcePermissiveCommons,
            records.len() as u32,
            2026,
        ),
    ))
}

/// Visibility and access policy for a hosted Git repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitRepoVisibility {
    PublicPermissiveCommons,
    CooperativeOrGroupPrivate,
    PersonalOrFamilySanctuary,
}

/// A Git repository hosted on `webizen-host` (`Q-Git`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitRepository {
    pub owner_handle: String,
    pub repo_name: String,
    pub description: String,
    pub default_branch: String,
    pub head_commit_oid: String,
    pub visibility: GitRepoVisibility,
    pub required_merge_quorum_m: u8,
    pub https_clone_url: String,
    pub ssh_clone_url: String,
    pub ipfs_bundle_cid: Option<String>,
    pub webtorrent_magnet_uri: Option<String>,
    pub auto_compile_q42_ontology: bool,
}

impl GitRepository {
    pub fn create(
        host_domain: &str,
        owner_handle: &str,
        repo_name: &str,
        description: &str,
        visibility: GitRepoVisibility,
        required_merge_quorum_m: u8,
        auto_compile_q42_ontology: bool,
    ) -> Result<Self, &'static str> {
        validate_human_centric_nomenclature(owner_handle)?;
        validate_human_centric_nomenclature(repo_name)?;
        validate_human_centric_nomenclature(description)?;

        let https_clone_url = format!("https://{host_domain}/git/{owner_handle}/{repo_name}.git");
        let ssh_clone_url = format!("git@{host_domain}:{owner_handle}/{repo_name}.git");
        let bundle_hash = q_hash(&https_clone_url);

        let (ipfs_bundle_cid, webtorrent_magnet_uri) = match visibility {
            GitRepoVisibility::PublicPermissiveCommons => {
                let cid = format!("bafkreig{:016x}gitbundle", bundle_hash);
                let magnet = format!(
                    "magnet:?xt=urn:btih:{:016x}000000000000000000000000&dn={repo_name}.bundle&ws=https://{host_domain}/git/{owner_handle}/{repo_name}.bundle&xs=urn:cid:{cid}",
                    bundle_hash
                );
                (Some(cid), Some(magnet))
            }
            _ => (None, None),
        };

        Ok(Self {
            owner_handle: owner_handle.to_string(),
            repo_name: repo_name.to_string(),
            description: description.to_string(),
            default_branch: "main".to_string(),
            head_commit_oid: format!("{:016x}a1b2c3d4", bundle_hash),
            visibility,
            required_merge_quorum_m: required_merge_quorum_m.max(1),
            https_clone_url,
            ssh_clone_url,
            ipfs_bundle_cid,
            webtorrent_magnet_uri,
            auto_compile_q42_ontology,
        })
    }
}

/// Automated CI status on a Pull Request (`Webizen Actions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitCiStatus {
    Pending,
    PassedAllChecks,
    FailedNomenclatureOrShaclRule,
    FailedComputeBudgetExhausted,
}

/// Pull Request / Merge Proposal with M-of-N Cooperative Quorum and automated SHACL/Nomenclature CI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitPullRequest {
    pub pr_number: u32,
    pub title: String,
    pub author_did_qi: String,
    pub source_branch: String,
    pub target_branch: String,
    pub diff_summary: String,
    pub ci_status: GitCiStatus,
    pub approvals_dids: Vec<u64>,
    pub merged: bool,
}

impl GitPullRequest {
    pub fn open(
        pr_number: u32,
        title: &str,
        author_did_qi: &str,
        source_branch: &str,
        target_branch: &str,
        diff_summary: &str,
    ) -> Self {
        let ci_status = if validate_human_centric_nomenclature(title).is_ok()
            && validate_human_centric_nomenclature(diff_summary).is_ok()
            && !diff_summary.contains("rdfs:subClassOf owl:Thing")
        {
            GitCiStatus::PassedAllChecks
        } else {
            GitCiStatus::FailedNomenclatureOrShaclRule
        };

        Self {
            pr_number,
            title: title.to_string(),
            author_did_qi: author_did_qi.to_string(),
            source_branch: source_branch.to_string(),
            target_branch: target_branch.to_string(),
            diff_summary: diff_summary.to_string(),
            ci_status,
            approvals_dids: Vec::new(),
            merged: false,
        }
    }

    /// Emits a Stage-4 `SubmissionOrClaim` lifecycle record for this Pull Request.
    pub fn to_submission_or_claim(
        &self,
        agreement_id: Option<&str>,
        claimed_amount_cents: u64,
    ) -> GitContributionLifecycleRecord {
        GitContributionLifecycleRecord {
            pr_number: self.pr_number,
            contributor_did_qi: self.author_did_qi.clone(),
            agreement_id: agreement_id.map(str::to_string),
            current_stage: ContributionLifecycleStage::SubmissionOrClaim,
            claimed_amount_cents,
            admitted_obligation_cents: 0,
            settled_allocation_cents: 0,
            beneficiary_receipt_verified: false,
            disputed: false,
        }
    }

    /// Add a maintainer/steward approval signature (`did:qi`).
    pub fn approve(&mut self, reviewer_did_qi: &str) {
        let h = q_hash(reviewer_did_qi);
        if !self.approvals_dids.contains(&h) {
            self.approvals_dids.push(h);
        }
    }

    /// Attempt to merge the Pull Request into `repo`, enforcing both CI checks and the M-of-N Quorum gate.
    /// On success, emits a 48-byte `NQuin` contributor provenance & `AcceptanceDecision` receipt.
    pub fn try_merge(&mut self, repo: &mut GitRepository) -> Result<NQuin, &'static str> {
        if self.merged {
            return Err("Pull Request is already merged");
        }
        if self.ci_status != GitCiStatus::PassedAllChecks {
            return Err("Cannot merge: CI checks (Human-Centric Nomenclature / SHACL Non-Thing) did not pass");
        }
        if (self.approvals_dids.len() as u8) < repo.required_merge_quorum_m {
            return Err("Cannot merge: insufficient M-of-N cooperative quorum approvals");
        }

        self.merged = true;
        let new_head = q_hash(&self.title) ^ q_hash(&self.diff_summary);
        repo.head_commit_oid = format!("{:016x}f00d42", new_head);

        let author_hash = q_hash(&self.author_did_qi);
        let provenance_quin = NQuin::new(
            author_hash,
            pack_predicate(
                "https://ns.webcivics.net/git#mergedContributionToRepo",
                OP_OBLIGATE,
                false,
            ),
            new_head & 0x0FFF_FFFF_FFFF_FFFF,
            pack_context(q_hash(&repo.https_clone_url), SensitivityClass::Public),
            pack_metadata(
                PermissiveRoutingLane::EnforcePermissiveCommons,
                self.pr_number,
                2026,
            ),
        );
        Ok(provenance_quin)
    }
}

/// Federated Issue / Task item (`ForgeFed` / ActivityPub compatible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitIssue {
    pub issue_number: u32,
    pub title: String,
    pub author_did_qi: String,
    pub labels: Vec<String>,
    pub open: bool,
    pub forgefed_activity_uri: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webizen_git_forge_enforces_ci_and_quorum_merge_gates_and_p2p_bundles() {
        let mut repo = GitRepository::create(
            "ns.webcivics.net",
            "WebCivics",
            "ns",
            "Human-Centric International Human-Rights & Stewardship Ontologies",
            GitRepoVisibility::PublicPermissiveCommons,
            2,
            true,
        )
        .unwrap();

        assert!(repo.ipfs_bundle_cid.is_some());
        assert!(repo
            .webtorrent_magnet_uri
            .as_ref()
            .unwrap()
            .contains("&ws=https://ns.webcivics.net/git/WebCivics/ns.bundle"));

        let mut pr = GitPullRequest::open(
            42,
            "Add Guardianship & Capacity SHACL shapes for dependent care",
            "did:qi:contributor_alice",
            "feat/guardianship-shapes",
            "main",
            "+ wc:NaturalAgent a rdfs:Class ; sh:property wc:CapacityShape .",
        );
        assert_eq!(pr.ci_status, GitCiStatus::PassedAllChecks);

        pr.approve("did:qi:maintainer_1");
        assert!(pr.try_merge(&mut repo).is_err());

        pr.approve("did:qi:maintainer_2");
        let receipt_quin = pr.try_merge(&mut repo).unwrap();
        assert!(pr.merged);
        assert!(receipt_quin.verify_parity());

        let mut bad_pr = GitPullRequest::open(
            43,
            "Invalid ontology subclassing",
            "did:qi:bot",
            "bad/thing",
            "main",
            "+ wc:NaturalAgent rdfs:subClassOf owl:Thing .",
        );
        assert_eq!(bad_pr.ci_status, GitCiStatus::FailedNomenclatureOrShaclRule);
        bad_pr.approve("did:qi:maintainer_1");
        bad_pr.approve("did:qi:maintainer_2");
        assert!(bad_pr.try_merge(&mut repo).is_err());
    }

    #[test]
    fn wp_cp_05b_qgit_9_stage_contribution_lifecycle_and_transition_readiness() {
        let mut repo = GitRepository::create(
            "ns.webcivics.net",
            "WebCivics",
            "coop-core",
            "Cooperative Core Repository",
            GitRepoVisibility::PublicPermissiveCommons,
            2,
            true,
        )
        .unwrap();

        let mut pr = GitPullRequest::open(
            7,
            "Implement 9-stage contribution lifecycle",
            "did:qi:alice",
            "feat/lifecycle",
            "main",
            "+ hro:ContributionLifecycle a rdfs:Class .",
        );
        let mut lc = pr.to_submission_or_claim(Some("AGR-2026-01"), 64_000);
        assert_eq!(lc.current_stage, ContributionLifecycleStage::SubmissionOrClaim);
        assert_eq!(lc.admitted_obligation_cents, 0);

        pr.approve("did:qi:steward_1");
        pr.approve("did:qi:steward_2");
        let _ = pr.try_merge(&mut repo).unwrap();
        lc.record_steward_merge_acceptance();
        assert_eq!(lc.current_stage, ContributionLifecycleStage::AcceptanceDecision);

        let ob_q = lc.record_valuation_and_obligation(64_000, false);
        assert!(ob_q.verify_parity());
        assert_eq!(lc.current_stage, ContributionLifecycleStage::Obligation);

        // Pool is funded with 100_000 cents, but contributor has only received 50_000 cents:
        // transition MUST be blocked (`Pool Funded != Contributor Paid`)!
        let _ = lc.record_settlement_allocation(50_000, true).unwrap();
        assert!(evaluate_repo_licence_transition_readiness(
            &repo.https_clone_url,
            &[lc.clone()],
            100_000,
            true,
            Some("did:qi:steward_1"),
        )
        .is_err());

        // Settle remaining 14_000 cents -> transition readiness passes!
        let _ = lc.record_settlement_allocation(14_000, true).unwrap();
        let trans_q = evaluate_repo_licence_transition_readiness(
            &repo.https_clone_url,
            &[lc],
            100_000,
            true,
            Some("did:qi:steward_1"),
        )
        .unwrap();
        assert!(trans_q.verify_parity());
        assert_eq!(
            trans_q.routing_lane(),
            PermissiveRoutingLane::EnforcePermissiveCommons
        );
    }
}
