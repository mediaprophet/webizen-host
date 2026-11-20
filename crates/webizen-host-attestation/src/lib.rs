//! N4: F4 overlay advertising gate.
//!
//! Lives outside the `webizen-host` workspace members so it can path-dep
//! `anvil-core` without relocking workbench `vibe`. `GET /sanctuary/status`
//! in workbench should call [`sanctuary_attestation_status_json`] once that
//! pin is aligned.

use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{AdvertisingDeny, NodeProfile64};

/// Product phrase F4 may print only when the live profile supports advertising.
pub const HARDWARE_ATTESTED_VAULT_PHRASE: &str = "hardware-attested vault";

/// `ANVIL_NODE_PROFILE`, else no file (F4 ships without Anvil; advertising stays false).
pub fn default_anvil_node_profile_path() -> Option<PathBuf> {
    match std::env::var("ANVIL_NODE_PROFILE") {
        Ok(p) if !p.is_empty() => Some(PathBuf::from(p)),
        _ => None,
    }
}

/// JSON body for `GET /sanctuary/status`. Fail-closed when the profile is
/// missing or not isolating.
pub fn sanctuary_attestation_status_json(profile_path: Option<&Path>) -> (bool, Vec<u8>) {
    let (advertised, deny) = match profile_path {
        None => (false, "no_profile"),
        Some(path) if !path.is_file() => (false, "profile_missing"),
        Some(path) => match fs::read(path) {
            Err(_) => (false, "profile_unreadable"),
            Ok(bytes) => match NodeProfile64::parse(&bytes) {
                Err(_) => (false, "profile_invalid"),
                Ok(profile) => match profile.attested_vault_advertising_deny() {
                    None => (true, ""),
                    Some(AdvertisingDeny::MissingIommu) => (false, "missing_iommu"),
                    Some(AdvertisingDeny::MissingGpuUuid) => (false, "missing_gpu_uuid"),
                    Some(AdvertisingDeny::TierTooWeak) => (false, "tier_too_weak"),
                },
            },
        },
    };
    let copy = if advertised {
        HARDWARE_ATTESTED_VAULT_PHRASE
    } else {
        ""
    };
    let advertised_lit = if advertised { "true" } else { "false" };
    let json = format!(
        "{{\"hardware_attested_vault\":{advertised_lit},\"copy\":\"{copy}\",\"deny\":\"{deny}\"}}"
    );
    (advertised, json.into_bytes())
}

/// This host: env path or fail closed.
pub fn advertise_hardware_attested_vault_on_this_host() -> bool {
    sanctuary_attestation_status_json(default_anvil_node_profile_path().as_deref()).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_core::{AnvilContext, AttestationTier, ISO_VTD_IOMMU};

    fn isolated_np64() -> [u8; 64] {
        let mut ctx = AnvilContext::empty();
        ctx.capabilities.isolation = ISO_VTD_IOMMU;
        ctx.attestation_tier = AttestationTier::DieSerial;
        ctx.bind_gpu_device_uuid([0xAA; 16]);
        NodeProfile64::from_context(&ctx, 0x10DE, 0x2531, 0, true).to_bytes()
    }

    #[test]
    fn missing_profile_does_not_advertise() {
        let (ok, body) = sanctuary_attestation_status_json(None);
        let text = String::from_utf8(body).unwrap();
        assert!(!ok);
        assert!(text.contains("\"hardware_attested_vault\":false"));
        assert!(!text.contains(HARDWARE_ATTESTED_VAULT_PHRASE));
        assert!(text.contains("\"deny\":\"no_profile\""));
    }

    #[test]
    fn isolated_profile_may_advertise() {
        let path = std::env::temp_dir().join("webizen-host-n4-isolated.np64");
        fs::write(&path, isolated_np64()).unwrap();
        let (ok, body) = sanctuary_attestation_status_json(Some(&path));
        let text = String::from_utf8(body).unwrap();
        let _ = fs::remove_file(&path);
        assert!(ok);
        assert!(text.contains("\"hardware_attested_vault\":true"));
        assert!(text.contains(HARDWARE_ATTESTED_VAULT_PHRASE));
        assert!(text.contains("\"deny\":\"\""));
    }

    #[test]
    fn this_box_n1_shape_does_not_advertise() {
        let mut ctx = AnvilContext::empty();
        ctx.attestation_tier = AttestationTier::DieSerial;
        let bytes = NodeProfile64::from_context(&ctx, 0x10DE, 0x2D58, 0, true).to_bytes();
        let path = std::env::temp_dir().join("webizen-host-n4-n1-shape.np64");
        fs::write(&path, bytes).unwrap();
        let (ok, body) = sanctuary_attestation_status_json(Some(&path));
        let text = String::from_utf8(body).unwrap();
        let _ = fs::remove_file(&path);
        assert!(!ok);
        assert!(!text.contains(HARDWARE_ATTESTED_VAULT_PHRASE));
        assert!(text.contains("\"deny\":\"missing_iommu\""));
    }

    #[test]
    fn missing_gpu_uuid_does_not_advertise() {
        let mut ctx = AnvilContext::empty();
        ctx.capabilities.isolation = ISO_VTD_IOMMU;
        ctx.attestation_tier = AttestationTier::DieSerial;
        let bytes = NodeProfile64::from_context(&ctx, 0x10DE, 0x2531, 0, true).to_bytes();
        let path = std::env::temp_dir().join("webizen-host-n4-no-uuid.np64");
        fs::write(&path, bytes).unwrap();
        let (ok, body) = sanctuary_attestation_status_json(Some(&path));
        let text = String::from_utf8(body).unwrap();
        let _ = fs::remove_file(&path);
        assert!(!ok);
        assert!(!text.contains(HARDWARE_ATTESTED_VAULT_PHRASE));
        assert!(text.contains("\"deny\":\"missing_gpu_uuid\""));
    }

    #[test]
    fn weak_tier_does_not_advertise() {
        let mut p = NodeProfile64::parse(&isolated_np64()).unwrap();
        p.attestation_tier = AttestationTier::TimingPuf as u8;
        let path = std::env::temp_dir().join("webizen-host-n4-weak-tier.np64");
        fs::write(&path, p.to_bytes()).unwrap();
        let (ok, body) = sanctuary_attestation_status_json(Some(&path));
        let text = String::from_utf8(body).unwrap();
        let _ = fs::remove_file(&path);
        assert!(!ok);
        assert!(!text.contains(HARDWARE_ATTESTED_VAULT_PHRASE));
        assert!(text.contains("\"deny\":\"tier_too_weak\""));
    }

    #[test]
    fn f4_static_overlay_copy_omits_the_phrase() {
        let html = include_str!("../../webizen-host-workbench/assets/index.html");
        assert!(!html.to_ascii_lowercase().contains("hardware-attested vault"));
    }
}
