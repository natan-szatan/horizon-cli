use crate::version::{OsRule, Rule};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsInfo {
    /// Mojang OS name: "linux", "windows" or "osx".
    pub name: String,
    /// "x86_64", "x86", "arm64" or "arm".
    pub arch: String,
    pub version: String,
}

impl Default for OsInfo {
    fn default() -> Self {
        Self::current()
    }
}

impl OsInfo {
    pub fn current() -> Self {
        let name = if cfg!(target_os = "macos") {
            "osx"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "linux"
        }
        .to_string();
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "x86" => "x86",
            "aarch64" => "arm64",
            "arm" => "arm",
            other => other,
        }
        .to_string();
        let version = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        Self { name, arch, version }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureFlags {
    pub is_demo_user: bool,
    pub has_custom_resolution: bool,
    pub has_quick_plays_support: bool,
    pub is_quick_play_singleplayer: bool,
    pub is_quick_play_multiplayer: bool,
    pub is_quick_play_realms: bool,
    pub custom_resolution_width: Option<u32>,
    pub custom_resolution_height: Option<u32>,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        Self {
            is_demo_user: false,
            has_custom_resolution: false,
            has_quick_plays_support: false,
            is_quick_play_singleplayer: false,
            is_quick_play_multiplayer: false,
            is_quick_play_realms: false,
            custom_resolution_width: None,
            custom_resolution_height: None,
        }
    }
}

impl FeatureFlags {
    fn feature(&self, name: &str) -> bool {
        match name {
            "is_demo_user" => self.is_demo_user,
            "has_custom_resolution" => self.has_custom_resolution,
            "has_quick_plays_support" => self.has_quick_plays_support,
            "is_quick_play_singleplayer" => self.is_quick_play_singleplayer,
            "is_quick_play_multiplayer" => self.is_quick_play_multiplayer,
            "is_quick_play_realms" => self.is_quick_play_realms,
            _ => false,
        }
    }
}

fn os_matches(rule: &OsRule, os: &OsInfo) -> bool {
    if let Some(name) = &rule.name {
        if name != &os.name {
            return false;
        }
    }
    if let Some(arch) = &rule.arch {
        // Mojang uses "x86" for 32-bit x86; on x86_64 this must not match.
        let matches = match arch.as_str() {
            "x86" => os.arch == "x86",
            "x86_64" => os.arch == "x86_64",
            other => os.arch == other,
        };
        if !matches {
            return false;
        }
    }
    if let Some(version_re) = &rule.version {
        match regex::Regex::new(version_re) {
            Ok(re) => {
                if !re.is_match(&os.version) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

fn rule_matches(rule: &Rule, os: &OsInfo, features: &FeatureFlags) -> bool {
    if let Some(os_rule) = &rule.os {
        if !os_matches(os_rule, os) {
            return false;
        }
    }
    if let Some(features_req) = &rule.features {
        let map: HashMap<String, bool> = features_req
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        for (k, v) in map {
            if features.feature(&k) != v {
                return false;
            }
        }
    }
    true
}

/// Evaluate Mojang rule list. No rules => allowed (callers pass empty slice).
/// Rules are applied in order, the last matching rule wins.
pub fn evaluate_rules(rules: &[Rule], os: &OsInfo, features: &FeatureFlags) -> bool {
    if rules.is_empty() {
        return true;
    }
    let mut allowed = false;
    for rule in rules {
        if rule_matches(rule, os, features) {
            allowed = rule.action == "allow";
        }
    }
    allowed
}
