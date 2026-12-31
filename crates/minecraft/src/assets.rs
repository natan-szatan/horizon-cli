use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil::validate_relative_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const RESOURCES_BASE_URL: &str = "https://resources.download.minecraft.net";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetObject {
    pub hash: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetIndex {
    #[serde(default)]
    pub objects: BTreeMap<String, AssetObject>,
    #[serde(default, rename = "virtual")]
    pub is_virtual: bool,
    #[serde(default, rename = "map_to_resources")]
    pub map_to_resources: bool,
}

impl AssetIndex {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let idx: AssetIndex = serde_json::from_slice(bytes)
            .map_err(|e| HorizonError::InvalidInput(format!("invalid asset index: {e}")))?;
        for (name, obj) in &idx.objects {
            validate_relative_path(name).map_err(|e| {
                HorizonError::Security(format!("unsafe asset name {name:?} in index: {e}"))
            })?;
            if obj.hash.len() != 40 || !obj.hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(HorizonError::Security(format!(
                    "invalid asset hash for {name}: {}",
                    obj.hash
                )));
            }
        }
        Ok(idx)
    }
}

pub fn resources_base_url() -> String {
    std::env::var("HORIZON_RESOURCES_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| RESOURCES_BASE_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

pub fn asset_object_url(hash: &str) -> String {
    format!("{}/{}/{}", resources_base_url(), &hash[..2], hash)
}
