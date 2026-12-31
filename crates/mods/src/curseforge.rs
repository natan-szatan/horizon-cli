use horizon_core::error::{HorizonError, Result};
use horizon_downloader::Downloader;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

pub const CURSEFORGE_BASE: &str = "https://api.curseforge.com/v1";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CurseForgeHash {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub algo: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CurseForgeDependency {
    #[serde(default, rename = "modId")]
    pub mod_id: u64,
    #[serde(default, rename = "relationType")]
    pub relation_type: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurseForgeFile {
    pub id: u64,
    #[serde(default, rename = "displayName")]
    pub display_name: String,
    #[serde(default, rename = "fileName")]
    pub file_name: String,
    #[serde(default, rename = "releaseType")]
    pub release_type: u32,
    #[serde(default, rename = "fileDate")]
    pub file_date: Option<String>,
    #[serde(default, rename = "downloadUrl")]
    pub download_url: Option<String>,
    #[serde(default, rename = "fileLength")]
    pub file_length: Option<u64>,
    #[serde(default)]
    pub hashes: Vec<CurseForgeHash>,
    #[serde(default)]
    pub dependencies: Vec<CurseForgeDependency>,
    #[serde(default, rename = "gameVersions")]
    pub game_versions: Vec<String>,
}

impl CurseForgeFile {
    pub fn sha1(&self) -> Option<String> {
        // CurseForge hash algorithm 1 = SHA-1, 2 = MD5.
        self.hashes
            .iter()
            .find(|h| h.algo == 1)
            .map(|h| h.value.clone())
    }
}

/// CurseForge API client. Requires an operator-supplied API key
/// (`mods.curseforge_api_key` or `HORIZON_CURSEFORGE_API_KEY`), used strictly
/// through the official API according to CurseForge third-party terms.
pub struct CurseForgeClient<'a> {
    pub dl: &'a Downloader,
    pub base_url: String,
    pub api_key: String,
}

impl<'a> CurseForgeClient<'a> {
    pub fn new(dl: &'a Downloader, api_key: impl Into<String>) -> Result<Self> {
        let key = api_key.into();
        if key.trim().is_empty() {
            return Err(HorizonError::InvalidInput(
                "CurseForge API key missing: set `mods.curseforge_api_key` with `horizon config set mods.curseforge_api_key <key>` or HORIZON_CURSEFORGE_API_KEY"
                    .into(),
            ));
        }
        let base = std::env::var("HORIZON_CURSEFORGE_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| CURSEFORGE_BASE.to_string());
        Ok(Self {
            dl,
            base_url: base.trim_end_matches('/').to_string(),
            api_key: key,
        })
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-api-key",
            HeaderValue::from_str(self.api_key.trim())
                .map_err(|_| HorizonError::InvalidInput("invalid CurseForge API key header".into()))?,
        );
        headers.insert(
            reqwest::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        let resp = self
            .dl
            .client()
            .get(url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| HorizonError::Network(format!("CurseForge request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(HorizonError::Network(format!(
                "CurseForge API {url} returned HTTP {status}"
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| HorizonError::Network(format!("CurseForge body read failed: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| HorizonError::Network(format!("invalid CurseForge JSON: {e}")))
    }

    /// Search Minecraft mods (gameId 432, classId 6, Fabric modLoaderType 4).
    pub async fn search(
        &self,
        query: &str,
        mc_version: &str,
        loader: &str,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let mod_loader = match loader.to_ascii_lowercase().as_str() {
            "fabric" => "4",
            "forge" => "1",
            "quilt" => "5",
            _ => "4",
        };
        let url = Url::parse_with_params(
            &format!("{}/mods/search", self.base_url),
            &[
                ("gameId", "432"),
                ("classId", "6"),
                ("searchFilter", query),
                ("gameVersion", mc_version),
                ("modLoaderType", mod_loader),
                ("pageSize", &limit.to_string()),
                ("sortField", "2"),
                ("sortOrder", "desc"),
            ],
        )
        .map_err(|e| HorizonError::InvalidInput(format!("invalid CurseForge search URL: {e}")))?;
        let value = self.get_json(url.as_str()).await?;
        Ok(value
            .get("data")
            .and_then(|d| d.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn mod_files(
        &self,
        mod_id: u64,
        mc_version: &str,
        loader: &str,
    ) -> Result<Vec<CurseForgeFile>> {
        let mod_loader = match loader.to_ascii_lowercase().as_str() {
            "fabric" => "4",
            "forge" => "1",
            "quilt" => "5",
            _ => "4",
        };
        let url = Url::parse_with_params(
            &format!("{}/mods/{}/files", self.base_url, mod_id),
            &[
                ("gameVersion", mc_version),
                ("modLoaderType", mod_loader),
                ("pageSize", "50"),
            ],
        )
        .map_err(|e| HorizonError::InvalidInput(format!("invalid CurseForge files URL: {e}")))?;
        let value = self.get_json(url.as_str()).await?;
        let data = value.get("data").cloned().unwrap_or(Value::Array(vec![]));
        let files: Vec<CurseForgeFile> = serde_json::from_value(data)
            .map_err(|e| HorizonError::Network(format!("invalid CurseForge files response: {e}")))?;
        Ok(files)
    }

    pub async fn get_file(&self, mod_id: u64, file_id: u64) -> Result<CurseForgeFile> {
        let url = format!("{}/mods/{}/files/{}", self.base_url, mod_id, file_id);
        let value = self.get_json(&url).await?;
        let data = value.get("data").cloned().unwrap_or(Value::Null);
        serde_json::from_value(data)
            .map_err(|e| HorizonError::Network(format!("invalid CurseForge file response: {e}")))
    }
}
