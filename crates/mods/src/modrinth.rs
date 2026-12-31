use horizon_core::error::{HorizonError, Result};
use horizon_downloader::Downloader;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

pub const MODRINTH_BASE: &str = "https://api.modrinth.com/v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthSearchHit {
    pub project_id: String,
    #[serde(default)]
    pub slug: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub downloads: u64,
    #[serde(default)]
    pub follows: u64,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub project_type: Option<String>,
    #[serde(default)]
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModrinthHashes {
    #[serde(default)]
    pub sha1: Option<String>,
    #[serde(default)]
    pub sha512: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthVersionFile {
    pub url: String,
    pub filename: String,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub hashes: ModrinthHashes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthDependency {
    #[serde(default)]
    pub version_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    pub dependency_type: String,
    #[serde(default)]
    pub file_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModrinthProjectVersion {
    pub id: String,
    pub project_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version_number: String,
    #[serde(default)]
    pub version_type: Option<String>,
    #[serde(default)]
    pub loaders: Vec<String>,
    #[serde(default)]
    pub game_versions: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<ModrinthDependency>,
    #[serde(default)]
    pub files: Vec<ModrinthVersionFile>,
    #[serde(default)]
    pub date_published: Option<String>,
    #[serde(default)]
    pub downloads: Option<u64>,
}

impl ModrinthProjectVersion {
    pub fn primary_file(&self) -> Option<&ModrinthVersionFile> {
        self.files.iter().find(|f| f.primary).or_else(|| self.files.first())
    }
}

pub struct ModrinthClient<'a> {
    pub dl: &'a Downloader,
    pub base_url: String,
}

impl<'a> ModrinthClient<'a> {
    pub fn new(dl: &'a Downloader) -> Self {
        let base = std::env::var("HORIZON_MODRINTH_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| MODRINTH_BASE.to_string());
        Self {
            dl,
            base_url: base.trim_end_matches('/').to_string(),
        }
    }

    pub fn with_base(dl: &'a Downloader, base_url: impl Into<String>) -> Self {
        Self {
            dl,
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        let bytes = self.dl.get_bytes(url, 32 * 1024 * 1024).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| HorizonError::Network(format!("invalid Modrinth JSON: {e}")))
    }

    pub async fn search(
        &self,
        query: &str,
        mc_version: &str,
        loader: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<ModrinthSearchHit>> {
        let facets = format!(
            r#"[["project_type:mod"],["categories:{}"],["versions:{}"]]"#,
            loader, mc_version
        );
        let url = Url::parse_with_params(
            &format!("{}/search", self.base_url),
            &[
                ("query", query),
                ("facets", facets.as_str()),
                ("limit", &limit.to_string()),
                ("offset", &offset.to_string()),
                ("index", "relevance"),
            ],
        )
        .map_err(|e| HorizonError::InvalidInput(format!("invalid search URL: {e}")))?;
        let value = self.get_json(url.as_str()).await?;
        let hits = value.get("hits").cloned().unwrap_or(Value::Array(vec![]));
        serde_json::from_value(hits)
            .map_err(|e| HorizonError::Network(format!("invalid Modrinth search response: {e}")))
    }

    pub async fn project_versions(
        &self,
        project: &str,
        mc_version: &str,
        loader: &str,
    ) -> Result<Vec<ModrinthProjectVersion>> {
        let loaders = format!(r#"["{loader}"]"#);
        let versions = format!(r#"["{mc_version}"]"#);
        let url = Url::parse_with_params(
            &format!("{}/project/{}/version", self.base_url, project),
            &[("loaders", loaders.as_str()), ("game_versions", versions.as_str())],
        )
        .map_err(|e| HorizonError::InvalidInput(format!("invalid project URL: {e}")))?;
        let value = self.get_json(url.as_str()).await?;
        let mut versions: Vec<ModrinthProjectVersion> = serde_json::from_value(value)
            .map_err(|e| HorizonError::Network(format!("invalid Modrinth versions response: {e}")))?;
        // Newest first (date_published is ISO-8601 UTC).
        versions.sort_by(|a, b| b.date_published.cmp(&a.date_published));
        Ok(versions)
    }

    pub async fn get_version(&self, version_id: &str) -> Result<ModrinthProjectVersion> {
        let url = format!("{}/version/{}", self.base_url, version_id);
        let value = self.get_json(&url).await?;
        serde_json::from_value(value)
            .map_err(|e| HorizonError::Network(format!("invalid Modrinth version JSON: {e}")))
    }

    pub async fn get_project(&self, project: &str) -> Result<Value> {
        let url = format!("{}/project/{}", self.base_url, project);
        self.get_json(&url).await
    }
}
