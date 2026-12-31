use crate::install::{collect_arguments, InstalledVanilla};
use crate::maven::{resolve_libraries, LibraryRole};
use crate::rules::{FeatureFlags, OsInfo};
use crate::version::{FabricProfileJson, VersionJson};
use horizon_core::error::{HorizonError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthSession {
    pub username: String,
    /// Player UUID (dashed or undashed).
    pub uuid: String,
    pub access_token: String,
    #[serde(default)]
    pub xuid: Option<String>,
    #[serde(default)]
    pub user_type: String,
    #[serde(default)]
    pub client_id: Option<String>,
}

/// Optional launch overrides used by CLI automation (quick play, fixed window size).
#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    /// World save folder name for `--quickPlaySingleplayer` (must exist in `saves/`).
    pub quick_play_singleplayer: Option<String>,
    /// Forces `--width`/`--height` (custom resolution feature).
    pub resolution: Option<(u32, u32)>,
}

#[derive(Debug, Clone)]
pub struct LaunchPaths {
    /// Logical game directory as seen by the game (VFS mount or compat staging).
    pub game_dir: PathBuf,
    /// `<game_dir>/libraries`
    pub libraries_dir: PathBuf,
    /// `<game_dir>/natives`
    pub natives_dir: PathBuf,
    /// `<game_dir>/assets`
    pub assets_dir: PathBuf,
    /// Host path to the HORIZON Log4j2 configuration.
    pub log4j_config: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LaunchExtras {
    pub fabric: Option<FabricProfileJson>,
    pub launcher_name: String,
    pub launcher_version: String,
    pub features: FeatureFlags,
    pub os: OsInfo,
    pub extra_jvm_args: Vec<String>,
    pub ram_mb: u64,
    pub version_type: Option<String>,
    pub quick_play_path: Option<String>,
    pub quick_play_singleplayer: Option<String>,
    pub client_id: Option<String>,
    pub resolution: Option<(u32, u32)>,
}

impl Default for LaunchExtras {
    fn default() -> Self {
        Self {
            fabric: None,
            launcher_name: "horizon".into(),
            launcher_version: env!("CARGO_PKG_VERSION").into(),
            features: FeatureFlags::default(),
            os: OsInfo::current(),
            extra_jvm_args: Vec::new(),
            ram_mb: 4096,
            version_type: None,
            quick_play_path: None,
            quick_play_singleplayer: None,
            client_id: None,
            resolution: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LaunchCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub classpath: Vec<String>,
    pub environment: Vec<(String, String)>,
    pub secrets: Vec<String>,
    pub warnings: Vec<String>,
}

impl LaunchCommand {
    pub fn redacted_args(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|a| {
                let mut s = a.clone();
                for secret in &self.secrets {
                    if !secret.is_empty() {
                        s = s.replace(secret, "<redacted>");
                    }
                }
                s
            })
            .collect()
    }

    pub fn redacted_string(&self) -> String {
        let mut parts = vec![shell_quote(&self.program.to_string_lossy())];
        for a in self.redacted_args() {
            parts.push(shell_quote(&a));
        }
        parts.join(" ")
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=+,@%".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn substitute(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let key = &after[..end];
            match vars.get(key) {
                Some(v) => out.push_str(v),
                None => {
                    out.push_str("${");
                    out.push_str(key);
                    out.push('}');
                }
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("${");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn build_classpath(version: &VersionJson, fabric: Option<&FabricProfileJson>, installed: &InstalledVanilla, libs_dir: &Path, os: &OsInfo, features: &FeatureFlags) -> Result<Vec<String>> {
    let mut rels: Vec<String> = Vec::new();
    rels.extend(installed.classpath_rel.iter().cloned());
    if let Some(f) = fabric {
        let resolvel = resolve_libraries(&f.libraries, os, features)?;
        for lib in resolvel {
            if lib.role == LibraryRole::Classpath {
                rels.push(lib.rel_path);
            }
        }
    }
    let _ = version;
    // Client jar last.
    rels.push(installed.client_jar_rel.clone());
    let mut seen = std::collections::BTreeSet::new();
    let mut abs = Vec::new();
    for rel in rels {
        if !seen.insert(rel.clone()) {
            continue;
        }
        let p = libs_dir.join(&rel);
        abs.push(p.to_string_lossy().to_string());
    }
    Ok(abs)
}

/// Build the complete Java launch command for vanilla or Fabric.
/// Returned secrets are never logged by HORIZON; use `redacted_string()`.
pub fn build_launch_command(
    java_bin: &Path,
    version: &VersionJson,
    installed: &InstalledVanilla,
    fabric_profile: Option<&FabricProfileJson>,
    auth: &AuthSession,
    paths: &LaunchPaths,
    extras: &LaunchExtras,
) -> Result<LaunchCommand> {
    let os = &extras.os;
    // Derive effective feature flags from explicit launch options.
    let mut features_eff = extras.features.clone();
    if extras.quick_play_singleplayer.is_some() {
        features_eff.is_quick_play_singleplayer = true;
        // Modern versions gate --quickPlayPath behind has_quick_plays_support.
        features_eff.has_quick_plays_support = true;
    }
    if let Some((w, h)) = extras.resolution {
        features_eff.has_custom_resolution = true;
        features_eff.custom_resolution_width = Some(w);
        features_eff.custom_resolution_height = Some(h);
    }
    let features = &features_eff;
    let classpath = build_classpath(version, fabric_profile, installed, &paths.libraries_dir, os, features)?;
    let classpath_joined = classpath.join(":");

    let uuid_clean = auth.uuid.replace('-', "");
    let user_type = if auth.user_type.is_empty() {
        "msa".to_string()
    } else {
        auth.user_type.clone()
    };
    let (res_w, res_h) = extras
        .resolution
        .or_else(|| {
            if features.has_custom_resolution {
                Some((
                    features.custom_resolution_width.unwrap_or(854),
                    features.custom_resolution_height.unwrap_or(480),
                ))
            } else {
                None
            }
        })
        .unwrap_or((854, 480));
    let version_name = fabric_profile
        .map(|f| f.id.clone())
        .unwrap_or_else(|| version.id.clone());
    let version_type = extras
        .version_type
        .clone()
        .unwrap_or_else(|| version.version_type.clone());
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        vars.insert(k.to_string(), v);
    };
    put("auth_player_name", auth.username.clone());
    put("auth_uuid", uuid_clean.clone());
    put("auth_access_token", auth.access_token.clone());
    put(
        "auth_session",
        format!("token:{}:{}", auth.access_token, uuid_clean),
    );
    put("auth_xuid", auth.xuid.clone().unwrap_or_default());
    put("clientid", extras.client_id.clone().unwrap_or_default());
    put("user_type", user_type);
    put("user_properties", "{}".to_string());
    put("version_name", version_name);
    put("version_type", version_type);
    put("game_directory", paths.game_dir.to_string_lossy().to_string());
    put("assets_root", paths.assets_dir.to_string_lossy().to_string());
    put(
        "assets_index_name",
        installed
            .asset_index_id
            .clone()
            .or_else(|| version.assets.clone())
            .unwrap_or_else(|| "legacy".into()),
    );
    put("library_directory", paths.libraries_dir.to_string_lossy().to_string());
    put("classpath_separator", ":".to_string());
    put("classpath", classpath_joined.clone());
    put("natives_directory", paths.natives_dir.to_string_lossy().to_string());
    put("launcher_name", extras.launcher_name.clone());
    put("launcher_version", extras.launcher_version.clone());
    put("resolution_width", res_w.to_string());
    put("resolution_height", res_h.to_string());
    put("primary_jar", classpath.last().cloned().unwrap_or_default());
    let quick_play_path = match (&extras.quick_play_path, &extras.quick_play_singleplayer) {
        (Some(p), _) => p.clone(),
        (None, Some(_)) => paths
            .game_dir
            .join(".horizon-quickplay.log")
            .to_string_lossy()
            .to_string(),
        (None, None) => String::new(),
    };
    put("quickPlayPath", quick_play_path);
    put(
        "quickPlaySingleplayer",
        extras.quick_play_singleplayer.clone().unwrap_or_default(),
    );
    put("quickPlayMultiplayer", String::new());
    put("quickPlayRealms", String::new());

    // ---------- JVM arguments ----------
    let mut jvm_raw: Vec<String> = Vec::new();
    let ram = extras.ram_mb.max(256);
    let xms = ram.min(512);
    jvm_raw.push(format!("-Xms{xms}M"));
    jvm_raw.push(format!("-Xmx{ram}M"));

    let mut has_cp_flag = false;
    if let Some(args) = &version.arguments {
        let collected = collect_arguments(&args.jvm, os, features)?;
        for a in collected {
            if a == "-cp" || a == "-classpath" {
                has_cp_flag = true;
            }
            jvm_raw.push(a);
        }
    }
    if let Some(f) = fabric_profile {
        if let Some(args) = &f.arguments {
            for a in collect_arguments(&args.jvm, os, features)? {
                if a == "-cp" || a == "-classpath" {
                    has_cp_flag = true;
                }
                jvm_raw.push(a);
            }
        }
    }
    if let Some(log4j) = &paths.log4j_config {
        jvm_raw.push(format!(
            "-Dlog4j.configurationFile={}",
            log4j.to_string_lossy()
        ));
        jvm_raw.push("-Dlog4j2.formatMsgNoLookups=true".to_string());
    }
    if !has_cp_flag {
        jvm_raw.push("-cp".to_string());
        jvm_raw.push("${classpath}".to_string());
    }
    if !jvm_raw.iter().any(|a| a.starts_with("-Djava.library.path=")) {
        jvm_raw.push("-Djava.library.path=${natives_directory}".to_string());
    }
    if !jvm_raw.iter().any(|a| a.starts_with("-Dminecraft.launcher.brand=")) {
        jvm_raw.push("-Dminecraft.launcher.brand=${launcher_name}".to_string());
    }
    if !jvm_raw.iter().any(|a| a.starts_with("-Dminecraft.launcher.version=")) {
        jvm_raw.push("-Dminecraft.launcher.version=${launcher_version}".to_string());
    }
    for extra in &extras.extra_jvm_args {
        jvm_raw.push(extra.clone());
    }

    // ---------- main class ----------
    let main_class = fabric_profile
        .map(|f| f.main_class.clone())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| version.main_class.clone());
    if main_class.is_empty() {
        return Err(HorizonError::InvalidInput(
            "version JSON has an empty mainClass".into(),
        ));
    }

    // ---------- game arguments ----------
    let mut game_raw: Vec<String> = Vec::new();
    if let Some(args) = &version.arguments {
        if !args.game.is_empty() {
            game_raw.extend(collect_arguments(&args.game, os, features)?);
        }
    }
    if game_raw.is_empty() {
        if let Some(legacy) = &version.minecraft_arguments {
            for tok in legacy.split_whitespace() {
                game_raw.push(tok.to_string());
            }
        }
    }
    if let Some(f) = fabric_profile {
        if let Some(args) = &f.arguments {
            game_raw.extend(collect_arguments(&args.game, os, features)?);
        }
    }
    if game_raw.is_empty() {
        return Err(HorizonError::InvalidInput(
            "version JSON defines neither arguments.game nor minecraftArguments".into(),
        ));
    }

    let mut args: Vec<String> = Vec::new();
    for a in &jvm_raw {
        args.push(substitute(a, &vars));
    }
    args.push(main_class);
    for a in &game_raw {
        args.push(substitute(a, &vars));
    }

    let warnings: Vec<String> = Vec::new();
    let mut secrets = Vec::new();
    if !auth.access_token.is_empty() {
        secrets.push(auth.access_token.clone());
    }
    Ok(LaunchCommand {
        program: java_bin.to_path_buf(),
        args,
        classpath,
        environment: Vec::new(),
        secrets,
        warnings,
    })
}
