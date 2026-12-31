use horizon_core::error::{HorizonError, IoContext, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;

const MAX_FABRIC_MOD_JSON: u64 = 2 * 1024 * 1024;
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Normalize `fabric.mod.json` bytes the way Fabric Loader's lenient Gson
/// parser accepts them: strip a UTF-8 BOM and escape raw control characters
/// (literal newlines/tabs etc.) inside string literals. Real mods rely on this
/// (e.g. multi-line descriptions with raw newlines are common on Modrinth).
fn sanitize_fabric_json(bytes: &[u8]) -> Vec<u8> {
    let bytes = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    let mut out = Vec::with_capacity(bytes.len() + 16);
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if !in_string {
            if b == b'"' {
                in_string = true;
            }
            out.push(b);
            continue;
        }
        if escaped {
            out.push(b);
            escaped = false;
            continue;
        }
        match b {
            b'\\' => {
                out.push(b);
                escaped = true;
            }
            b'"' => {
                out.push(b);
                in_string = false;
            }
            0x00..=0x1F => match b {
                0x08 => out.extend_from_slice(b"\\b"),
                0x0C => out.extend_from_slice(b"\\f"),
                0x0A => out.extend_from_slice(b"\\n"),
                0x0D => out.extend_from_slice(b"\\r"),
                0x09 => out.extend_from_slice(b"\\t"),
                other => out.extend_from_slice(format!("\\u{:04x}", other).as_bytes()),
            },
            _ => out.push(b),
        }
    }
    out
}

/// Parse `fabric.mod.json` bytes leniently (BOM + raw control characters in
/// strings), as Fabric Loader does, before handing them to serde_json.
fn parse_fabric_json_bytes(bytes: &[u8]) -> serde_json::Result<Value> {
    serde_json::from_slice(&sanitize_fabric_json(bytes))
}
const MAX_NESTED_JARS: usize = 512;
const MAX_NESTED_JAR_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NESTED_DEPTH: u8 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModMetadata {
    pub mod_id: String,
    pub version: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub depends: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub recommends: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub suggests: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub conflicts: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub breaks: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub provides: Vec<String>,
    /// Version of each provided mod id (explicit `provides` use the outer mod
    /// version; nested JAR modules report their own `version`).
    #[serde(default)]
    pub provided_versions: BTreeMap<String, String>,
    #[serde(default)]
    pub mixins: Vec<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub entrypoints: Value,
    #[serde(default)]
    pub custom: Value,
}

fn value_to_req_map(value: Option<&Value>) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Some(Value::Object(map)) = value else {
        return out;
    };
    for (k, v) in map {
        let reqs = match v {
            Value::String(s) => vec![s.clone()],
            Value::Array(arr) => arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        };
        out.insert(k.clone(), reqs);
    }
    out
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(HorizonError::InvalidInput(format!("invalid mod id: {id:?}")));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.+".contains(c))
    {
        return Err(HorizonError::InvalidInput(format!(
            "invalid mod id characters: {id:?}"
        )));
    }
    Ok(())
}

fn read_fabric_json<R: Read + Seek>(archive: &mut zip::ZipArchive<R>, name: &str) -> Option<Value> {
    let mut entry = archive.by_name(name).ok()?;
    if entry.size() > MAX_FABRIC_MOD_JSON {
        return None;
    }
    let mut buf = Vec::with_capacity(entry.size() as usize);
    entry.read_to_end(&mut buf).ok()?;
    parse_fabric_json_bytes(&buf).ok()
}

fn collect_ids_from_json(value: &Value, out: &mut Vec<(String, String)>) {
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .to_string();
    if let Some(id) = value.get("id").and_then(|v| v.as_str()) {
        if !id.is_empty() && id.len() <= 128 {
            out.push((id.to_string(), version.clone()));
        }
    }
    if let Some(arr) = value.get("provides").and_then(|v| v.as_array()) {
        for x in arr {
            if let Some(id) = x.as_str() {
                if !id.is_empty() && id.len() <= 128 {
                    out.push((id.to_string(), version.clone()));
                }
            }
        }
    }
}

/// Fabric API and many mods bundle modules as nested JARs (Jar-in-Jar,
/// `META-INF/jars/*.jar`). Their `fabric.mod.json` ids are provided mod ids of
/// the outer mod, so dependency checks must see them (otherwise every bundled
/// Fabric API module is reported as a missing dependency).
fn scan_nested_jars<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    depth_left: u8,
    budget: &mut usize,
    out: &mut Vec<(String, String)>,
) {
    if depth_left == 0 || *budget == 0 {
        return;
    }
    let names: Vec<String> = archive
        .file_names()
        .filter(|n| n.starts_with("META-INF/jars/") && n.ends_with(".jar"))
        .map(|s| s.to_string())
        .collect();
    for name in names {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let bytes = {
            let Ok(mut entry) = archive.by_name(&name) else { continue };
            if entry.size() > MAX_NESTED_JAR_BYTES {
                continue;
            }
            let mut buf = Vec::with_capacity(entry.size() as usize);
            if entry.read_to_end(&mut buf).is_err() {
                continue;
            }
            buf
        };
        let Ok(mut nested) = zip::ZipArchive::new(Cursor::new(bytes)) else { continue };
        if let Some(value) = read_fabric_json(&mut nested, "fabric.mod.json") {
            collect_ids_from_json(&value, out);
            scan_nested_jars(&mut nested, depth_left - 1, budget, out);
        }
    }
}

/// Extract and parse `fabric.mod.json` from a mod JAR without executing it.
pub fn parse_mod_jar(path: &Path) -> Result<ModMetadata> {
    let file = File::open(path).ctx(path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| HorizonError::InvalidInput(format!("{} is not a valid JAR: {e}", path.display())))?;
    let json_bytes = {
        let mut entry = archive.by_name("fabric.mod.json").map_err(|_| {
            HorizonError::InvalidInput(format!(
                "{} has no fabric.mod.json (not a Fabric mod)",
                path.display()
            ))
        })?;
        if entry.size() > MAX_FABRIC_MOD_JSON {
            return Err(HorizonError::Security(format!(
                "fabric.mod.json in {} is too large",
                path.display()
            )));
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut buf).ctx(path)?;
        buf
    };
    let value: Value = parse_fabric_json_bytes(&json_bytes).map_err(|e| {
        HorizonError::InvalidInput(format!("invalid fabric.mod.json in {}: {e}", path.display()))
    })?;
    let id = value
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| HorizonError::InvalidInput("fabric.mod.json missing 'id'".into()))?
        .to_string();
    validate_id(&id)?;
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .to_string();
    let name = value
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&id)
        .to_string();
    let mut provides: Vec<String> = value
        .get("provides")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    // Nested JARs (Fabric API modules, c2me-base, etc.) contribute their mod
    // id, version and `provides` list as provided ids of this mod.
    let mut provided_versions: BTreeMap<String, String> = BTreeMap::new();
    for p in &provides {
        provided_versions.insert(p.clone(), version.clone());
    }
    let mut nested_entries: Vec<(String, String)> = Vec::new();
    let mut nested_budget = MAX_NESTED_JARS;
    scan_nested_jars(&mut archive, MAX_NESTED_DEPTH, &mut nested_budget, &mut nested_entries);
    for (id, ver) in nested_entries {
        provided_versions.entry(id.clone()).or_insert(ver);
        provides.push(id);
    }
    provides.sort();
    provides.dedup();
    let mut mixins = Vec::new();
    if let Some(m) = value.get("mixins") {
        match m {
            Value::String(s) => mixins.push(s.clone()),
            Value::Array(arr) => {
                for item in arr {
                    match item {
                        Value::String(s) => mixins.push(s.clone()),
                        Value::Object(o) => {
                            if let Some(cfg) = o.get("config").and_then(|v| v.as_str()) {
                                mixins.push(cfg.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ModMetadata {
        mod_id: id,
        version,
        name,
        description: value.get("description").and_then(|v| v.as_str()).map(|s| s.to_string()),
        environment: value.get("environment").and_then(|v| v.as_str()).map(|s| s.to_string()),
        depends: value_to_req_map(value.get("depends")),
        recommends: value_to_req_map(value.get("recommends")),
        suggests: value_to_req_map(value.get("suggests")),
        conflicts: value_to_req_map(value.get("conflicts")),
        breaks: value_to_req_map(value.get("breaks")),
        provides,
        provided_versions,
        mixins,
        icon: value.get("icon").and_then(|v| v.as_str()).map(|s| s.to_string()),
        schema_version: value.get("schemaVersion").and_then(|v| v.as_u64()).map(|v| v as u32),
        entrypoints: value.get("entrypoints").cloned().unwrap_or(Value::Null),
        custom: value.get("custom").cloned().unwrap_or(Value::Null),
    })
}
