use crate::analyze::{analyze_records, AnalysisReport};
use crate::redact::Redactor;
use horizon_core::error::{HorizonError, Result};
use horizon_core::time::now_rfc3339;
use horizon_crypto::hash::sha256_hex;
use horizon_logging::{HlogHeader, LogRecord};
use horizon_registry::Registry;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiContextRequest {
    /// Limit of records included in the export.
    pub max_records: usize,
    /// Redact UUIDs and public IPv4 addresses in addition to secrets.
    pub redact_personal: bool,
    /// Include rule-based analysis in the context.
    pub include_analysis: bool,
}

impl Default for AiContextRequest {
    fn default() -> Self {
        Self {
            max_records: 5000,
            redact_personal: true,
            include_analysis: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiContext {
    pub format: String,
    pub generated_at: String,
    pub session_id: String,
    pub instance_id: String,
    pub part: u32,
    pub scope: String,
    pub consent: bool,
    pub redaction: RedactionInfo,
    pub total_records_in_session: usize,
    pub exported_records: usize,
    pub truncated: bool,
    pub analysis: Option<AnalysisReport>,
    pub records: Vec<LogRecord>,
    pub export_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionInfo {
    pub secrets_removed: bool,
    pub tokens_removed: bool,
    pub emails_removed: bool,
    pub home_paths_masked: bool,
    pub uuids_masked: bool,
    pub ips_masked: bool,
    pub known_secret_count: usize,
}

fn select_for_ai(records: &[LogRecord], max_records: usize) -> (Vec<LogRecord>, bool) {
    if records.len() <= max_records {
        return (records.to_vec(), false);
    }
    let max = max_records.max(2);
    let head = 100.min(max / 2);
    let tail = max - head;
    let mut selected = Vec::with_capacity(max);
    selected.extend_from_slice(&records[..head.min(records.len())]);
    let start = records.len().saturating_sub(tail);
    selected.extend_from_slice(&records[start..]);
    (selected, true)
}

/// Build a redacted, session-scoped AI diagnostic context. Requires explicit
/// user consent (`consent == true`); otherwise returns `License/Consent` error.
/// No data is transmitted anywhere by this function.
pub fn build_ai_context(
    records: &[LogRecord],
    header: &HlogHeader,
    request: &AiContextRequest,
    consent: bool,
    known_secrets: &[String],
) -> Result<AiContext> {
    if !consent {
        return Err(HorizonError::Security(
            "AI diagnostic export requires explicit user consent (--consent); no data was exported"
                .into(),
        ));
    }
    let mut redactor = Redactor::new();
    redactor.ai_mode = request.redact_personal;
    for s in known_secrets {
        redactor.add_secret(s.clone());
    }
    let analysis = if request.include_analysis {
        Some(analyze_records(records))
    } else {
        None
    };
    let (selected, truncated) = select_for_ai(records, request.max_records);
    let redacted: Vec<LogRecord> = selected
        .iter()
        .map(|r| {
            let mut rec = redactor.redact_record(r);
            rec.source = r.source;
            rec.level = r.level;
            rec.ts_millis = r.ts_millis;
            rec.seq = r.seq;
            rec
        })
        .collect();
    // Defensive second pass over the whole serialized records payload: catches
    // anything a regex missed after JSON escaping (e.g. known secrets).
    let records_json = serde_json::to_string(&redacted)?;
    let records_json_redacted = redactor.redact(&records_json);
    let final_records: Vec<LogRecord> = serde_json::from_str(&records_json_redacted).unwrap_or(redacted);
    let hash_source = serde_json::to_string(&final_records)?;
    let export_sha256 = sha256_hex(hash_source.as_bytes());
    Ok(AiContext {
        format: "horizon-ai-context-v1".into(),
        generated_at: now_rfc3339(),
        session_id: header.session_id.clone(),
        instance_id: header.instance_id.clone(),
        part: header.part,
        scope: "single_session".into(),
        consent: true,
        redaction: RedactionInfo {
            secrets_removed: true,
            tokens_removed: true,
            emails_removed: true,
            home_paths_masked: true,
            uuids_masked: request.redact_personal,
            ips_masked: request.redact_personal,
            known_secret_count: known_secrets.len(),
        },
        total_records_in_session: records.len(),
        exported_records: final_records.len(),
        truncated,
        analysis,
        records: final_records,
        export_sha256,
    })
}

/// Record an AI export in the registry audit trail (what was exported, when,
/// how many records, hash of the export; never the content itself).
pub fn audit_ai_export(
    registry: &Registry,
    context: &AiContext,
    destination: Option<&str>,
    agent_label: Option<&str>,
) -> Result<()> {
    registry.audit(
        "ai-diagnostics",
        "ai_export",
        &json!({
            "session_id": context.session_id,
            "instance_id": context.instance_id,
            "part": context.part,
            "records": context.exported_records,
            "truncated": context.truncated,
            "consent": context.consent,
            "export_sha256": context.export_sha256,
            "destination": destination,
            "agent": agent_label,
            "redaction": context.redaction,
        }),
    )
}
