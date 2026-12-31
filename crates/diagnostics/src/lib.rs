//! Log diagnostics: secret redaction, rule-based analysis and a consent-gated,
//! audited AI diagnostic context interface.

pub mod ai;
pub mod analyze;
pub mod redact;

pub use ai::{audit_ai_export, build_ai_context, AiContext, AiContextRequest};
pub use analyze::{analyze_records, AnalysisReport, DiagnosticIssue, LogStats, Severity};
pub use redact::Redactor;
