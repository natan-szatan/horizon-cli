use regex::Regex;
use std::sync::OnceLock;

fn re_authorization() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(authorization\s*:\s*(?:bearer|xbl3\.0)\s+)[^\s"']+"#).unwrap()
    })
}
fn re_bearer() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(bearer\s+|xbl3\.0\s+x=)[A-Za-z0-9=;/+._~-]+").unwrap())
}
fn re_key_value() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)((?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|session[_-]?token|minecraft[_-]?access[_-]?token|password|passwd|secret|xsts[_-]?token|user[_-]?hash)(?:\s*["']?\s*[:=]\s*["']?))([^"'\s,&}]+)"#).unwrap()
    })
}
fn re_jwt() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b").unwrap())
}
fn re_long_b64_token() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Long base64-ish tokens as issued by Microsoft/Xbox (heuristic, log-line only)
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9+/_-]{120,}={0,2}\b").unwrap())
}
fn re_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap())
}
fn re_home_unix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(/home/|/Users/)([^/\s:'"]+)"#).unwrap())
}
fn re_home_win() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)([A-Z]:\\Users\\)([^\\\s:'"]+)"#).unwrap())
}
fn re_uuid() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
            .unwrap()
    })
}
fn re_ipv4() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap()
    })
}
fn re_discord_webhook() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https://(?:discord|discordapp)\.com/api/webhooks/[^\s]+").unwrap())
}
fn re_url_userinfo() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@").unwrap())
}

/// Redacts secrets and personal data from log messages before they are shown
/// to external agents, exported or written to diagnostic reports.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    pub secrets: Vec<String>,
    /// Stronger mode for AI/external exports: UUIDs and public IPv4 addresses are
    /// replaced as well.
    pub ai_mode: bool,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ai() -> Self {
        Self {
            secrets: Vec::new(),
            ai_mode: true,
        }
    }

    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        let s = secret.into();
        if s.len() >= 6 {
            self.secrets.push(s);
        }
        self
    }

    pub fn add_secret(&mut self, secret: impl Into<String>) {
        let s = secret.into();
        if s.len() >= 6 {
            self.secrets.push(s);
        }
    }

    pub fn redact(&self, input: &str) -> String {
        let mut out = input.to_string();
        for secret in &self.secrets {
            if !secret.is_empty() {
                out = out.replace(secret, "<redacted>");
            }
        }
        out = re_authorization().replace_all(&out, "${1}<redacted>").into_owned();
        out = re_bearer().replace_all(&out, "${1}<redacted>").into_owned();
        out = re_key_value().replace_all(&out, "${1}<redacted>").into_owned();
        out = re_jwt().replace_all(&out, "<redacted-jwt>").into_owned();
        out = re_long_b64_token().replace_all(&out, "<redacted-token>").into_owned();
        out = re_discord_webhook().replace_all(&out, "<redacted-webhook>").into_owned();
        out = re_url_userinfo().replace_all(&out, "${1}<redacted>@").into_owned();
        out = re_email().replace_all(&out, "<email>").into_owned();
        out = re_home_unix().replace_all(&out, "${1}<user>").into_owned();
        out = re_home_win().replace_all(&out, "${1}<user>").into_owned();
        if self.ai_mode {
            out = re_uuid().replace_all(&out, "<uuid>").into_owned();
            out = re_ipv4()
                .replace_all(&out, |caps: &regex::Captures<'_>| {
                    let ip = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                    if ip.starts_with("127.") || ip == "0.0.0.0" {
                        ip.to_string()
                    } else {
                        "<ip>".to_string()
                    }
                })
                .into_owned();
        }
        out
    }

    pub fn redact_record(&self, record: &horizon_logging::LogRecord) -> horizon_logging::LogRecord {
        let mut r = record.clone();
        r.message = self.redact(&r.message);
        r
    }

    pub fn redact_records(&self, records: &[horizon_logging::LogRecord]) -> Vec<horizon_logging::LogRecord> {
        records.iter().map(|r| self.redact_record(r)).collect()
    }
}
