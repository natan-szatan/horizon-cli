use horizon_core::time::{format_unix, now_millis};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Trace => "TRACE",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "TRACE" | "FINEST" | "FINER" => LogLevel::Trace,
            "DEBUG" | "FINE" => LogLevel::Debug,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" | "SEVERE" | "FATAL" => LogLevel::Error,
            _ => LogLevel::Info,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordSource {
    Launcher,
    GameStdout,
    GameStderr,
    Game,
    Installer,
    Fabric,
    Diagnostic,
    Event,
    Auth,
    Supervisor,
}

impl RecordSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordSource::Launcher => "launcher",
            RecordSource::GameStdout => "game.stdout",
            RecordSource::GameStderr => "game.stderr",
            RecordSource::Game => "game",
            RecordSource::Installer => "installer",
            RecordSource::Fabric => "fabric",
            RecordSource::Diagnostic => "diagnostic",
            RecordSource::Event => "event",
            RecordSource::Auth => "auth",
            RecordSource::Supervisor => "supervisor",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "launcher" => RecordSource::Launcher,
            "game.stdout" => RecordSource::GameStdout,
            "game.stderr" => RecordSource::GameStderr,
            "game" => RecordSource::Game,
            "installer" => RecordSource::Installer,
            "fabric" => RecordSource::Fabric,
            "diagnostic" => RecordSource::Diagnostic,
            "event" => RecordSource::Event,
            "auth" => RecordSource::Auth,
            _ => RecordSource::Supervisor,
        }
    }
}

impl fmt::Display for RecordSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogRecord {
    pub ts_millis: i64,
    pub level: LogLevel,
    pub source: RecordSource,
    pub message: String,
    /// Monotonic sequence number within a session (assigned by the writer).
    #[serde(default)]
    pub seq: u64,
}

impl LogRecord {
    pub fn new(level: LogLevel, source: RecordSource, message: impl Into<String>) -> Self {
        Self {
            ts_millis: now_millis() as i64,
            level,
            source,
            message: message.into(),
            seq: 0,
        }
    }
    pub fn info(source: RecordSource, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Info, source, message)
    }
    pub fn warn(source: RecordSource, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Warn, source, message)
    }
    pub fn error(source: RecordSource, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Error, source, message)
    }
    pub fn debug(source: RecordSource, message: impl Into<String>) -> Self {
        Self::new(LogLevel::Debug, source, message)
    }

    pub fn timestamp_secs(&self) -> i64 {
        self.ts_millis.div_euclid(1000)
    }

    pub fn format_text_line(&self) -> String {
        let secs = self.timestamp_secs();
        let millis = self.ts_millis.rem_euclid(1000);
        let ts = format_unix(secs).replace('Z', &format!(".{millis:03}Z"));
        format!("[{ts}] [{:<5}] [{:<12}] {}", self.level.as_str(), self.source.as_str(), self.message)
    }
}
