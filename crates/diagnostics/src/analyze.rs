use horizon_logging::{LogLevel, LogRecord};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticIssue {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub explanation: String,
    pub suggestion: String,
    pub evidence: Vec<String>,
    pub occurrences: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogStats {
    pub total_records: usize,
    pub trace: usize,
    pub debug: usize,
    pub info: usize,
    pub warn: usize,
    pub error: usize,
    pub game_stdout: usize,
    pub game_stderr: usize,
    pub launcher: usize,
    pub first_ts_millis: Option<i64>,
    pub last_ts_millis: Option<i64>,
    pub duration_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub stats: LogStats,
    pub issues: Vec<DiagnosticIssue>,
    pub summary: String,
    pub recommended_actions: Vec<String>,
    pub crash_detected: bool,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    pattern: &'static str,
    explanation: &'static str,
    suggestion: &'static str,
}

const RULES: &[Rule] = &[
    Rule {
        id: "java_version_mismatch",
        severity: Severity::Critical,
        title: "Nieobsługiwana wersja Javy",
        pattern: r"(?i)UnsupportedClassVersionError|class file version \d+\.\d+|requires Java \d+|Java [0-9]+ is required",
        explanation: "Gra lub mod wymaga innej wersji Javy niż ta, która uruchomiła proces.",
        suggestion: "Uruchom `horizon instance info <nazwa>` i upewnij się, że instancja używa wymaganej wersji Javy (np. 21 lub 25), albo usuń ręczne nadpisanie java_path.",
    },
    Rule {
        id: "out_of_memory",
        severity: Severity::Critical,
        title: "Brak pamięci (OutOfMemoryError)",
        pattern: r"java\.lang\.OutOfMemoryError|GC overhead limit exceeded|Direct buffer memory",
        explanation: "Proces Javy wyczerpał przydzielony heap lub pamięć natywną.",
        suggestion: "Zwiększ RAM instancji (`horizon instance set <nazwa> --ram <MB>`) lub zmniejsz liczbę modów / dystans renderowania.",
    },
    Rule {
        id: "missing_mod_dependency",
        severity: Severity::Error,
        title: "Brakująca lub niekompatybilna zależność moda",
        pattern: r"(?i)requires (mod|version|any version of)|Incompatible mods found|ModResolutionException|Missing or unsupported mandatory dependencies|depends on .* which is missing",
        explanation: "Fabric Loader odrzucił zestaw modów z powodu brakującej zależności lub niezgodnej wersji.",
        suggestion: "Uruchom `horizon mod deps <nazwa> --instance <instancja>` i doinstaluj brakujące mody (np. Fabric API) w zgodnych wersjach.",
    },
    Rule {
        id: "mixin_error",
        severity: Severity::Error,
        title: "Błąd Mixin (mod niekompatybilny)",
        pattern: r"(?i)Mixin apply failed|MixinTransformerError|InvalidInjectionException|Mixin config .* failed|Critical injection failure",
        explanation: "Mixin z moda nie mógł zostać zastosowany (zwykle niezgodna wersja moda z Minecraft/Fabric).",
        suggestion: "Sprawdź w logu nazwę moda i plik mixin, zaktualizuj lub usuń mod, który nie wspiera tej wersji Minecraft.",
    },
    Rule {
        id: "fabric_loader_error",
        severity: Severity::Error,
        title: "Błąd Fabric Loader",
        pattern: r#"(?i)Fabric Loader .*(error|failed|could not)|net\.fabricmc\.loader\.discovery|Uncaught exception in thread "main""#,
        explanation: "Fabric Loader napotkał błąd podczas uruchamiania lub ładowania modów.",
        suggestion: "Przejrzyj pierwszy wyjątek w logu; sprawdź czy Fabric Loader i mody wspierają wersję Minecraft instancji.",
    },
    Rule {
        id: "graphics_error",
        severity: Severity::Error,
        title: "Problem z grafiką / oknem GLFW",
        pattern: r"(?i)GLFW error|Failed to create window|Failed to create GLFW window|OpenGL.*(error|failed)|GLXBadFBConfig|EGL_BAD|Vulkan.*not supported|No OpenGL context",
        explanation: "Sterownik graficzny, Wayland/X11 lub sesja nie pozwoliła utworzyć kontekstu graficznego.",
        suggestion: "Sprawdź sterowniki GPU (NVIDIA/AMD/Intel), sesję Wayland/X11 oraz zmienne DISPLAY/WAYLAND_DISPLAY; spróbuj uruchomić z `--compat` lub innym backendem.",
    },
    Rule {
        id: "authentication_failed",
        severity: Severity::Error,
        title: "Błąd uwierzytelniania / sesji",
        pattern: r"(?i)Failed to login|Invalid credentials|AuthenticationException|Invalid session|401 Unauthorized|The authentication servers are down|User not authenticated",
        explanation: "Sesja Microsoft/Minecraft wygasła lub jest nieprawidłowa.",
        suggestion: "Wykonaj ponownie `horizon auth login` i `horizon auth refresh`.",
    },
    Rule {
        id: "network_error",
        severity: Severity::Warning,
        title: "Błąd sieciowy",
        pattern: r"(?i)UnknownHostException|ConnectException|SocketTimeoutException|Connection timed out|Failed to download|SSLHandshakeException|No route to host",
        explanation: "Nie udało się połączyć z serwerem lub pobrać zasobów.",
        suggestion: "Sprawdź połączenie sieciowe i ponów operację; pobieranie jest wznawialne.",
    },
    Rule {
        id: "corrupted_jar",
        severity: Severity::Error,
        title: "Uszkodzony plik JAR / ZIP",
        pattern: r"(?i)zip END header not found|invalid LOC header|invalid CEN header|ZipException|error in opening zip file",
        explanation: "Biblioteka, mod lub zasób ma uszkodzony plik.",
        suggestion: "Uruchom `horizon storage verify`, a następnie ponownie zainstaluj uszkodzony komponent lub mod.",
    },
    Rule {
        id: "missing_file",
        severity: Severity::Error,
        title: "Brakujący plik gry",
        pattern: r"(?i)FileNotFoundException|NoSuchFileException|Could not find or load main class|Unable to access jarfile",
        explanation: "Brakuje pliku wymaganego do uruchomienia gry (biblioteka, klient, asset lub konfiguracja).",
        suggestion: "Uruchom `horizon storage verify` i `horizon minecraft install` / `horizon fabric install` dla tej instancji.",
    },
    Rule {
        id: "mod_exception",
        severity: Severity::Error,
        title: "Wyjątek w kodzie moda",
        pattern: r"(?i)at net\.fabricmc|Caused by: .*Exception|java\.lang\.NoClassDefFoundError|java\.lang\.NoSuchMethodError",
        explanation: "Wystąpił wyjątek Java podczas działania gry; często oznacza niezgodność wersji moda lub biblioteki.",
        suggestion: "Odszukaj w logu pierwszy wyjątek i `Caused by:` – wskaże mod lub klasę odpowiedzialną za błąd.",
    },
];

fn compiled(pattern: &str) -> &'static Regex {
    // Compile once per rule pattern using a leaked Box; bounded by static RULES count.
    static CACHE: OnceLock<std::sync::Mutex<std::collections::HashMap<String, &'static Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(re) = guard.get(pattern) {
        return re;
    }
    let re: &'static Regex = Box::leak(Box::new(Regex::new(pattern).expect("valid built-in diagnostic regex")));
    guard.insert(pattern.to_string(), re);
    re
}

pub fn analyze_records(records: &[LogRecord]) -> AnalysisReport {
    let mut stats = LogStats {
        total_records: records.len(),
        ..Default::default()
    };
    for r in records {
        match r.level {
            LogLevel::Trace => stats.trace += 1,
            LogLevel::Debug => stats.debug += 1,
            LogLevel::Info => stats.info += 1,
            LogLevel::Warn => stats.warn += 1,
            LogLevel::Error => stats.error += 1,
        }
        match r.source {
            horizon_logging::RecordSource::GameStdout => stats.game_stdout += 1,
            horizon_logging::RecordSource::GameStderr => stats.game_stderr += 1,
            horizon_logging::RecordSource::Launcher
            | horizon_logging::RecordSource::Supervisor
            | horizon_logging::RecordSource::Event => stats.launcher += 1,
            _ => {}
        }
        stats.first_ts_millis = Some(
            stats
                .first_ts_millis
                .map(|v| v.min(r.ts_millis))
                .unwrap_or(r.ts_millis),
        );
        stats.last_ts_millis = Some(
            stats
                .last_ts_millis
                .map(|v| v.max(r.ts_millis))
                .unwrap_or(r.ts_millis),
        );
    }
    if let (Some(a), Some(b)) = (stats.first_ts_millis, stats.last_ts_millis) {
        stats.duration_secs = Some(((b - a).max(0) as f64) / 1000.0);
    }

    let mut issues: Vec<DiagnosticIssue> = Vec::new();
    for rule in RULES {
        let re = compiled(rule.pattern);
        let mut evidence = Vec::new();
        let mut count = 0usize;
        for r in records {
            if re.is_match(&r.message) {
                count += 1;
                if evidence.len() < 5 {
                    let mut line = r.message.lines().next().unwrap_or("").trim().to_string();
                    if line.chars().count() > 300 {
                        line = line.chars().take(300).collect::<String>() + "…";
                    }
                    evidence.push(format!("[{}] {}", r.source.as_str(), line));
                }
            }
        }
        if count > 0 {
            issues.push(DiagnosticIssue {
                id: rule.id.to_string(),
                severity: rule.severity,
                title: rule.title.to_string(),
                explanation: rule.explanation.to_string(),
                suggestion: rule.suggestion.to_string(),
                evidence,
                occurrences: count,
            });
        }
    }
    let crash_detected = records.iter().any(|r| {
        r.message.contains("---- Minecraft Crash Report ----")
            || r.message.contains("A detailed walkthrough of the error")
            || r.message.contains("Crash report saved")
            || r.message.starts_with("#@!@#")
    });
    if crash_detected
        && !issues
            .iter()
            .any(|i| i.severity >= Severity::Error)
    {
        issues.push(DiagnosticIssue {
            id: "crash_report_detected".into(),
            severity: Severity::Error,
            title: "Wykryto raport awarii Minecraft".into(),
            explanation: "Gra zakończyła się awarią i wygenerowała raport crash.".into(),
            suggestion: "Przejrzyj pierwszy wyjątek w logu oraz plik crash-reports/ w katalogu instancji.".into(),
            evidence: records
                .iter()
                .filter(|r| r.message.contains("Crash Report") || r.message.contains("Crash report"))
                .take(3)
                .map(|r| r.message.lines().next().unwrap_or("").chars().take(200).collect())
                .collect(),
            occurrences: 1,
        });
    }
    issues.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.occurrences.cmp(&a.occurrences)));

    let mut actions: Vec<String> = Vec::new();
    for i in &issues {
        if !actions.contains(&i.suggestion) {
            actions.push(i.suggestion.clone());
        }
    }
    let summary = if records.is_empty() {
        "Brak rekordów logu do analizy.".to_string()
    } else if issues.is_empty() {
        format!(
            "Nie wykryto znanych wzorców błędów w {} rekordach ({} błędów, {} ostrzeżeń).",
            stats.total_records, stats.error, stats.warn
        )
    } else {
        format!(
            "Wykryto {} problem(ów) w {} rekordach: {}. Błędy: {}, ostrzeżenia: {}.",
            issues.len(),
            stats.total_records,
            issues
                .iter()
                .take(4)
                .map(|i| format!("{} [{}]", i.title, i.severity.as_str()))
                .collect::<Vec<_>>()
                .join("; "),
            stats.error,
            stats.warn
        )
    };
    AnalysisReport {
        stats,
        issues,
        summary,
        recommended_actions: actions,
        crash_detected,
    }
}
