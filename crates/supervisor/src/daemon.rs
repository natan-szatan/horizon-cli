use crate::process::{own_starttime, proc_starttime, send_signal_verified};
use horizon_core::config::HorizonPaths;
use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::time::now_unix;
use horizon_core::ComponentKind;
use horizon_crypto::keystore::StoreCrypto;
use horizon_diagnostics::Redactor;
use horizon_filesystem::ActiveMount;
use horizon_instances::install::prepare_launch_plan;
use horizon_instances::InstanceManager;
use horizon_ipc::{parse_message, read_limited_line, write_message, ProcessStatus, Request, Response};
use horizon_logging::{decode_session, HlogConfig, HlogKey, HlogWriter, LogLevel, LogRecord, RecordSource};
use horizon_minecraft::launch::AuthSession;
use horizon_registry::{SessionRecord, StoreRecord};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisorSpec {
    pub session_id: String,
    pub instance: String,
    pub vfs_mode: String,
    /// Auth session for the game process. The spec file is created with mode
    /// 0600 in the private runtime directory and deleted immediately on read.
    pub auth: AuthSession,
    pub created_at: i64,
    /// Optional quick-play singleplayer world folder (CLI `--quick-play-singleplayer`).
    #[serde(default)]
    pub quick_play_singleplayer: Option<String>,
    /// Optional forced window resolution (CLI `--resolution WxH`).
    #[serde(default)]
    pub resolution: Option<(u32, u32)>,
}

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_term_signal(_sig: libc::c_int) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

extern "C" fn ignore_signal(_sig: libc::c_int) {}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_term_signal as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_term_signal as libc::sighandler_t);
        // Terminal hangup must never terminate the supervisor or its child.
        libc::signal(libc::SIGHUP, ignore_signal as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, ignore_signal as libc::sighandler_t);
    }
}

/// HLOG key material used by the supervisor for a logs store. Encrypted logs
/// stores use the store key directly; plaintext logs stores get a dedicated
/// keystore key (`hlog:<store-id>`), so every HLOG file always has a random
/// data key wrapped by a keystore key.
pub fn hlog_key_for_store(im: &mut InstanceManager, logs_store: &StoreRecord) -> Result<HlogKey> {
    if let Some(crypto) = im.storage.store_crypto(&im.keystore, logs_store)? {
        return Ok(HlogKey::Store(crypto));
    }
    let purpose = format!("hlog:{}", logs_store.id.as_str());
    let (key_id, key) = im.keystore.ensure_active_key(&purpose)?;
    Ok(HlogKey::Store(StoreCrypto { key_id, key }))
}

struct Shared {
    status: Mutex<ProcessStatus>,
    writer: Mutex<HlogWriter>,
    log_tx: tokio::sync::broadcast::Sender<String>,
    stop_flag: AtomicBool,
    force_flag: AtomicBool,
    child_pid: AtomicI32,
    child_starttime: AtomicU64,
    game_exited: AtomicBool,
    exit_code: Mutex<Option<i32>>,
    rpc_shutdown: AtomicBool,
    hlog_dir: std::path::PathBuf,
    hlog_key: HlogKey,
    hlog_path: Mutex<Option<String>>,
    session_id: String,
}

impl Shared {
    fn log(&self, level: LogLevel, source: RecordSource, message: impl Into<String>) {
        let record = LogRecord::new(level, source, message);
        let line = record.format_text_line();
        if let Ok(mut writer) = self.writer.lock() {
            let _ = writer.log(record.clone());
            let _ = writer.flush_block();
        }
        let _ = self.log_tx.send(line);
    }

    fn log_redacted(&self, level: LogLevel, source: RecordSource, redactor: &Redactor, message: &str) {
        self.log(level, source, redactor.redact(message));
    }

    fn status_snapshot(&self) -> ProcessStatus {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn update_session(&self, im: &InstanceManager, mut rec: SessionRecord) -> Result<()> {
        let status = self.status_snapshot();
        rec.state = status.state.clone();
        rec.pid = status.pid.map(|p| p as i64);
        rec.start_time = status.pid_starttime.map(|t| t as i64);
        rec.socket_path = Some(im.paths.session_socket(&self.session_id).to_string_lossy().to_string());
        if status.exit_code.is_some() {
            rec.exit_code = status.exit_code.map(|c| c as i64);
        }
        rec.ended_at = status.ended_at;
        rec.mode = status.mode.clone();
        rec.mount_path = status.game_dir.clone();
        im.registry.upsert_session(&rec)
    }
}

fn current_session_record(im: &InstanceManager, session_id: &str, instance_id: &str) -> SessionRecord {
    SessionRecord {
        id: horizon_core::ids::SessionId(session_id.to_string()),
        instance_id: horizon_core::ids::InstanceId(instance_id.to_string()),
        pid: None,
        start_time: None,
        socket_path: Some(im.paths.session_socket(session_id).to_string_lossy().to_string()),
        hlog_path: None,
        mount_path: None,
        mode: None,
        state: "starting".into(),
        started_at: now_unix(),
        ended_at: None,
        exit_code: None,
        supervisor_pid: Some(std::process::id() as i64),
        supervisor_starttime: own_starttime().map(|t| t as i64),
    }
}

fn handle_connection(mut stream: UnixStream, shared: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    let line = match read_limited_line(&mut reader, 64 * 1024) {
        Ok(Some(l)) => l,
        _ => return,
    };
    let request: Request = match parse_message(&line) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_message(&mut stream, &Response::Error { message: e.to_string() });
            return;
        }
    };
    match request {
        Request::Ping => {
            let _ = write_message(&mut stream, &Response::Pong { pid: std::process::id() });
        }
        Request::Status => {
            let _ = write_message(&mut stream, &Response::Status(shared.status_snapshot()));
        }
        Request::Stop { force } => {
            shared.stop_flag.store(true, Ordering::SeqCst);
            if force {
                shared.force_flag.store(true, Ordering::SeqCst);
            }
            let pid = shared.child_pid.load(Ordering::SeqCst);
            let start = shared.child_starttime.load(Ordering::SeqCst);
            if force && pid > 0 && start > 0 {
                send_signal_verified(pid as u32, start, libc::SIGKILL);
            }
            let msg = if force {
                "force stop requested (SIGKILL)"
            } else {
                "stop requested (SIGTERM, SIGKILL after 10s)"
            };
            let _ = write_message(&mut stream, &Response::Stopping { message: msg.into() });
        }
        Request::SubscribeLogs { from_start } => {
            let _ = stream.set_read_timeout(None);
            let mut rx = shared.log_tx.subscribe();
            if from_start {
                if let Ok(results) = decode_session(&shared.hlog_dir, &shared.session_id, &shared.hlog_key) {
                    for res in results {
                        for rec in res.records {
                            let line = rec.format_text_line();
                            if write_message(&mut stream, &Response::LogLine { line }).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            loop {
                match rx.try_recv() {
                    Ok(line) => {
                        if write_message(&mut stream, &Response::LogLine { line }).is_err() {
                            return;
                        }
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                        if shared.game_exited.load(Ordering::SeqCst) && rx.is_empty() {
                            let _ = write_message(
                                &mut stream,
                                &Response::LogEnd {
                                    reason: "session finished".into(),
                                },
                            );
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                        let _ = write_message(
                            &mut stream,
                            &Response::LogEnd {
                                reason: "supervisor shutting down".into(),
                            },
                        );
                        return;
                    }
                }
                if shared.rpc_shutdown.load(Ordering::SeqCst) {
                    let _ = write_message(
                        &mut stream,
                        &Response::LogEnd {
                            reason: "session finished".into(),
                        },
                    );
                    return;
                }
            }
        }
    }
}

fn reader_thread<R: Read + Send + 'static>(
    reader: R,
    source: RecordSource,
    level: LogLevel,
    shared: Arc<Shared>,
    redactor: Redactor,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf_reader = BufReader::new(reader);
        let mut line = Vec::new();
        loop {
            line.clear();
            match buf_reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {
                    while line.last() == Some(&b'\n') || line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    let text = String::from_utf8_lossy(&line);
                    // Split very long lines into chunks so one line cannot blow the block buffer.
                    let mut start = 0usize;
                    let bytes = text.as_bytes();
                    while start < bytes.len() || (start == 0 && bytes.is_empty()) {
                        let mut end = (start + 32 * 1024).min(bytes.len());
                        while end > start && end < bytes.len() && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
                            end -= 1;
                        }
                        if end == start {
                            end = (start + 32 * 1024).min(bytes.len());
                        }
                        let chunk = &text[start..end];
                        let redacted = redactor.redact(chunk);
                        let rec = LogRecord::new(level, source, redacted.clone());
                        let formatted = rec.format_text_line();
                        if let Ok(mut writer) = shared.writer.lock() {
                            let _ = writer.log(rec);
                        }
                        let _ = shared.log_tx.send(formatted);
                        if end >= bytes.len() {
                            break;
                        }
                        start = end;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

enum MountNamespace {
    Active,
    Unavailable(String),
}

/// Put the supervisor (and with it the FUSE daemon and the game process) into a
/// private unprivileged user + mount namespace so the unified VFS mount is
/// visible ONLY to the game and never in the host/user mount namespace. The
/// physical stores remain ordinary shared files/directories, so all data stays
/// scattered across the configured roots while no single merged directory
/// exists in the user's filesystem during gameplay.
///
/// Falls back to the host mount namespace (reported as a warning in HLOG) when
/// unprivileged user namespaces are not available.
fn enter_private_mount_namespace() -> Result<MountNamespace> {
    if std::env::var_os("HORIZON_SHARED_MOUNT_NS").is_some() {
        return Ok(MountNamespace::Unavailable("disabled by HORIZON_SHARED_MOUNT_NS".into()));
    }
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Ok(MountNamespace::Unavailable(format!(
            "unshare(CLONE_NEWUSER|CLONE_NEWNS): {}",
            std::io::Error::last_os_error()
        )));
    }
    // We are now in the new user namespace: failures from here on are fatal
    // (the process no longer has its original uid mapping).
    let _ = fs::write("/proc/self/setgroups", "deny");
    fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))
        .map_err(|e| HorizonError::Other(format!("private mount namespace: uid_map failed: {e}")))?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))
        .map_err(|e| HorizonError::Other(format!("private mount namespace: gid_map failed: {e}")))?;
    // Make mount propagation private so the upcoming FUSE mount cannot leak into
    // the parent (host) mount namespace.
    let root = std::ffi::CString::new("/").expect("cstring");
    let none = std::ptr::null::<libc::c_char>();
    let no_data = std::ptr::null::<libc::c_void>();
    if unsafe {
        libc::mount(
            none,
            root.as_ptr(),
            none,
            libc::MS_REC | libc::MS_PRIVATE,
            no_data,
        )
    } != 0
    {
        return Err(HorizonError::Other(format!(
            "private mount namespace: mount(MS_PRIVATE) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(MountNamespace::Active)
}

/// `xdg-open` shim placed first in the game process PATH (FUSE sessions).
/// The game runs inside a private mount namespace where <game_dir> is the
/// merged VFS view. When Minecraft (or a mod) asks the desktop to open a folder
/// (e.g. "Open Resource Pack Folder"), the request must neither reveal the
/// merged view nor start a file manager inside the private namespace:
/// arguments under <game_dir> are translated to their physical backing store
/// and the real opener is launched through the user's systemd manager, which
/// runs in the host mount namespace. URLs and other arguments pass through
/// unchanged.
const XDG_OPEN_SHIM: &str = r#"#!/usr/bin/env bash
set -u
game_dir="${HORIZON_GAME_DIR:-}"
translate() {
  local p="$1" rel top rest base
  if [ -n "$game_dir" ] && [ "$p" = "$game_dir" ]; then
    if [ -n "${HORIZON_STORE_METADATA:-}" ]; then printf '%s/root' "$HORIZON_STORE_METADATA"; else printf '%s' "$p"; fi
    return
  fi
  case "$p" in
    "$game_dir"/*) ;;
    *) printf '%s' "$p"; return ;;
  esac
  rel="${p#"$game_dir"/}"
  top="${rel%%/*}"
  rest="${rel#"$top"}"
  rest="${rest#/}"
  case "$top" in
    mods) base="${HORIZON_STORE_MODS:-}" ;;
    config) base="${HORIZON_STORE_CONFIG:-}" ;;
    resourcepacks) base="${HORIZON_STORE_RESOURCEPACKS:-}" ;;
    shaderpacks) base="${HORIZON_STORE_SHADERS:-}" ;;
    saves) base="${HORIZON_STORE_WORLDS:-}" ;;
    libraries) base="${HORIZON_STORE_LIBRARIES:-}" ;;
    assets) base="${HORIZON_STORE_ASSETS:-}" ;;
    fabric) base="${HORIZON_STORE_FABRIC:-}" ;;
    logs) base="${HORIZON_STORE_LOGS:-}" ;;
    backups) base="${HORIZON_STORE_BACKUPS:-}" ;;
    *)
      base="${HORIZON_STORE_METADATA:-}"
      if [ -n "$base" ]; then base="$base/root"; fi
      ;;
  esac
  if [ -z "$base" ]; then printf '%s' "$p"; return; fi
  if [ -n "$rest" ]; then printf '%s/%s' "$base" "$rest"; else printf '%s' "$base"; fi
}
args=()
for a in "$@"; do
  args+=("$(translate "$a")")
done
real="${HORIZON_REAL_XDG_OPEN:-/usr/bin/xdg-open}"
if [ -n "${XDG_RUNTIME_DIR:-}" ] && command -v systemd-run >/dev/null 2>&1; then
  unit="horizon-open-$$-$RANDOM"
  srun=(systemd-run --user --quiet --collect --unit="$unit")
  for v in DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS; do
    if [ -n "${!v:-}" ]; then srun+=("--setenv=$v=${!v}"); fi
  done
  if "${srun[@]}" -- "$real" "${args[@]}" >/dev/null 2>&1; then
    exit 0
  fi
fi
exec "$real" "${args[@]}"
"#;

fn install_xdg_open_shim(paths: &HorizonPaths) -> Result<std::path::PathBuf> {
    let dir = paths.vfs_dir().join("open-shim");
    fsutil::ensure_private_dir(&dir)?;
    let script = dir.join("xdg-open");
    fs::write(&script, XDG_OPEN_SHIM).map_err(|e| HorizonError::io(&script, e))?;
    let _ = fs::set_permissions(&script, fs::Permissions::from_mode(0o755));
    Ok(dir)
}

fn resolve_real_xdg_open(shim_dir: &Path) -> String {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir == shim_dir {
                continue;
            }
            let cand = dir.join("xdg-open");
            if cand.is_file() {
                return cand.to_string_lossy().to_string();
            }
        }
    }
    "/usr/bin/xdg-open".into()
}

/// Entry point of the detached supervisor process (`horizon _supervise <spec>`).
pub fn run_supervisor(spec_path: &Path) -> Result<()> {
    install_signal_handlers();
    let spec_data = fs::read(spec_path).map_err(|e| HorizonError::io(spec_path, e))?;
    // Delete the spec file immediately: it contains the session access token.
    let _ = fs::remove_file(spec_path);
    let spec: SupervisorSpec = serde_json::from_slice(&spec_data)
        .map_err(|e| HorizonError::InvalidInput(format!("invalid supervisor spec: {e}")))?;
    // FUSE sessions mount the virtual game directory inside a private mount
    // namespace (see enter_private_mount_namespace). Compatibility mode uses
    // plain staging directories in the runtime dir and keeps the normal namespace.
    let mount_ns = if spec.vfs_mode == "compat" {
        MountNamespace::Unavailable("compat mode (staging workspace on the shared filesystem)".into())
    } else {
        enter_private_mount_namespace()?
    };

    let paths = HorizonPaths::discover()?;
    paths.ensure_runtime()?;
    let config = horizon_core::config::HorizonConfig::load(&paths)?;
    let mut im = InstanceManager::open(paths.clone(), config.clone())?;
    let instance_rec = im.get(&spec.instance)?;
    let logs_store = im.store(&spec.instance, ComponentKind::Logs)?;
    let hlog_dir = logs_store.path.join("hlog");
    let hlog_key = hlog_key_for_store(&mut im, &logs_store)?;
    let hlog_config = HlogConfig {
        max_part_bytes: config.logging.max_part_bytes.max(64 * 1024),
        max_parts: config.logging.max_parts.max(1),
        zstd_level: 3,
    };
    let writer = HlogWriter::create(
        &hlog_dir,
        &spec.session_id,
        instance_rec.id.as_str(),
        hlog_key.clone(),
        hlog_config,
    )?;
    let initial_hlog_path = writer.active_path().map(|p| p.to_string_lossy().to_string());
    let (log_tx, _) = tokio::sync::broadcast::channel::<String>(2048);
    let shared = Arc::new(Shared {
        status: Mutex::new(ProcessStatus {
            session_id: spec.session_id.clone(),
            instance_id: instance_rec.id.to_string(),
            instance: spec.instance.clone(),
            state: "starting".into(),
            supervisor_pid: Some(std::process::id()),
            supervisor_starttime: own_starttime(),
            started_at: now_unix(),
            hlog_path: initial_hlog_path.clone(),
            ..Default::default()
        }),
        writer: Mutex::new(writer),
        log_tx,
        stop_flag: AtomicBool::new(false),
        force_flag: AtomicBool::new(false),
        child_pid: AtomicI32::new(0),
        child_starttime: AtomicU64::new(0),
        game_exited: AtomicBool::new(false),
        exit_code: Mutex::new(None),
        rpc_shutdown: AtomicBool::new(false),
        hlog_dir: hlog_dir.clone(),
        hlog_key,
        hlog_path: Mutex::new(initial_hlog_path.clone()),
        session_id: spec.session_id.clone(),
    });
    let redactor = Redactor::new().with_secret(spec.auth.access_token.clone());
    let session_rec = current_session_record(&im, &spec.session_id, instance_rec.id.as_str());
    let mut rec = session_rec.clone();
    rec.hlog_path = initial_hlog_path.clone();
    shared.update_session(&im, rec.clone())?;
    shared.log(
        LogLevel::Info,
        RecordSource::Supervisor,
        format!(
            "supervisor started pid={} session={} instance={}",
            std::process::id(),
            spec.session_id,
            spec.instance
        ),
    );
    match &mount_ns {
        MountNamespace::Active => shared.log(
            LogLevel::Info,
            RecordSource::Supervisor,
            "private mount namespace: active (unified VFS mount hidden from the host mount namespace)",
        ),
        MountNamespace::Unavailable(reason) => shared.log(
            LogLevel::Warn,
            RecordSource::Supervisor,
            format!(
                "private mount namespace unavailable ({reason}); the unified VFS mount stays visible in the host mount namespace"
            ),
        ),
    }

    // Helper for failure paths.
    let fail = |shared: &Arc<Shared>, im: &InstanceManager, rec: &SessionRecord, msg: String, mount: Option<ActiveMount>| -> Result<()> {
        shared.log(LogLevel::Error, RecordSource::Supervisor, msg);
        // Flush HLOG before finishing the mount: finish refreshes store manifests
        // (including the logs store manifest which hashes the HLOG files).
        if let Ok(mut w) = shared.writer.lock() {
            let _ = w.flush();
        }
        if let Some(m) = mount {
            let _ = m.finish(&im.paths, &im.storage, &im.registry);
        }
        {
            let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
            st.state = "failed".into();
            st.exit_code = Some(1);
            st.ended_at = Some(now_unix());
        }
        shared.game_exited.store(true, Ordering::SeqCst);
        let _ = shared.update_session(im, rec.clone());
        std::thread::sleep(Duration::from_millis(250));
        Ok(())
    };

    // ---- Mount VFS ----
    shared.log(
        LogLevel::Info,
        RecordSource::Supervisor,
        format!("mounting virtual filesystem (mode={})", spec.vfs_mode),
    );
    let mount = match horizon_filesystem::mount_instance(
        &im.paths,
        &im.registry,
        &im.keystore,
        &spec.instance,
        &spec.session_id,
        &spec.vfs_mode,
    ) {
        Ok(m) => m,
        Err(e) => return fail(&shared, &im, &rec, format!("VFS mount failed: {e}"), None),
    };
    let game_dir = mount.game_dir().to_path_buf();
    let mode = mount.mode().to_string();
    let warnings: Vec<String> = mount.warnings().to_vec();
    shared.log(
        LogLevel::Info,
        RecordSource::Supervisor,
        format!("VFS ready: mode={mode} game_dir={}", game_dir.display()),
    );
    for w in &warnings {
        shared.log(LogLevel::Warn, RecordSource::Supervisor, format!("VFS warning: {w}"));
    }
    {
        let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
        st.mode = Some(mode.clone());
        st.game_dir = Some(game_dir.to_string_lossy().to_string());
        st.warnings = warnings.clone();
        st.state = "preparing".into();
    }
    rec.mode = Some(mode.clone());
    rec.mount_path = Some(game_dir.to_string_lossy().to_string());
    rec.hlog_path = initial_hlog_path.clone();
    let _ = shared.update_session(&im, rec.clone());

    // ---- Prepare launch plan & command ----
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| HorizonError::Process(format!("runtime init failed: {e}")))?;
    let plan = match rt.block_on(prepare_launch_plan(&mut im, &spec.instance)) {
        Ok(p) => p,
        Err(e) => {
            return fail(
                &shared,
                &im,
                &rec,
                format!("launch preparation failed: {e}"),
                Some(mount),
            )
        }
    };
    for note in &plan.notes {
        shared.log(LogLevel::Warn, RecordSource::Launcher, note.clone());
    }
    let launch_options = horizon_minecraft::launch::LaunchOptions {
        quick_play_singleplayer: spec.quick_play_singleplayer.clone(),
        resolution: spec.resolution,
    };
    let cmd = match plan.build_command_with_options(&game_dir, &spec.auth, &launch_options) {
        Ok(c) => c,
        Err(e) => {
            return fail(
                &shared,
                &im,
                &rec,
                format!("failed to build launch command: {e}"),
                Some(mount),
            )
        }
    };
    shared.log(
        LogLevel::Info,
        RecordSource::Launcher,
        format!(
            "java: {} ({})",
            plan.java_bin.display(),
            plan.java_version
        ),
    );
    shared.log(
        LogLevel::Info,
        RecordSource::Launcher,
        format!("launch command: {}", cmd.redacted_string()),
    );

    // ---- Start Unix socket IPC server before the game so early attach works ----
    let socket_path = im.paths.session_socket(&spec.session_id);
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        fsutil::ensure_private_dir(parent)?;
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|e| HorizonError::io(&socket_path, e))?;
    let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
    listener
        .set_nonblocking(true)
        .map_err(|e| HorizonError::io(&socket_path, e))?;
    {
        let shared = shared.clone();
        std::thread::spawn(move || {
            while !shared.rpc_shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let s = shared.clone();
                        std::thread::spawn(move || handle_connection(stream, s));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // ---- Spawn the game process ----
    // FUSE + private mount namespace: inject the xdg-open shim so folder/URL
    // open requests from the game never expose the merged VFS view.
    let shim = if matches!(mount_ns, MountNamespace::Active) {
        let shim_dir = install_xdg_open_shim(&im.paths)?;
        let real = resolve_real_xdg_open(&shim_dir);
        let mut env: Vec<(String, String)> = vec![
            ("HORIZON_GAME_DIR".to_string(), game_dir.to_string_lossy().to_string()),
            ("HORIZON_REAL_XDG_OPEN".to_string(), real),
        ];
        for store in im.stores(&spec.instance)? {
            env.push((
                format!("HORIZON_STORE_{}", store.kind.as_str().to_ascii_uppercase()),
                store.path.to_string_lossy().to_string(),
            ));
        }
        Some((shim_dir, env))
    } else {
        None
    };
    let mut command = Command::new(&cmd.program);
    command
        .args(&cmd.args)
        .current_dir(&game_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in &cmd.environment {
        command.env(k, v);
    }
    if let Some((shim_dir, env)) = &shim {
        for (k, v) in env {
            command.env(k, v);
        }
        if let Some(prev) = std::env::var_os("PATH") {
            let mut entries = vec![shim_dir.clone()];
            entries.extend(std::env::split_paths(&prev));
            if let Ok(joined) = std::env::join_paths(entries) {
                command.env("PATH", joined);
            }
        }
    }
    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            return fail(
                &shared,
                &im,
                &rec,
                format!("failed to start {}: {e}", cmd.program.display()),
                Some(mount),
            )
        }
    };
    let pid = child.id();
    let starttime = proc_starttime(pid).unwrap_or(0);
    shared.child_pid.store(pid as i32, Ordering::SeqCst);
    shared.child_starttime.store(starttime, Ordering::SeqCst);
    {
        let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
        st.pid = Some(pid);
        st.pid_starttime = Some(starttime);
        st.state = "running".into();
        st.exit_code = None;
    }
    rec.pid = Some(pid as i64);
    rec.start_time = Some(starttime as i64);
    rec.hlog_path = initial_hlog_path.clone();
    let _ = shared.update_session(&im, rec.clone());
    let _ = im.mark_launched(&spec.instance);
    shared.log(
        LogLevel::Info,
        RecordSource::Supervisor,
        format!("game process started pid={pid} starttime={starttime}"),
    );

    // ---- Pipe stdout / stderr into HLOG ----
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut reader_handles = Vec::new();
    if let Some(out) = stdout {
        reader_handles.push(reader_thread(
            out,
            RecordSource::GameStdout,
            LogLevel::Info,
            shared.clone(),
            redactor.clone(),
        ));
    }
    if let Some(err) = stderr {
        reader_handles.push(reader_thread(
            err,
            RecordSource::GameStderr,
            LogLevel::Warn,
            shared.clone(),
            redactor.clone(),
        ));
    }

    // Periodic HLOG block flusher: keeps log lines available to `attach --from-start`
    // and crash analysis within ~120ms without blocking the game pipes.
    let flusher = {
        let shared = shared.clone();
        std::thread::spawn(move || {
            while !shared.rpc_shutdown.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(120));
                if let Ok(mut w) = shared.writer.lock() {
                    let _ = w.flush_block();
                }
            }
        })
    };

    // ---- Supervision loop ----
    let mut term_sent = false;
    let mut term_time = Instant::now();
    let mut kill_sent = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(e) => {
                shared.log(
                    LogLevel::Error,
                    RecordSource::Supervisor,
                    format!("waitpid failed: {e}"),
                );
                break None;
            }
        }
        let want_stop = shared.stop_flag.load(Ordering::SeqCst) || SIGNAL_STOP.load(Ordering::SeqCst);
        if want_stop && !term_sent {
            term_sent = true;
            term_time = Instant::now();
            let sent = send_signal_verified(pid, starttime, libc::SIGTERM);
            shared.log(
                LogLevel::Info,
                RecordSource::Supervisor,
                format!("stop requested: SIGTERM sent={sent} pid={pid}"),
            );
            {
                let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
                st.state = "stopping".into();
            }
            let mut stopping = rec.clone();
            stopping.state = "stopping".into();
            let _ = shared.update_session(&im, stopping);
        }
        let force = shared.force_flag.load(Ordering::SeqCst)
            || (term_sent && term_time.elapsed() > Duration::from_secs(10));
        if force && !kill_sent {
            kill_sent = true;
            let sent = send_signal_verified(pid, starttime, libc::SIGKILL);
            shared.log(
                LogLevel::Warn,
                RecordSource::Supervisor,
                format!("force stop: SIGKILL sent={sent} pid={pid}"),
            );
        }
        std::thread::sleep(Duration::from_millis(40));
    };
    let exit_code = exit_status.as_ref().and_then(|s| s.code());
    for h in reader_handles {
        let _ = h.join();
    }
    shared.log(
        LogLevel::Info,
        RecordSource::Supervisor,
        format!(
            "game process exited code={} success={}",
            exit_code.map(|c| c.to_string()).unwrap_or_else(|| "signal".into()),
            exit_status.as_ref().map(|s| s.success()).unwrap_or(false)
        ),
    );

    // ---- Finish VFS (sync compat workspace / unmount FUSE / refresh manifests) ----
    let finish_notes = match mount.finish(&im.paths, &im.storage, &im.registry) {
        Ok(notes) => notes,
        Err(e) => vec![format!("VFS finish failed: {e}")],
    };
    for note in &finish_notes {
        shared.log(LogLevel::Info, RecordSource::Supervisor, format!("VFS finish: {note}"));
    }

    // ---- Finalize session record ----
    let ended = now_unix();
    {
        let mut st = shared.status.lock().unwrap_or_else(|e| e.into_inner());
        st.state = "exited".into();
        st.exit_code = exit_code.or(Some(if exit_status.is_some() { 0 } else { 1 }));
        st.ended_at = Some(ended);
    }
    *shared.exit_code.lock().unwrap_or_else(|e| e.into_inner()) = exit_code;
    rec.state = "exited".into();
    rec.exit_code = exit_code.map(|c| c as i64);
    rec.ended_at = Some(ended);
    rec.hlog_path = shared.hlog_path.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let _ = im.registry.upsert_session(&rec);
    shared.game_exited.store(true, Ordering::SeqCst);
    if let Ok(mut w) = shared.writer.lock() {
        let _ = w.flush();
    }
    // The logs store manifest must hash the final, fully flushed HLOG files.
    // (mount.finish refreshed manifests before the last supervisor log records.)
    let _ = horizon_filesystem::refresh_instance_manifests(&im.storage, &im.registry, &spec.instance);
    // Allow log subscribers to drain and receive the final LogEnd.
    std::thread::sleep(Duration::from_millis(350));
    shared.rpc_shutdown.store(true, Ordering::SeqCst);
    let _ = flusher.join();
    let _ = fs::remove_file(&socket_path);
    Ok(())
}
