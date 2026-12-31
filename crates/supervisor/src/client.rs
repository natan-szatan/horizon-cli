use crate::process::{proc_cmdline, proc_starttime, send_signal_verified, verify_process};
pub use crate::daemon::SupervisorSpec;
use horizon_core::config::HorizonPaths;
use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::ids::SessionId;
use horizon_core::time::now_unix;
use horizon_filesystem::recover_stale_mount;
use horizon_instances::InstanceManager;
use horizon_ipc::{send_request, socket_alive, ProcessStatus, Request, Response};
use horizon_registry::SessionRecord;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub session_id: String,
    pub instance: String,
    pub instance_id: String,
    pub state: String,
    pub raw_state: String,
    pub pid: Option<u32>,
    pub pid_starttime: Option<u64>,
    pub supervisor_pid: Option<u32>,
    pub supervisor_alive: bool,
    pub game_alive: bool,
    pub orphaned: bool,
    pub socket_alive: bool,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub mode: Option<String>,
    pub game_dir: Option<String>,
    pub hlog_path: Option<String>,
    pub cmdline: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopResult {
    pub session_id: String,
    pub instance: String,
    pub forced: bool,
    pub was_orphaned: bool,
    pub already_exited: bool,
    pub message: String,
}

fn active_state(state: &str) -> bool {
    matches!(state, "starting" | "preparing" | "running" | "stopping" | "orphaned")
}

/// Spawn `horizon _supervise <spec>` detached in a new session (setsid) with
/// stdio attached to /dev/null. The spec file is mode 0600 and deleted by the
/// supervisor as soon as it is read.
pub fn spawn_supervisor(exe: &Path, spec: &SupervisorSpec, paths: &HorizonPaths) -> Result<u32> {
    paths.ensure_runtime()?;
    let sessions_dir = paths.sessions_dir();
    fsutil::ensure_private_dir(&sessions_dir)?;
    let spec_path = sessions_dir.join(format!("{}.spec.json", spec.session_id));
    let data = serde_json::to_vec(spec)?;
    fsutil::write_private_file(&spec_path, &data)?;
    let mut cmd = Command::new(exe);
    cmd.arg("_supervise")
        .arg(&spec_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            // New session: no controlling terminal, SIGHUP from closing the
            // terminal can never reach the supervisor or the game.
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    match cmd.spawn() {
        Ok(child) => Ok(child.id()),
        Err(e) => {
            let _ = fs::remove_file(&spec_path);
            Err(HorizonError::Process(format!(
                "failed to start detached supervisor: {e}"
            )))
        }
    }
}

pub fn session_record_to_status(rec: &SessionRecord, instance_name: &str) -> ProcessStatus {
    ProcessStatus {
        session_id: rec.id.to_string(),
        instance_id: rec.instance_id.to_string(),
        instance: instance_name.to_string(),
        state: rec.state.clone(),
        pid: rec.pid.map(|p| p as u32),
        pid_starttime: rec.start_time.map(|t| t as u64),
        supervisor_pid: rec.supervisor_pid.map(|p| p as u32),
        supervisor_starttime: rec.supervisor_starttime.map(|t| t as u64),
        exit_code: rec.exit_code.map(|c| c as i32),
        started_at: rec.started_at,
        ended_at: rec.ended_at,
        mode: rec.mode.clone(),
        game_dir: rec.mount_path.clone(),
        hlog_path: rec.hlog_path.clone(),
        warnings: Vec::new(),
    }
}

/// Poll the registry until the supervisor reaches "running", "failed" or "exited".
pub fn wait_for_session_state(
    im: &InstanceManager,
    session_id: &str,
    timeout: Duration,
) -> Result<ProcessStatus> {
    let start = Instant::now();
    loop {
        if let Some(rec) = im.registry.get_session(&SessionId(session_id.to_string()))? {
            let name = im
                .registry
                .get_instance(&rec.instance_id)?
                .map(|i| i.name)
                .unwrap_or_default();
            let status = session_record_to_status(&rec, &name);
            if matches!(status.state.as_str(), "running" | "failed" | "exited") {
                return Ok(status);
            }
            if start.elapsed() > timeout {
                return Err(HorizonError::Process(format!(
                    "timed out waiting for session {session_id} (last state: {})",
                    status.state
                )));
            }
        } else if start.elapsed() > timeout {
            return Err(HorizonError::Process(format!(
                "supervisor did not register session {session_id}"
            )));
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

pub fn list_processes(im: &InstanceManager) -> Result<Vec<ProcessInfo>> {
    let instances: HashMap<String, String> = im
        .registry
        .list_instances()?
        .into_iter()
        .map(|i| (i.id.to_string(), i.name))
        .collect();
    let mut out = Vec::new();
    for rec in im.registry.list_sessions()? {
        let sup_alive = match (rec.supervisor_pid, rec.supervisor_starttime) {
            (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
            _ => false,
        };
        let game_alive = match (rec.pid, rec.start_time) {
            (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
            _ => false,
        };
        let sock_alive = socket_alive(&im.paths.session_socket(rec.id.as_str()));
        let orphaned = active_state(&rec.state) && !sup_alive && game_alive;
        let effective_state = if active_state(&rec.state) {
            if orphaned {
                "orphaned".to_string()
            } else if !sup_alive && !game_alive {
                "exited (stale record)".to_string()
            } else if sup_alive && rec.state == "running" {
                "running".to_string()
            } else if rec.state == "orphaned" && game_alive {
                "orphaned".to_string()
            } else {
                rec.state.clone()
            }
        } else {
            rec.state.clone()
        };
        out.push(ProcessInfo {
            session_id: rec.id.to_string(),
            instance: instances
                .get(rec.instance_id.as_str())
                .cloned()
                .unwrap_or_else(|| rec.instance_id.to_string()),
            instance_id: rec.instance_id.to_string(),
            state: effective_state,
            raw_state: rec.state.clone(),
            pid: rec.pid.map(|p| p as u32),
            pid_starttime: rec.start_time.map(|t| t as u64),
            supervisor_pid: rec.supervisor_pid.map(|p| p as u32),
            supervisor_alive: sup_alive,
            game_alive,
            orphaned,
            socket_alive: sock_alive,
            exit_code: rec.exit_code.map(|c| c as i32),
            started_at: rec.started_at,
            ended_at: rec.ended_at,
            mode: rec.mode.clone(),
            game_dir: rec.mount_path.clone(),
            hlog_path: rec.hlog_path.clone(),
            cmdline: rec
                .pid
                .filter(|_| game_alive)
                .map(|p| proc_cmdline(p as u32))
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

fn find_session_for_selector(im: &InstanceManager, selector: &str) -> Result<(SessionRecord, String)> {
    let instances: HashMap<String, String> = im
        .registry
        .list_instances()?
        .into_iter()
        .map(|i| (i.id.to_string(), i.name))
        .collect();
    let sessions = im.registry.list_sessions()?;
    let name_of = |s: &SessionRecord| instances.get(s.instance_id.as_str()).cloned().unwrap_or_default();
    let matches = |s: &SessionRecord| -> bool {
        s.id.as_str() == selector
            || s.id.as_str().starts_with(selector)
            || name_of(s) == selector
    };
    // Prefer the newest active matching session.
    if let Some(s) = sessions.iter().find(|s| matches(s) && active_state(&s.state)) {
        return Ok((s.clone(), name_of(s)));
    }
    if let Some(s) = sessions.iter().find(|s| matches(s)) {
        return Ok((s.clone(), name_of(s)));
    }
    Err(HorizonError::NotFound(format!(
        "no process session matches '{selector}'"
    )))
}

/// Stop a game session gracefully (SIGTERM, then SIGKILL after timeout/force).
/// Works through IPC when the supervisor is alive and directly through a
/// start-time-verified PID when the supervisor crashed (orphaned session).
pub fn stop_process(im: &mut InstanceManager, selector: &str, force: bool) -> Result<StopResult> {
    let (rec, instance_name) = find_session_for_selector(im, selector)?;
    let session_id = rec.id.to_string();
    let socket = im.paths.session_socket(&session_id);
    let sup_alive = match (rec.supervisor_pid, rec.supervisor_starttime) {
        (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
        _ => false,
    };
    let game_alive = match (rec.pid, rec.start_time) {
        (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
        _ => false,
    };
    if !active_state(&rec.state) || (!sup_alive && !game_alive) {
        return Ok(StopResult {
            session_id,
            instance: instance_name,
            forced: false,
            was_orphaned: false,
            already_exited: true,
            message: "session has already exited".into(),
        });
    }
    let was_orphaned = !sup_alive && game_alive;

    if sup_alive && socket_alive(&socket) {
        let _ = send_request(&socket, &Request::Stop { force }, Duration::from_secs(5));
        let deadline = Instant::now() + if force { Duration::from_secs(4) } else { Duration::from_secs(13) };
        let mut exited = false;
        while Instant::now() < deadline {
            if let Some(cur) = im.registry.get_session(&rec.id)? {
                if matches!(cur.state.as_str(), "exited" | "failed") {
                    exited = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if exited {
            return Ok(StopResult {
                session_id,
                instance: instance_name,
                forced: force,
                was_orphaned: false,
                already_exited: false,
                message: if force {
                    "session force-stopped".into()
                } else {
                    "session stopped gracefully".into()
                },
            });
        }
        // Escalate: verify identity before killing the game process.
        let mut killed = false;
        if let (Some(pid), Some(st)) = (rec.pid, rec.start_time) {
            if verify_process(pid as u32, st as u64) {
                killed = send_signal_verified(pid as u32, st as u64, libc::SIGKILL);
            }
        }
        // If the supervisor is stuck (e.g. still in the preparation phase) and
        // did not finalize the session, terminate it after a short grace period.
        if matches!(im.registry.get_session(&rec.id)?, Some(cur) if active_state(&cur.state)) {
            let wait_until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < wait_until {
                if matches!(im.registry.get_session(&rec.id)?, Some(cur) if !active_state(&cur.state)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        }
        if matches!(im.registry.get_session(&rec.id)?, Some(cur) if active_state(&cur.state)) {
            if let (Some(pid), Some(st)) = (rec.supervisor_pid, rec.supervisor_starttime) {
                send_signal_verified(pid as u32, st as u64, libc::SIGKILL);
            }
            let _ = killed;
            std::thread::sleep(Duration::from_millis(200));
        }
    } else if game_alive {
        if let (Some(pid), Some(st)) = (rec.pid, rec.start_time) {
            if force {
                send_signal_verified(pid as u32, st as u64, libc::SIGKILL);
            } else {
                send_signal_verified(pid as u32, st as u64, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + if force { Duration::from_secs(3) } else { Duration::from_secs(10) };
        while Instant::now() < deadline {
            if !game_alive_now(rec.pid, rec.start_time) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if game_alive_now(rec.pid, rec.start_time) {
            if let (Some(pid), Some(st)) = (rec.pid, rec.start_time) {
                send_signal_verified(pid as u32, st as u64, libc::SIGKILL);
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        // If the supervisor was alive but unreachable, also terminate it.
        if sup_alive {
            if let (Some(pid), Some(st)) = (rec.supervisor_pid, rec.supervisor_starttime) {
                send_signal_verified(pid as u32, st as u64, libc::SIGTERM);
            }
        }
    }

    // Finalize the session record.
    let mut updated = rec.clone();
    updated.state = "exited".into();
    updated.ended_at = Some(now_unix());
    im.registry.upsert_session(&updated)?;
    let _ = fs::remove_file(&socket);
    // Clean up stale FUSE mount / recover compatibility staging for this session.
    let _ = recover_stale_mount(&im.paths, &im.registry, &im.keystore, &im.storage, &session_id);
    let _ = im.registry.audit(
        "supervisor",
        "stop",
        &serde_json::json!({
            "session_id": session_id,
            "instance": instance_name,
            "forced": force,
            "was_orphaned": was_orphaned,
        }),
    );
    Ok(StopResult {
        session_id,
        instance: instance_name,
        forced: force,
        was_orphaned,
        already_exited: false,
        message: if was_orphaned {
            "orphaned game process stopped (verified by PID + start time)".into()
        } else if force {
            "session force-stopped".into()
        } else {
            "session stopped".into()
        },
    })
}

fn game_alive_now(pid: Option<i64>, start: Option<i64>) -> bool {
    match (pid, start) {
        (Some(p), Some(s)) if p > 0 && s > 0 => verify_process(p as u32, s as u64),
        _ => false,
    }
}

/// Detect and recover state after supervisor crashes / reboots:
/// marks orphaned sessions, closes stale sessions and cleans stale mounts.
pub fn recover_sessions(im: &mut InstanceManager) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    let sessions = im.registry.list_sessions()?;
    let mut active_session_ids: Vec<String> = Vec::new();
    for rec in sessions {
        let sup_alive = match (rec.supervisor_pid, rec.supervisor_starttime) {
            (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
            _ => false,
        };
        let game_alive = match (rec.pid, rec.start_time) {
            (Some(pid), Some(st)) if pid > 0 && st > 0 => verify_process(pid as u32, st as u64),
            _ => false,
        };
        let sid = rec.id.to_string();
        if active_state(&rec.state) {
            active_session_ids.push(sid.clone());
            if sup_alive {
                continue; // healthy active session
            }
            if game_alive {
                if rec.state != "orphaned" {
                    let mut updated = rec.clone();
                    updated.state = "orphaned".into();
                    im.registry.upsert_session(&updated)?;
                    notes.push(format!(
                        "session {sid} ({}): supervisor is gone but game process pid {} is still alive (verified start time {}); use `horizon process status {sid}` / `horizon process stop {sid}`",
                        rec.pid.unwrap_or(0),
                        rec.pid.unwrap_or(0),
                        rec.start_time.unwrap_or(0)
                    ));
                }
            } else {
                let mut updated = rec.clone();
                updated.state = "exited".into();
                updated.ended_at = Some(now_unix());
                im.registry.upsert_session(&updated)?;
                let _ = fs::remove_file(im.paths.session_socket(&sid));
                notes.push(format!(
                    "session {sid}: supervisor and game process are gone; marked exited (exit code unknown)"
                ));
                match recover_stale_mount(&im.paths, &im.registry, &im.keystore, &im.storage, &sid) {
                    Ok(mut n) => notes.append(&mut n),
                    Err(HorizonError::NotFound(_)) => {}
                    Err(e) => notes.push(format!("session {sid}: mount cleanup warning: {e}")),
                }
            }
        }
    }
    // Stale mount records whose session is not active anymore.
    for info in horizon_filesystem::list_mounts(&im.paths) {
        let session_active = active_session_ids.iter().any(|s| s == &info.session_id);
        if session_active {
            // If it belongs to an orphaned session, still try to clean FUSE mounts
            // only when the owning process is gone; compat staging stays until stop.
            continue;
        }
        match recover_stale_mount(
            &im.paths,
            &im.registry,
            &im.keystore,
            &im.storage,
            &info.session_id,
        ) {
            Ok(mut n) => notes.append(&mut n),
            Err(e) => notes.push(format!(
                "stale mount {} ({}): {e}",
                info.game_dir.display(),
                info.session_id
            )),
        }
    }
    for orphan in horizon_filesystem::find_orphan_staging(&im.paths)? {
        notes.push(format!(
            "orphaned compatibility staging directory found without mount record: {} (run `horizon vfs recover` after verifying)",
            orphan.display()
        ));
    }
    Ok(notes)
}

pub fn status_from_socket(im: &InstanceManager, selector: &str, timeout: Duration) -> Result<ProcessStatus> {
    let (rec, name) = find_session_for_selector(im, selector)?;
    let socket = im.paths.session_socket(rec.id.as_str());
    if socket_alive(&socket) {
        match send_request(&socket, &Request::Status, timeout)? {
            Response::Status(s) => return Ok(s),
            Response::Error { message } => return Err(HorizonError::Process(message)),
            other => return Err(HorizonError::Process(format!("unexpected response: {other:?}"))),
        }
    }
    Ok(session_record_to_status(&rec, &name))
}

pub fn hlog_key_from_keystore(keystore: &horizon_crypto::keystore::KeyStore, key_id: &str) -> Result<horizon_logging::HlogKey> {
    let key = keystore.get_key(key_id)?;
    Ok(horizon_logging::HlogKey::Store(horizon_crypto::keystore::StoreCrypto {
        key_id: key_id.to_string(),
        key,
    }))
}

#[allow(dead_code)]
fn _unused(_p: &Path) -> Result<()> {
    let _ = fs::metadata(".");
    let _ = proc_starttime(0);
    Ok(())
}
