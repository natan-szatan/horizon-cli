use crate::util::{decode_session_logs, human_bytes, short_ts, CliContext};
use crate::{LaunchArgs, ProcessCmd, VfsCmd};
use horizon_auth::TokenStore;
use horizon_core::error::{HorizonError, Result};
use horizon_core::ids::SessionId;
use horizon_core::time::now_unix;
use horizon_filesystem::{find_mount_info, find_orphan_staging, list_mounts, recover_stale_mount, CompatWorkspace};
use horizon_ipc::{socket_alive, Request, Response};
use horizon_minecraft::launch::AuthSession;
use horizon_supervisor::{list_processes, spawn_supervisor, SupervisorSpec};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

pub fn build_auth_client(ctx: &CliContext, override_client_id: Option<&str>) -> Result<horizon_auth::AuthClient> {
    let client_id = override_client_id
        .map(|s| s.to_string())
        .or_else(|| std::env::var("HORIZON_MS_CLIENT_ID").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| ctx.config.auth.client_id.clone())
        .ok_or_else(|| {
            HorizonError::Auth(
                "Microsoft OAuth client id is not configured. Set `auth.client_id` with `horizon config set auth.client_id <public-client-id>` or HORIZON_MS_CLIENT_ID (public client + PKCE, no secret)."
                    .into(),
            )
        })?;
    let endpoints = ctx
        .config
        .auth
        .endpoints
        .as_ref()
        .map(horizon_auth::AuthEndpoints::from)
        .unwrap_or_default();
    horizon_auth::AuthClient::new(client_id, endpoints)
}

async fn resolve_auth_for_launch(ctx: &CliContext, im: &mut horizon_instances::InstanceManager) -> Result<(AuthSession, Option<String>)> {
    let store = TokenStore::new(&ctx.paths);
    let mut tokens = store
        .load(&im.keystore)?
        .ok_or_else(|| HorizonError::Auth("not logged in: run `horizon auth login` first".into()))?;
    let now = now_unix();
    if tokens.mc_expires_at <= now + 60 {
        let client = build_auth_client(ctx, None)?;
        let refreshed = client
            .refresh_session(&tokens)
            .await
            .map_err(|e| HorizonError::Auth(format!("session expired and refresh failed: {e}; run `horizon auth login`")))?;
        let _storage = store.save(&mut im.keystore, &refreshed)?;
        tokens = refreshed;
    }
    let raw_client_id = std::env::var("HORIZON_MS_CLIENT_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| ctx.config.auth.client_id.clone());
    let client_id = raw_client_id.and_then(|v| horizon_auth::validate_client_id(&v).ok());
    let mut session = tokens.to_auth_session();
    session.client_id = client_id.clone();
    Ok((session, client_id))
}

pub async fn cmd_launch(ctx: &CliContext, args: LaunchArgs) -> Result<()> {
    let mut im = ctx.open_manager()?;
    let mode = if args.compat {
        "compat".to_string()
    } else if args.fuse {
        "fuse".to_string()
    } else {
        ctx.config.vfs.mode.clone()
    };
    // Recover sessions left behind by a crashed supervisor / killed CLI before
    // verifying stores (mutable stores may have changed since the last manifest
    // refresh). This also refuses to launch a second game on an instance that
    // still has a live (running or orphaned) session.
    let recovery_notes = horizon_supervisor::recover_sessions(&mut im).unwrap_or_default();
    if !ctx.json && !args.dry_run {
        for n in &recovery_notes {
            eprintln!("[horizon] recovery: {n}");
        }
    }
    let processes = horizon_supervisor::list_processes(&im)?;
    if let Some(active) = processes.iter().find(|p| {
        p.instance == args.instance
            && matches!(p.state.as_str(), "running" | "starting" | "preparing" | "stopping" | "orphaned")
    }) {
        if active.state == "orphaned" {
            return Err(HorizonError::Process(format!(
                "instance '{}' has an orphaned game process (session {}, pid {}); stop it with `horizon process stop {} --force` or recover it first",
                args.instance, active.session_id, active.pid.unwrap_or(0), active.session_id
            )));
        }
        return Err(HorizonError::Process(format!(
            "instance '{}' already has an active session {} (state {}); use `horizon process attach {}` or stop it first",
            args.instance, active.session_id, active.state, active.session_id
        )));
    }
    // Commercial license gate.
    let claims = horizon_licensing::ensure_licensed(&ctx.paths, &ctx.config).await?;
    let (auth, _client_id) = resolve_auth_for_launch(ctx, &mut im).await?;
    let resolution = match &args.resolution {
        Some(raw) => {
            let (w, h) = raw.split_once(['x', 'X']).ok_or_else(|| {
                HorizonError::InvalidInput(format!("--resolution expects WxH (e.g. 854x480), got '{raw}'"))
            })?;
            let w: u32 = w.parse().map_err(|_| HorizonError::InvalidInput(format!("invalid resolution width in '{raw}'")))?;
            let h: u32 = h.parse().map_err(|_| HorizonError::InvalidInput(format!("invalid resolution height in '{raw}'")))?;
            if w < 320 || h < 240 || w > 7680 || h > 4320 {
                return Err(HorizonError::InvalidInput(format!("resolution {w}x{h} out of supported range (320x240 .. 7680x4320)")));
            }
            Some((w, h))
        }
        None => None,
    };
    let launch_options = horizon_minecraft::launch::LaunchOptions {
        quick_play_singleplayer: args.quick_play_singleplayer.clone(),
        resolution,
    };
    if let Some(world) = &args.quick_play_singleplayer {
        if world.is_empty() || world.contains('/') || world.contains('\\') || world == "." || world == ".." {
            return Err(HorizonError::InvalidInput(format!("invalid quick-play world folder name: {world:?}")));
        }
    }

    // Fast preparation before spawning the supervisor (may download the JRE).
    let plan = im.prepare_launch(&args.instance).await?;

    if args.dry_run {
        let anticipated = if mode == "compat" {
            ctx.paths.staging_dir("dry-run")
        } else {
            ctx.paths.mount_dir(&args.instance, "dry-run")
        };
        let cmd = plan.build_command_with_options(&anticipated, &auth, &launch_options)?;
        let value = json!({
            "instance": args.instance,
            "minecraft": plan.instance.minecraft_version,
            "loader": plan.instance.loader,
            "loader_version": plan.instance.loader_version,
            "java_bin": plan.java_bin.to_string_lossy(),
            "java_version": plan.java_version,
            "ram_mb": plan.instance.ram_mb,
            "vfs_mode": mode,
            "would_mount_at": anticipated.to_string_lossy(),
            "command": cmd.redacted_string(),
            "args": cmd.redacted_args(),
            "classpath_entries": cmd.classpath.len(),
            "licence_holder": claims.holder,
            "licence_edition": claims.edition,
        });
        if ctx.json {
            ctx.print_json(&value)?;
        } else {
            println!("instance:   {} (Minecraft {}, {} {})", args.instance, plan.instance.minecraft_version.clone().unwrap_or_default(), plan.instance.loader.clone().unwrap_or_default(), plan.instance.loader_version.clone().unwrap_or_default());
            println!("java:       {} [{}]", plan.java_bin.display(), plan.java_version);
            println!("memory:     {} MB", plan.instance.ram_mb);
            println!("vfs mode:   {mode}");
            println!("command:    {}", cmd.redacted_string());
            for w in &cmd.warnings {
                println!("warning:    {w}");
            }
        }
        return Ok(());
    }

    let session_id = SessionId::new().to_string();
    let spec = SupervisorSpec {
        session_id: session_id.clone(),
        instance: args.instance.clone(),
        vfs_mode: mode.clone(),
        auth,
        created_at: now_unix(),
        quick_play_singleplayer: args.quick_play_singleplayer.clone(),
        resolution,
    };
    let exe = std::env::current_exe()
        .map_err(|e| HorizonError::Process(format!("cannot locate horizon executable: {e}")))?;
    let sup_pid = spawn_supervisor(&exe, &spec, &ctx.paths)?;
    if !ctx.json && !args.detach {
        eprintln!("[horizon] supervisor started (pid {sup_pid}); waiting for session {session_id}...");
    }
    let status = horizon_supervisor::wait_for_session_state(&im, &session_id, Duration::from_secs(120))?;
    let status = if status.state == "running" {
        // Prefer the live supervisor status (includes VFS warnings from this session).
        horizon_supervisor::client::status_from_socket(&im, &session_id, Duration::from_secs(3))
            .unwrap_or(status)
    } else {
        status
    };
    if status.state != "running" {
        // Surface the supervisor's HLOG error records so failures are actionable.
        let mut details: Vec<String> = Vec::new();
        if let Ok(decoded) = decode_session_logs(&im, &session_id, None) {
            for rec in decoded.records.iter().filter(|r| matches!(r.level, horizon_logging::LogLevel::Error)).rev().take(5) {
                details.push(rec.format_text_line());
            }
            for w in decoded.issues {
                details.push(format!("HLOG issue: {w}"));
            }
        }
        if !ctx.json {
            for d in details.iter().rev() {
                eprintln!("{d}");
            }
        }
        return Err(HorizonError::Process(format!(
            "launch failed: session {session_id} ended with state '{}' (see `horizon logs list` / `horizon logs analyze --session {session_id}`)",
            status.state
        )));
    }
    if ctx.json && args.detach {
        ctx.print_json(&status)?;
        return Ok(());
    }
    if !ctx.json {
        println!("launched instance '{}'", args.instance);
        println!("  session:     {session_id}");
        println!("  mode:        {}", status.mode.clone().unwrap_or_default());
        println!("  game dir:    {}", status.game_dir.clone().unwrap_or_default());
        println!("  game pid:    {:?}", status.pid);
        println!("  supervisor:  {:?}", status.supervisor_pid);
        println!("  hlog:        {}", status.hlog_path.clone().unwrap_or_default());
        if status.mode.as_deref() == Some("compat") {
            println!("  WARNING:     compatibility mode - plain stores are symlinked into an ephemeral workspace and private stores are staged there decrypted until the session ends; the mode is reported in HLOG and session metadata");
        }
        for w in &status.warnings {
            println!("  warning:     {w}");
        }
        if args.detach {
            println!("  detached:    the game keeps running if you close this terminal");
            println!("  control:     horizon process list | status {session_id} | attach {session_id} | stop {session_id}");
        }
    }
    if args.detach {
        return Ok(());
    }
    // Foreground attach: stream logs until the session ends. Ctrl+C only kills this
    // CLI attach; the detached supervisor and game keep running.
    let socket = ctx.paths.session_socket(&session_id);
    let _ = horizon_ipc::request_stream(&socket, &Request::SubscribeLogs { from_start: false }, |msg| match msg {
        Response::LogLine { line } => {
            println!("{line}");
            true
        }
        Response::LogEnd { reason } => {
            println!("[horizon] {reason}");
            false
        }
        Response::Error { message } => {
            eprintln!("[horizon] attach error: {message}");
            false
        }
        _ => true,
    });
    if let Some(rec) = im.registry.get_session(&SessionId(session_id.clone()))? {
        if !ctx.json {
            println!(
                "[horizon] session {session_id} state={} exit_code={:?}",
                rec.state, rec.exit_code
            );
        } else {
            ctx.print_json(&json!({"session": rec}))?;
        }
    }
    Ok(())
}

fn find_process<'a>(infos: &'a [horizon_supervisor::ProcessInfo], selector: &str) -> Option<&'a horizon_supervisor::ProcessInfo> {
    infos
        .iter()
        .find(|p| p.session_id == selector || p.session_id.starts_with(selector) || p.instance == selector)
}

fn process_info_json(p: &horizon_supervisor::ProcessInfo) -> serde_json::Value {
    json!({
        "session_id": p.session_id,
        "instance": p.instance,
        "state": p.state,
        "raw_state": p.raw_state,
        "pid": p.pid,
        "pid_starttime": p.pid_starttime,
        "supervisor_pid": p.supervisor_pid,
        "supervisor_alive": p.supervisor_alive,
        "game_alive": p.game_alive,
        "orphaned": p.orphaned,
        "socket_alive": p.socket_alive,
        "exit_code": p.exit_code,
        "started_at": p.started_at,
        "ended_at": p.ended_at,
        "mode": p.mode,
        "game_dir": p.game_dir,
        "hlog_path": p.hlog_path,
        "cmdline": p.cmdline,
    })
}

pub fn cmd_process(ctx: &CliContext, cmd: ProcessCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        ProcessCmd::List => {
            let infos = list_processes(&im)?;
            if ctx.json {
                let values: Vec<_> = infos.iter().map(process_info_json).collect();
                ctx.print_json(&values)?;
            } else if infos.is_empty() {
                println!("no process sessions");
            } else {
                let mut rows = vec![vec![
                    "SESSION".into(), "INSTANCE".into(), "STATE".into(), "PID".into(),
                    "SUPERVISOR".into(), "MODE".into(), "STARTED".into(), "EXIT".into(), "HLOG".into(),
                ]];
                for p in &infos {
                    rows.push(vec![
                        p.session_id.clone(),
                        p.instance.clone(),
                        p.state.clone(),
                        p.pid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                        p.supervisor_pid.map(|v| format!("{v}{}", if p.supervisor_alive { "" } else { " (dead)" })).unwrap_or_else(|| "-".into()),
                        p.mode.clone().unwrap_or_else(|| "-".into()),
                        short_ts(p.started_at),
                        p.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
                        p.hlog_path.clone().unwrap_or_else(|| "-".into()),
                    ]);
                }
                print_process_table(&rows);
            }
        }
        ProcessCmd::Status { session } => {
            let infos = list_processes(&im)?;
            let Some(info) = find_process(&infos, &session).cloned() else {
                return Err(HorizonError::NotFound(format!("no process session matches '{session}'")));
            };
            let socket = ctx.paths.session_socket(&info.session_id);
            let live = if socket_alive(&socket) {
                horizon_supervisor::client::status_from_socket(&im, &info.session_id, Duration::from_secs(3)).ok()
            } else {
                None
            };
            if ctx.json {
                let mut v = process_info_json(&info);
                if let Some(l) = &live {
                    v["live"] = serde_json::to_value(l)?;
                }
                ctx.print_json(&v)?;
            } else {
                println!("session:    {}", info.session_id);
                println!("instance:   {} ({})", info.instance, info.instance_id);
                println!("state:      {}", info.state);
                println!("game pid:   {} (alive: {}, verified start time: {:?})", info.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()), info.game_alive, info.pid_starttime);
                println!("supervisor: {} (alive: {}, socket: {})", info.supervisor_pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()), info.supervisor_alive, info.socket_alive);
                println!("mode:       {}", info.mode.clone().unwrap_or_else(|| "-".into()));
                println!("game dir:   {}", info.game_dir.clone().unwrap_or_else(|| "-".into()));
                println!("hlog:       {}", info.hlog_path.clone().unwrap_or_else(|| "-".into()));
                println!("started:    {}   ended: {}", short_ts(info.started_at), info.ended_at.map(short_ts).unwrap_or_else(|| "-".into()));
                println!("exit code:  {}", info.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "-".into()));
                if info.orphaned {
                    println!("WARNING: supervisor is gone but the game process is still alive (orphaned session). Stop it with `horizon process stop {}`.", info.session_id);
                }
                if !info.cmdline.is_empty() {
                    println!("cmdline:    {}", info.cmdline.join(" "));
                }
                if let Some(l) = &live {
                    if !l.warnings.is_empty() {
                        for w in &l.warnings {
                            println!("warning:    {w}");
                        }
                    }
                }
            }
        }
        ProcessCmd::Attach { session, from_start } => {
            let infos = list_processes(&im)?;
            let Some(info) = find_process(&infos, &session).cloned() else {
                return Err(HorizonError::NotFound(format!("no process session matches '{session}'")));
            };
            let socket = ctx.paths.session_socket(&info.session_id);
            if socket_alive(&socket) {
                let _ = horizon_ipc::request_stream(&socket, &Request::SubscribeLogs { from_start }, |msg| match msg {
                    Response::LogLine { line } => {
                        println!("{line}");
                        true
                    }
                    Response::LogEnd { reason } => {
                        println!("[horizon] {reason}");
                        false
                    }
                    Response::Error { message } => {
                        eprintln!("[horizon] attach error: {message}");
                        false
                    }
                    _ => true,
                });
            } else {
                eprintln!("[horizon] supervisor is not reachable for session {} (state: {}); showing stored HLOG records", info.session_id, info.state);
                let decoded = decode_session_logs(&im, &info.session_id, None)?;
                for rec in &decoded.records {
                    println!("{}", rec.format_text_line());
                }
                for issue in &decoded.issues {
                    eprintln!("[horizon] HLOG integrity issue: {issue}");
                }
            }
        }
        ProcessCmd::Stop { session, force } => {
            let res = horizon_supervisor::stop_process(&mut im, &session, force)?;
            if ctx.json {
                ctx.print_json(&res)?;
            } else {
                println!("{} (session {}, instance {})", res.message, res.session_id, res.instance);
            }
        }
        ProcessCmd::Logs { session, from_start: _ } => {
            let selector = if let Ok(rec) = crate::util::find_session_record(&im, &session) {
                rec.id.to_string()
            } else {
                // Selector may be an instance name: use its newest session.
                let inst = im.get(&session)?;
                let sessions: Vec<_> = im
                    .registry
                    .list_sessions()?
                    .into_iter()
                    .filter(|s| s.instance_id == inst.id)
                    .collect();
                sessions
                    .first()
                    .map(|s| s.id.to_string())
                    .ok_or_else(|| HorizonError::NotFound(format!("no sessions for instance '{session}'")))? 
            };
            let decoded = decode_session_logs(&im, &selector, None)?;
            if ctx.json {
                ctx.print_json(&json!({
                    "session_id": decoded.session_id,
                    "instance_id": decoded.instance_id,
                    "header": decoded.header,
                    "records": decoded.records,
                    "integrity_issues": decoded.issues,
                }))?;
            } else {
                for rec in &decoded.records {
                    println!("{}", rec.format_text_line());
                }
                for issue in &decoded.issues {
                    eprintln!("[horizon] HLOG integrity issue: {issue}");
                }
            }
        }
        ProcessCmd::Recover => {
            let notes = horizon_supervisor::recover_sessions(&mut im)?;
            if ctx.json {
                ctx.print_json(&json!({"notes": notes}))?;
            } else if notes.is_empty() {
                println!("nothing to recover; no orphaned sessions or stale mounts");
            } else {
                for n in notes {
                    println!("{n}");
                }
            }
        }
    }
    Ok(())
}

fn print_process_table(rows: &[Vec<String>]) {
    crate::util::print_table(rows);
}

pub fn cmd_vfs(ctx: &CliContext, cmd: VfsCmd) -> Result<()> {
    let mut im = ctx.open_manager()?;
    match cmd {
        VfsCmd::List => {
            let mounts = list_mounts(&ctx.paths);
            if ctx.json {
                ctx.print_json(&mounts)?;
            } else if mounts.is_empty() {
                println!("no VFS mounts recorded");
            } else {
                let mut rows = vec![vec!["SESSION".into(), "INSTANCE".into(), "MODE".into(), "GAME DIR".into(), "PID".into(), "CREATED".into()]];
                for m in &mounts {
                    rows.push(vec![
                        m.session_id.clone(),
                        m.instance_name.clone(),
                        m.mode.clone(),
                        m.game_dir.to_string_lossy().to_string(),
                        m.pid.to_string(),
                        short_ts(m.created_at),
                    ]);
                }
                crate::util::print_table(&rows);
            }
        }
        VfsCmd::Status { selector } => {
            let Some(sel) = selector else {
                return cmd_vfs(ctx, VfsCmd::List);
            };
            let info = find_mount_info(&ctx.paths, &sel)
                .ok_or_else(|| HorizonError::NotFound(format!("no VFS mount matches '{sel}'")))?;
            if ctx.json {
                ctx.print_json(&info)?;
            } else {
                println!("session:   {}", info.session_id);
                println!("instance:  {} ({})", info.instance_name, info.instance_id);
                println!("mode:      {}", info.mode);
                println!("game dir:  {}", info.game_dir.display());
                println!("pid:       {}", info.pid);
                println!("created:   {}", short_ts(info.created_at));
                for w in &info.warnings {
                    println!("warning:   {w}");
                }
            }
        }
        VfsCmd::Unmount { selector } => {
            if let Some(info) = find_mount_info(&ctx.paths, &selector) {
                if horizon_supervisor::verify_process(info.pid, horizon_supervisor::proc_starttime(info.pid).unwrap_or(0)) {
                    return Err(HorizonError::Process(format!(
                        "session {} is still active (pid {}); stop it with `horizon process stop {}`",
                        info.session_id, info.pid, info.session_id
                    )));
                }
            }
            let notes = recover_stale_mount(&ctx.paths, &im.registry, &im.keystore, &im.storage, &selector)?;
            if ctx.json {
                ctx.print_json(&json!({"notes": notes}))?;
            } else {
                for n in notes {
                    println!("{n}");
                }
            }
        }
        VfsCmd::Recover { selector } => {
            let mut notes = Vec::new();
            if let Some(sel) = selector {
                notes.extend(recover_stale_mount(&ctx.paths, &im.registry, &im.keystore, &im.storage, &sel)?);
            } else {
                for info in list_mounts(&ctx.paths) {
                    let sup_alive = horizon_supervisor::verify_process(
                        info.pid,
                        horizon_supervisor::proc_starttime(info.pid).unwrap_or(0),
                    );
                    if sup_alive {
                        notes.push(format!("session {} is active (supervisor pid {}); skipped", info.session_id, info.pid));
                        continue;
                    }
                    match recover_stale_mount(&ctx.paths, &im.registry, &im.keystore, &im.storage, &info.session_id) {
                        Ok(mut n) => notes.append(&mut n),
                        Err(e) => notes.push(format!("session {}: {e}", info.session_id)),
                    }
                }
                for dir in find_orphan_staging(&ctx.paths)? {
                    match CompatWorkspace::recover(&dir, &im.registry, &im.keystore) {
                        Ok(ws) => {
                            let instance_name = ws.map.instance_name.clone();
                            match ws.finish() {
                                Ok(report) => {
                                    let _ = horizon_filesystem::refresh_instance_manifests(&im.storage, &im.registry, &instance_name);
                                    notes.push(format!(
                                        "recovered orphaned compatibility workspace {}: {} encrypted file(s), {} root file(s) synchronized",
                                        dir.display(), report.synced_encrypted, report.synced_fallback
                                    ));
                                }
                                Err(e) => notes.push(format!("orphaned workspace {} failed to sync: {e}", dir.display())),
                            }
                        }
                        Err(e) => notes.push(format!("orphaned workspace {}: {e}", dir.display())),
                    }
                }
            }
            if ctx.json {
                ctx.print_json(&json!({"notes": notes}))?;
            } else if notes.is_empty() {
                println!("nothing to recover");
            } else {
                for n in notes {
                    println!("{n}");
                }
            }
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused_size() -> String {
    human_bytes(0)
}
