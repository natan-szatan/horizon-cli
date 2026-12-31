use crate::cmd_launch::build_auth_client;
use crate::util::{
    all_hlog_dirs, decode_session_logs, decode_single_hlog, default_password_params, hlog_key_for_file,
    human_bytes, print_table, short_ts, CliContext,
};
use crate::{AuthCmd, LicenseCmd, LogsCmd, UpdateCmd};
use horizon_auth::TokenStore;
use horizon_licensing::device_id;
use horizon_core::error::{HorizonError, Result};
use horizon_core::fsutil;
use horizon_core::time::{format_unix, now_unix};
use horizon_diagnostics::{analyze_records, build_ai_context, audit_ai_export, AiContextRequest, Redactor};
use horizon_downloader::Downloader;
use horizon_logging::{
    decode_file, export_jsonl, export_text, list_sessions, write_records_to_hlog, HlogConfig, HlogKey,
};
use horizon_updater::{
    apply_update, check_update, configured_update_public_key, configured_update_url, download_update_asset,
    fetch_update_envelope, verify_update_envelope,
};
use serde_json::json;
use std::fs;
use std::time::Duration;

pub async fn cmd_auth(ctx: &CliContext, cmd: AuthCmd) -> Result<()> {
    match cmd {
        AuthCmd::Login { client_id, timeout, open } => {
            let client = build_auth_client(ctx, client_id.as_deref())?;
            let store = TokenStore::new(&ctx.paths);
            let mut im = ctx.open_manager()?;
            let tokens = client
                .interactive_login(Duration::from_secs(timeout.max(30)), |url| {
                    if ctx.json {
                        eprintln!("{url}");
                    } else {
                        println!("Open this URL in a browser to sign in with Microsoft:\n\n{url}\n");
                        println!("Waiting up to {} seconds for the loopback callback on localhost ...", timeout);
                    }
                    if open {
                        let _ = std::process::Command::new("xdg-open")
                            .arg(url)
                            .stdin(std::process::Stdio::null())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .spawn();
                    }
                })
                .await?;
            let storage = store.save(&mut im.keystore, &tokens)?;
            let _ = im.registry.audit(
                "auth",
                "login",
                &json!({"profile": tokens.profile.name, "uuid": tokens.profile.id, "storage": storage}),
            );
            if ctx.json {
                ctx.print_json(&json!({
                    "logged_in": true,
                    "profile": tokens.profile,
                    "entitlements_ok": tokens.entitlements_ok,
                    "token_storage": storage,
                    "mc_expires_at": tokens.mc_expires_at,
                }))?;
            } else {
                println!("signed in as {} ({})", tokens.profile.name, horizon_auth::dash_uuid(&tokens.profile.id));
                println!("Minecraft Java entitlements: {}", if tokens.entitlements_ok { "verified" } else { "not confirmed by entitlements endpoint" });
                println!("refresh token storage: {storage}");
                println!("Minecraft access token expires: {}", format_unix(tokens.mc_expires_at));
            }
        }
        AuthCmd::Status => {
            let mut im = ctx.open_manager()?;
            let _ = &mut im.keystore;
            let store = TokenStore::new(&ctx.paths);
            let tokens = store.load(&im.keystore)?;
            match tokens {
                None => {
                    if ctx.json {
                        ctx.print_json(&json!({"logged_in": false}))?;
                    } else {
                        println!("not logged in (run `horizon auth login`)");
                    }
                }
                Some(t) => {
                    if ctx.json {
                        ctx.print_json(&json!({
                            "logged_in": true,
                            "profile": t.profile,
                            "uuid": horizon_auth::dash_uuid(&t.profile.id),
                            "mc_expires_at": t.mc_expires_at,
                            "entitlements_ok": t.entitlements_ok,
                            "xuid": t.xuid,
                            "updated_at": t.updated_at,
                        }))?;
                    } else {
                        println!("logged in as {} ({})", t.profile.name, horizon_auth::dash_uuid(&t.profile.id));
                        println!("Minecraft access token expires: {}", format_unix(t.mc_expires_at));
                        println!("entitlements: {}", if t.entitlements_ok { "verified" } else { "not confirmed" });
                        println!("session updated: {}", format_unix(t.updated_at));
                    }
                }
            }
        }
        AuthCmd::Refresh => {
            let mut im = ctx.open_manager()?;
            let store = TokenStore::new(&ctx.paths);
            let tokens = store
                .load(&im.keystore)?
                .ok_or_else(|| HorizonError::Auth("not logged in: run `horizon auth login`".into()))?;
            let client = build_auth_client(ctx, None)?;
            let refreshed = client.refresh_session(&tokens).await?;
            let storage = store.save(&mut im.keystore, &refreshed)?;
            if ctx.json {
                ctx.print_json(&json!({"refreshed": true, "profile": refreshed.profile, "token_storage": storage, "mc_expires_at": refreshed.mc_expires_at}))?;
            } else {
                println!("session refreshed for {} (storage: {storage}, expires {})", refreshed.profile.name, format_unix(refreshed.mc_expires_at));
            }
        }
        AuthCmd::Logout => {
            let im = ctx.open_manager()?;
            let store = TokenStore::new(&ctx.paths);
            let removed = store.clear(&im.keystore)?;
            if ctx.json {
                ctx.print_json(&json!({"logged_out": true, "removed": removed}))?;
            } else {
                println!("{}", if removed { "logged out; stored tokens removed" } else { "no stored tokens found" });
            }
        }
        AuthCmd::Check { offline } => {
            cmd_auth_check(ctx, offline).await?;
        }
    }
    Ok(())
}

/// Operator-facing readiness check for real Microsoft authentication.
/// Never prints refresh/access tokens or other secrets.
async fn cmd_auth_check(ctx: &CliContext, offline: bool) -> Result<()> {
    let mut im = ctx.open_manager()?;
    let env_id = std::env::var("HORIZON_MS_CLIENT_ID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let cfg_id = ctx.config.auth.client_id.clone().filter(|s| !s.trim().is_empty());
    let (raw_id, source) = if let Some(v) = env_id {
        (Some(v), "env HORIZON_MS_CLIENT_ID")
    } else if let Some(v) = cfg_id {
        (Some(v), "config auth.client_id")
    } else {
        (None, "not configured")
    };
    let validation: Option<Result<String>> = raw_id.as_deref().map(horizon_auth::validate_client_id);
    let client_id_valid = matches!(validation, Some(Ok(_)));
    let client_id_error = match &validation {
        Some(Err(e)) => Some(e.to_string()),
        None => Some(
            "Microsoft OAuth client id is not configured: register a public client in Microsoft Entra ID and provide its Application (client) ID via `horizon config set auth.client_id <GUID>` or HORIZON_MS_CLIENT_ID (never a client secret). See docs/AUTH.md."
                .into(),
        ),
        Some(Ok(_)) => None,
    };
    // Show the public Application (client) ID itself (it is not a secret), trimmed.
    let client_id_shown = raw_id.as_deref().map(|s| s.trim().to_string());

    let endpoints = ctx
        .config
        .auth
        .endpoints
        .as_ref()
        .map(horizon_auth::AuthEndpoints::from)
        .unwrap_or_default();
    let using_custom_endpoints = ctx.config.auth.endpoints.is_some();

    let store = TokenStore::new(&ctx.paths);
    let tokens = store.load(&im.keystore)?;
    let _ = &mut im.keystore;
    let session = tokens.as_ref().map(|t| {
        let now = now_unix();
        json!({
            "profile": t.profile.name,
            "uuid": horizon_auth::dash_uuid(&t.profile.id),
            "mc_access_token_expires_at": t.mc_expires_at,
            "mc_access_token_expired": t.mc_expires_at <= now,
            "entitlements_ok": t.entitlements_ok,
            "xuid": t.xuid,
            "refresh_token_stored": !t.refresh_token.is_empty(),
            "updated_at": t.updated_at,
        })
    });

    let secret_service_enabled = std::env::var("HORIZON_DISABLE_SECRET_SERVICE")
        .map(|v| !(v == "1" || v.eq_ignore_ascii_case("true")))
        .unwrap_or(true);
    let secret_tool_found = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join("secret-tool").is_file()))
        .unwrap_or(false);
    let token_storage = if secret_service_enabled && secret_tool_found {
        "Secret Service via secret-tool (encrypted fallback file when unavailable)"
    } else if secret_service_enabled {
        "encrypted fallback file (secret-tool not found in PATH)"
    } else {
        "encrypted fallback file (Secret Service disabled by HORIZON_DISABLE_SECRET_SERVICE)"
    };

    let mut connectivity: Vec<(String, String, bool, String)> = Vec::new();
    if !offline {
        let http = reqwest::Client::builder()
            .user_agent(format!("HORIZON-CLI/{}", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| HorizonError::Network(format!("HTTP client init failed: {e}")))?;
        let targets = [
            ("authorize_url", &endpoints.authorize_url),
            ("token_url", &endpoints.token_url),
            ("xbl_url", &endpoints.xbl_url),
            ("xsts_url", &endpoints.xsts_url),
            ("mc_login_url", &endpoints.mc_login_url),
            ("mc_profile_url", &endpoints.mc_profile_url),
            ("mc_entitlements_url", &endpoints.mc_entitlements_url),
        ];
        for (name, url) in targets {
            match http.get(url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    // 405 (GET not allowed on POST endpoints) and 401 (auth required)
                    // still prove that the endpoint is reachable and responding.
                    let ok = status < 500;
                    connectivity.push((name.to_string(), url.to_string(), ok, format!("HTTP {status}")));
                }
                Err(e) => connectivity.push((name.to_string(), url.to_string(), false, e.to_string())),
            }
        }
    }

    let ready_for_login = client_id_valid;
    if ctx.json {
        let value = json!({
            "ready_for_login": ready_for_login,
            "client_id": {
                "configured": raw_id.is_some(),
                "source": source,
                "value": client_id_shown,
                "valid": client_id_valid,
                "error": client_id_error,
            },
            "endpoints": {
                "custom": using_custom_endpoints,
                "authorize_url": endpoints.authorize_url,
                "token_url": endpoints.token_url,
                "xbl_url": endpoints.xbl_url,
                "xsts_url": endpoints.xsts_url,
                "mc_login_url": endpoints.mc_login_url,
                "mc_profile_url": endpoints.mc_profile_url,
                "mc_entitlements_url": endpoints.mc_entitlements_url,
            },
            "redirect_uri": "http://localhost:<ephemeral-port>/callback (register http://localhost/callback in the app registration)",
            "scope": horizon_auth::SCOPE,
            "pkce": "S256 (public client, no client secret)",
            "token_storage": token_storage,
            "fallback_file_exists": store.fallback_exists(),
            "session": session,
            "logged_in": tokens.is_some(),
            "connectivity": connectivity.iter().map(|(n,u,ok,d)| json!({"name": n, "url": u, "reachable": ok, "detail": d})).collect::<Vec<_>>(),
        });
        ctx.print_json(&value)?;
    } else {
        println!("HORIZON Microsoft authentication readiness");
        println!("  client id configured: {}", if raw_id.is_some() { "yes" } else { "NO" });
        if let Some(id) = &client_id_shown {
            println!("  client id:            {id}  (source: {source})");
        }
        println!("  client id valid:      {}", if client_id_valid { "yes" } else { "no" });
        if let Some(err) = &client_id_error {
            println!("  problem:              {err}");
        }
        println!("  endpoints:            {} (/consumers OAuth2 + Xbox Live + XSTS + Minecraft Services)", if using_custom_endpoints { "custom override" } else { "Microsoft defaults" });
        println!("  authorize URL:        {}", endpoints.authorize_url);
        println!("  redirect URI:         http://localhost:<ephemeral-port>/callback  (register http://localhost/callback)");
        println!("  scope:                {}", horizon_auth::SCOPE);
        println!("  PKCE:                 S256 public client, no client secret");
        println!("  token storage:        {token_storage}");
        match &session {
            Some(s) => {
                println!(
                    "  stored session:       {} ({}) expires {} (expired: {}, entitlements: {}, xuid: {})",
                    s["profile"].as_str().unwrap_or(""),
                    s["uuid"].as_str().unwrap_or(""),
                    format_unix(s["mc_access_token_expires_at"].as_i64().unwrap_or(0)),
                    s["mc_access_token_expired"].as_bool().unwrap_or(false),
                    s["entitlements_ok"].as_bool().unwrap_or(false),
                    s["xuid"].as_str().unwrap_or("-"),
                );
            }
            None => println!("  stored session:       none (run `horizon auth login`)"),
        }
        if !offline {
            println!("  endpoint connectivity:");
            for (name, url, ok, detail) in &connectivity {
                println!("    {:<20} {:<5} {} ({detail})", name, if *ok { "OK" } else { "FAIL" }, url);
            }
        } else {
            println!("  endpoint connectivity: skipped (--offline)");
        }
        if !ready_for_login {
            println!();
            println!("Operator action required: register a public client application in Microsoft Entra ID");
            println!("(Azure portal) with account type 'Personal Microsoft accounts', platform");
            println!("'Mobile and desktop applications' and redirect URI http://localhost/callback; no client secret is needed.");
            println!("Then provide the Application (client) ID:");
            println!("  horizon config set auth.client_id <APPLICATION-CLIENT-ID>");
            println!("  or export HORIZON_MS_CLIENT_ID=<APPLICATION-CLIENT-ID>");
            println!("A Minecraft: Java Edition account that owns the game is required to complete login.");
        }
    }
    Ok(())
}

pub fn cmd_logs(ctx: &CliContext, cmd: LogsCmd) -> Result<()> {
    let im = ctx.open_manager()?;
    match cmd {
        LogsCmd::List => {
            let mut all: Vec<(horizon_logging::HlogSessionSummary, String)> = Vec::new();
            for dir in all_hlog_dirs(&im)? {
                for s in list_sessions(&dir)? {
                    all.push((s, dir.to_string_lossy().to_string()));
                }
            }
            all.sort_by(|a, b| b.0.created_at.cmp(&a.0.created_at));
            if ctx.json {
                let values: Vec<_> = all
                    .iter()
                    .map(|(s, dir)| {
                        json!({
                            "session_id": s.session_id,
                            "instance_id": s.instance_id,
                            "parts": s.parts,
                            "files": s.files,
                            "total_bytes": s.total_bytes,
                            "created_at": s.created_at,
                            "warnings": s.warnings,
                            "hlog_dir": dir,
                        })
                    })
                    .collect();
                ctx.print_json(&values)?;
            } else if all.is_empty() {
                println!("no HLOG sessions found");
            } else {
                let mut rows = vec![vec!["SESSION".into(), "INSTANCE ID".into(), "PARTS".into(), "SIZE".into(), "CREATED".into(), "HLOG DIR".into(), "WARNINGS".into()]];
                for (s, dir) in &all {
                    rows.push(vec![
                        s.session_id.clone(),
                        s.instance_id.clone(),
                        s.parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
                        human_bytes(s.total_bytes),
                        short_ts(s.created_at),
                        dir.clone(),
                        if s.warnings.is_empty() { "-".into() } else { s.warnings.join("; ") },
                    ]);
                }
                print_table(&rows);
            }
        }
        LogsCmd::Analyze { session, password } => {
            let decoded = decode_session_logs(&im, &session, password.as_deref())?;
            let report = analyze_records(&decoded.records);
            if ctx.json {
                ctx.print_json(&json!({
                    "session_id": decoded.session_id,
                    "instance_id": decoded.instance_id,
                    "analysis": report,
                    "integrity_issues": decoded.issues,
                    "records_analyzed": decoded.records.len(),
                }))?;
            } else {
                println!("HLOG analysis: session {} (instance {})", decoded.session_id, decoded.instance_id);
                println!("{}", report.summary);
                println!(
                    "records: {} (info {}, warn {}, error {}; stdout {}, stderr {}; duration {}s)",
                    report.stats.total_records,
                    report.stats.info,
                    report.stats.warn,
                    report.stats.error,
                    report.stats.game_stdout,
                    report.stats.game_stderr,
                    report.stats.duration_secs.unwrap_or(0.0)
                );
                for issue in &report.issues {
                    println!();
                    println!("[{}] {} (occurrences: {})", issue.severity.as_str().to_uppercase(), issue.title, issue.occurrences);
                    println!("  why:        {}", issue.explanation);
                    println!("  suggestion: {}", issue.suggestion);
                    for e in &issue.evidence {
                        println!("  evidence:   {e}");
                    }
                }
                if !decoded.issues.is_empty() {
                    println!();
                    println!("HLOG integrity issues:");
                    for i in &decoded.issues {
                        println!("  - {i}");
                    }
                }
            }
        }
        LogsCmd::Decode { file, password, out } => {
            let (header, records, issues) = decode_single_hlog(&im.keystore, &file, password.as_deref())?;
            let text = export_text(&records);
            if ctx.json {
                let value = json!({"header": header, "records": records, "integrity_issues": issues});
                let pretty = serde_json::to_string_pretty(&value)?;
                match &out {
                    Some(p) => fsutil::atomic_write(p, pretty.as_bytes())?,
                    None => println!("{pretty}"),
                }
            } else {
                match &out {
                    Some(p) => fsutil::atomic_write(p, text.as_bytes())?,
                    None => print!("{text}"),
                }
            }
            if !issues.is_empty() {
                for i in &issues {
                    eprintln!("[horizon] HLOG integrity issue: {i}");
                }
            }
        }
        LogsCmd::Export { session, format, out, redact, password } => {
            let decoded = decode_session_logs(&im, &session, password.as_deref())?;
            let records = if redact {
                Redactor::new().redact_records(&decoded.records)
            } else {
                decoded.records.clone()
            };
            let payload = match format.to_ascii_lowercase().as_str() {
                "text" | "txt" => export_text(&records),
                "jsonl" | "ndjson" => export_jsonl(&records)?,
                "json" => {
                    let value = json!({
                        "format": "hlog-export-v1",
                        "exported_at": now_unix(),
                        "session_id": decoded.session_id,
                        "instance_id": decoded.instance_id,
                        "part": decoded.header.part,
                        "redacted": redact,
                        "records": records,
                        "integrity_issues": decoded.issues,
                    });
                    serde_json::to_string_pretty(&value)?
                }
                other => return Err(HorizonError::InvalidInput(format!("unsupported export format '{other}' (text, json, jsonl)"))),
            };
            match &out {
                Some(p) => {
                    fsutil::atomic_write(p, payload.as_bytes())?;
                    if !ctx.json {
                        println!("exported {} record(s) of session {} to {} ({format}{})", records.len(), decoded.session_id, p.display(), if redact { ", redacted" } else { "" });
                    }
                }
                None => print!("{payload}"),
            }
        }
        LogsCmd::Redact { file, output, password, new_password } => {
            let key_in = hlog_key_for_file(&im.keystore, &file, password.as_deref())?;
            let result = decode_file(&file, &key_in)?;
            let redacted = Redactor::new().redact_records(&result.records);
            let key_out = if let Some(np) = &new_password {
                HlogKey::Password {
                    password: np.clone(),
                    params: default_password_params(),
                }
            } else if result.header.key_kind == "password" {
                let pw = password.clone().ok_or_else(|| {
                    HorizonError::Auth("source HLOG is password-protected; provide --new-password (or --password) for the redacted output".into())
                })?;
                HlogKey::Password {
                    password: pw,
                    params: default_password_params(),
                }
            } else {
                hlog_key_for_file(&im.keystore, &file, None)?
            };
            let out_path = output.unwrap_or_else(|| {
                let stem = file.with_extension("");
                let name = stem.file_name().and_then(|s| s.to_str()).unwrap_or("log");
                file.with_file_name(format!("{name}.redacted.hlog"))
            });
            let tmpdir = ctx.paths.downloads_tmp_dir().join(format!(
                "redact-{}-{}",
                std::process::id(),
                horizon_core::time::now_millis()
            ));
            fsutil::ensure_private_dir(&tmpdir)?;
            let new_session_id = format!("{}-redacted", result.header.session_id.chars().take(48).collect::<String>());
            let write_res = write_records_to_hlog(
                &tmpdir,
                &new_session_id,
                &result.header.instance_id,
                &redacted,
                key_out,
                HlogConfig::default(),
            );
            let outcome = (|| -> Result<()> {
                let files = write_res?;
                let first = files
                    .first()
                    .ok_or_else(|| HorizonError::Other("redaction produced no HLOG output".into()))?;
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| HorizonError::io(parent, e))?;
                    }
                }
                fs::copy(first, &out_path).map_err(|e| HorizonError::io(&out_path, e))?;
                Ok(())
            })();
            let _ = fsutil::remove_dir_all_force(&tmpdir);
            outcome?;
            if ctx.json {
                ctx.print_json(&json!({
                    "output": out_path,
                    "records": redacted.len(),
                    "source_integrity_issues": result.issues.len(),
                    "password_protected": new_password.is_some(),
                }))?;
            } else {
                println!(
                    "wrote redacted HLOG with {} record(s) to {}{}",
                    redacted.len(),
                    out_path.display(),
                    if result.issues.is_empty() { String::new() } else { format!(" ({} source integrity issue(s) preserved)", result.issues.len()) }
                );
            }
        }
        LogsCmd::AiExport { session, out, consent, agent, max_records, no_personal_redaction } => {
            if !consent {
                return Err(HorizonError::Security(
                    "AI diagnostic export requires explicit consent. No data was exported. Re-run with --consent after reviewing docs/SECURITY.md (data is redacted, limited to one session and audited).".into(),
                ));
            }
            let decoded = decode_session_logs(&im, &session, None)?;
            let request = AiContextRequest {
                max_records,
                redact_personal: !no_personal_redaction,
                include_analysis: true,
            };
            let context = build_ai_context(&decoded.records, &decoded.header, &request, consent, &[])?;
            let text = serde_json::to_string_pretty(&context)?;
            let dest_str = out.as_ref().map(|p| p.to_string_lossy().to_string());
            match &out {
                Some(p) => fsutil::atomic_write(p, text.as_bytes())?,
                None => println!("{text}"),
            }
            audit_ai_export(&im.registry, &context, dest_str.as_deref(), agent.as_deref())?;
            if let Some(p) = &out {
                if ctx.json {
                    ctx.print_json(&json!({
                        "output": p,
                        "session_id": context.session_id,
                        "records": context.exported_records,
                        "truncated": context.truncated,
                        "export_sha256": context.export_sha256,
                        "consent": true,
                        "audited": true,
                    }))?;
                } else {
                    eprintln!(
                        "[horizon] AI diagnostic context exported to {} ({} of {} records, sha256 {}, audited in registry)",
                        p.display(),
                        context.exported_records,
                        context.total_records_in_session,
                        context.export_sha256
                    );
                }
            }
        }
    }
    Ok(())
}

pub async fn cmd_license(ctx: &CliContext, cmd: LicenseCmd) -> Result<()> {
    match cmd {
        LicenseCmd::Activate { key } => {
            let state = horizon_licensing::activate_license(&ctx.paths, &ctx.config, &key).await?;
            let claims = horizon_licensing::verify_signed(&horizon_licensing::configured_public_key(&ctx.config)?, &state.signed)?;
            if ctx.json {
                ctx.print_json(&json!({"activated": true, "claims": claims, "state": state}))?;
            } else {
                println!("license activated");
                println!("  holder:      {}", claims.holder);
                println!("  edition:     {}", claims.edition);
                println!("  license id:  {}", claims.license_id);
                println!("  device id:   {}", claims.device_id);
                println!("  expires:     {}", format_unix(claims.expires_at));
                println!("  offline use until: {}", format_unix(horizon_licensing::offline_until(&claims, state.last_online_check, ctx.config.license.offline_grace_hours)));
            }
        }
        LicenseCmd::Status => {
            let status = horizon_licensing::license_status(&ctx.paths, &ctx.config)?;
            if ctx.json {
                ctx.print_json(&status)?;
            } else {
                println!("license valid: {}", status.valid);
                if let Some(c) = &status.claims {
                    println!("  holder:      {}", c.holder);
                    println!("  edition:     {}", c.edition);
                    println!("  license id:  {}", c.license_id);
                    println!("  expires:     {}", format_unix(c.expires_at));
                }
                if let Some(until) = status.offline_until {
                    println!("  offline until: {} (grace {}h since last online check {})", format_unix(until), status.offline_grace_hours, status.last_online_check.map(format_unix).unwrap_or_else(|| "-".into()));
                }
                if let Some(reason) = &status.reason {
                    println!("  reason:      {reason}");
                }
                println!("  device id:   {}", status.device_id);
            }
        }
        LicenseCmd::Validate => {
            let state = horizon_licensing::validate_license_online(&ctx.paths, &ctx.config).await?;
            let claims = horizon_licensing::verify_signed(&horizon_licensing::configured_public_key(&ctx.config)?, &state.signed)?;
            if ctx.json {
                ctx.print_json(&json!({"validated": true, "claims": claims, "state": state}))?;
            } else {
                println!("license validated online; expires {} (offline grace refreshed)", format_unix(claims.expires_at));
            }
        }
        LicenseCmd::Renew => {
            let state = horizon_licensing::renew_license(&ctx.paths, &ctx.config).await?;
            let claims = horizon_licensing::verify_signed(&horizon_licensing::configured_public_key(&ctx.config)?, &state.signed)?;
            if ctx.json {
                ctx.print_json(&json!({"renewed": true, "claims": claims, "state": state}))?;
            } else {
                println!("license renewed; expires {} (offline grace refreshed)", format_unix(claims.expires_at));
            }
        }
        LicenseCmd::Deactivate => {
            let msg = horizon_licensing::deactivate_license(&ctx.paths, &ctx.config).await?;
            if ctx.json {
                ctx.print_json(&json!({"deactivated": true, "message": msg}))?;
            } else {
                println!("{msg}");
            }
        }
        LicenseCmd::MachineId => {
            println!("{}", device_id(&ctx.paths)?);
        }
    }
    Ok(())
}

pub async fn cmd_update(ctx: &CliContext, cmd: UpdateCmd) -> Result<()> {
    let (channel, url, apply) = match cmd {
        UpdateCmd::Check { channel, url } => (channel, url, false),
        UpdateCmd::Apply { channel, url } => (channel, url, true),
    };
    let mut cfg = ctx.config.clone();
    if let Some(u) = &url {
        cfg.updates.manifest_url = Some(u.clone());
    }
    let pubkey = configured_update_public_key(&cfg)?;
    let manifest_url = configured_update_url(&cfg)?;
    let dl = Downloader::new(&ctx.config, &ctx.paths)?;
    let envelope = fetch_update_envelope(&dl, &manifest_url).await?;
    let payload = verify_update_envelope(&envelope, &pubkey)?;
    let check = check_update(env!("CARGO_PKG_VERSION"), &channel, &payload);
    if !apply {
        if ctx.json {
            ctx.print_json(&json!({"check": check, "payload": payload}))?;
        } else {
            println!("current version: {}", check.current_version);
            println!("latest version:  {} (channel {})", check.latest_version, check.channel);
            println!("status:          {}", check.reason);
            if check.available {
                if let Some(a) = &check.asset {
                    println!("asset:           {} {} ({} bytes, sha256 {})", a.os, a.arch, a.size, &a.sha256[..16]);
                }
                if !check.notes.is_empty() {
                    println!("release notes:\n{}", check.notes);
                }
                println!("run `horizon update apply --channel {channel}` to install");
            }
        }
        return Ok(());
    }
    if !check.available {
        if ctx.json {
            ctx.print_json(&json!({"updated": false, "check": check}))?;
        } else {
            println!("no update applied: {}", check.reason);
        }
        return Ok(());
    }
    let asset = check.asset.clone().ok_or_else(|| HorizonError::Other("missing asset".into()))?;
    let objects = horizon_storage::ObjectStore::new(ctx.config.object_pool(&ctx.paths));
    let obj_path = download_update_asset(&dl, &objects, &asset).await?;
    let target = apply_update(&obj_path, &asset.sha256)?;
    let im = ctx.open_manager()?;
    let _ = im.registry.audit(
        "updater",
        "apply",
        &json!({"version": check.latest_version, "target": target.to_string_lossy(), "sha256": asset.sha256}),
    );
    if ctx.json {
        ctx.print_json(&json!({"updated": true, "version": check.latest_version, "target": target, "sha256": asset.sha256}))?;
    } else {
        println!("updated HORIZON to {} at {}", check.latest_version, target.display());
    }
    Ok(())
}
