use clap::{Parser, Subcommand};
use horizon_core::fsutil;
use horizon_crypto::sign::Keypair;
use horizon_license_server::{bind, serve_http, LicenseServer, ServerOptions};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "horizon-license-server", version, about = "HORIZON commercial licensing backend")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 key pair (private key file + public key printed)
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Issue a license key in the database
    Issue {
        #[arg(long)]
        db: PathBuf,
        /// License key (generated when omitted)
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        holder: String,
        #[arg(long, default_value = "commercial")]
        edition: String,
        #[arg(long, default_value_t = 365)]
        days: i64,
        #[arg(long, default_value_t = 3)]
        max_devices: u32,
        #[arg(long = "feature")]
        features: Vec<String>,
    },
    /// Revoke a license (and deactivate its devices)
    Revoke {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        id: Option<String>,
    },
    /// List licenses
    List {
        #[arg(long)]
        db: PathBuf,
    },
    /// List devices of a license
    Devices {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        license_id: String,
    },
    /// Run the licensing HTTP API (put behind a TLS 1.3 reverse proxy in production)
    Serve {
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        #[arg(long, default_value = "HORIZON Licensing")]
        issuer: String,
        #[arg(long, default_value_t = 72)]
        offline_grace_hours: u64,
        #[arg(long, default_value_t = 365)]
        default_days: i64,
        #[arg(long, default_value_t = 3)]
        default_max_devices: u32,
        #[arg(long)]
        webhook_secret_file: Option<PathBuf>,
    },
    /// Sign an update manifest payload into a horizon-update-v1 envelope
    SignUpdateManifest {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Print the public key for a private key file
    PublicKey {
        #[arg(long)]
        key_file: PathBuf,
    },
}

fn load_keypair(path: &PathBuf) -> Keypair {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("error: cannot read key file {}: {e}", path.display());
        std::process::exit(1);
    });
    Keypair::from_secret_base64(raw.trim()).unwrap_or_else(|e| {
        eprintln!("error: invalid private key: {e}");
        std::process::exit(1);
    })
}

fn main() {
    let cli = Cli::parse();
    let result: Result<(), String> = match cli.command {
        Commands::Keygen { out_dir } => (|| {
            fsutil::ensure_private_dir(&out_dir).map_err(|e| e.to_string())?;
            let kp = Keypair::generate();
            let priv_path = out_dir.join("license-server.key");
            let pub_path = out_dir.join("license-server.pub");
            fsutil::write_private_file(&priv_path, kp.secret_base64().as_bytes())
                .map_err(|e| e.to_string())?;
            fsutil::write_private_file(&pub_path, kp.public().to_base64().as_bytes())
                .map_err(|e| e.to_string())?;
            println!("private key: {}", priv_path.display());
            println!("public key:  {}", pub_path.display());
            println!("public key (base64): {}", kp.public().to_base64());
            println!("Configure clients with: horizon config set license.public_key {}", kp.public().to_base64());
            Ok(())
        })(),
        Commands::Issue { db, key, holder, edition, days, max_devices, features } => (|| {
            let kp = Keypair::generate(); // signing key is not needed for DB-only issue
            let server = LicenseServer::open(&db.to_string_lossy(), kp, ServerOptions::default())
                .map_err(|e| e.to_string())?;
            let (license_key, row) = server
                .issue_license(key.as_deref(), &holder, &edition, days, max_devices, features)
                .map_err(|e| e.to_string())?;
            println!("license_id:  {}", row.id);
            println!("license_key: {license_key}");
            println!("holder:      {}", row.holder);
            println!("edition:     {}", row.edition);
            println!("expires_at:  {} ({})", row.expires_at, horizon_core::time::format_unix(row.expires_at));
            println!("max_devices: {}", row.max_devices);
            Ok(())
        })(),
        Commands::Revoke { db, key, id } => (|| {
            let kp = Keypair::generate();
            let server = LicenseServer::open(&db.to_string_lossy(), kp, ServerOptions::default())
                .map_err(|e| e.to_string())?;
            let row = server
                .revoke_license(key.as_deref(), id.as_deref())
                .map_err(|e| e.to_string())?;
            println!("revoked license {} (holder: {})", row.id, row.holder);
            Ok(())
        })(),
        Commands::List { db } => (|| {
            let kp = Keypair::generate();
            let server = LicenseServer::open(&db.to_string_lossy(), kp, ServerOptions::default())
                .map_err(|e| e.to_string())?;
            for l in server.list_licenses().map_err(|e| e.to_string())? {
                println!(
                    "{} | {} | {} | {} | expires {} | devices max {} | {}",
                    l.id,
                    l.holder,
                    l.edition,
                    l.product,
                    horizon_core::time::format_unix(l.expires_at),
                    l.max_devices,
                    if l.revoked { "REVOKED" } else { "active" }
                );
            }
            Ok(())
        })(),
        Commands::Devices { db, license_id } => (|| {
            let kp = Keypair::generate();
            let server = LicenseServer::open(&db.to_string_lossy(), kp, ServerOptions::default())
                .map_err(|e| e.to_string())?;
            for d in server.list_devices(&license_id).map_err(|e| e.to_string())? {
                println!(
                    "{} | {} | {} | activated {} | last check {} | {}",
                    d.license_id,
                    d.device_id,
                    d.device_name.unwrap_or_else(|| "-".into()),
                    horizon_core::time::format_unix(d.activated_at),
                    d.last_check_at.map(horizon_core::time::format_unix).unwrap_or_else(|| "-".into()),
                    if d.active { "active" } else { "deactivated" }
                );
            }
            Ok(())
        })(),
        Commands::Serve {
            db,
            key_file,
            listen,
            issuer,
            offline_grace_hours,
            default_days,
            default_max_devices,
            webhook_secret_file,
        } => (|| {
            let keypair = load_keypair(&key_file);
            let webhook_secret = match &webhook_secret_file {
                Some(p) => Some(fs::read(p).map_err(|e| format!("cannot read webhook secret: {e}"))?),
                None => None,
            };
            let public_key = keypair.public().to_base64();
            let opts = ServerOptions {
                issuer,
                offline_grace_hours,
                default_days,
                default_max_devices,
                webhook_secret,
            };
            let server = LicenseServer::open(&db.to_string_lossy(), keypair, opts)
                .map_err(|e| e.to_string())?;
            let http = bind(&listen).map_err(|e| e.to_string())?;
            println!("HORIZON license server listening on http://{listen}");
            println!("public key: {public_key}");
            println!("TLS: terminate TLS 1.3 with a reverse proxy in production; clients enforce TLS 1.3");
            serve_http(http, Arc::new(server));
            Ok(())
        })(),
        Commands::SignUpdateManifest { key_file, input, output } => (|| {
            let keypair = load_keypair(&key_file);
            let payload = fs::read(&input).map_err(|e| format!("cannot read input: {e}"))?;
            let server = LicenseServer::open(":memory:", keypair.clone(), ServerOptions::default())
                .map_err(|e| e.to_string())?;
            let envelope = server.sign_update_payload(&payload, &keypair);
            if envelope.get("error").is_some() {
                return Err(format!("cannot sign update manifest: {}", envelope["error"]));
            }
            let text = serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())?;
            match output {
                Some(path) => {
                    fsutil::atomic_write(&path, text.as_bytes()).map_err(|e| e.to_string())?;
                    println!("signed update manifest written to {}", path.display());
                }
                None => println!("{text}"),
            }
            Ok(())
        })(),
        Commands::PublicKey { key_file } => (|| {
            let kp = load_keypair(&key_file);
            println!("{}", kp.public().to_base64());
            Ok(())
        })(),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
