mod cmd_content;
mod cmd_instance;
mod cmd_launch;
mod cmd_system;
mod util;

use clap::{Args, Parser, Subcommand};
use horizon_core::error::{HorizonError, Result};
use std::path::PathBuf;
use util::CliContext;

#[derive(Parser)]
#[command(
    name = "horizon",
    version,
    about = "HORIZON CLI – commercial Minecraft Java + Fabric launcher for Linux with distributed instance storage"
)]
struct Cli {
    /// Machine-readable JSON output where supported
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Debug, Clone)]
pub struct LaunchArgs {
    pub instance: String,
    /// Return immediately; the game keeps running independently of the terminal
    #[arg(long)]
    pub detach: bool,
    /// Force compatibility mode (symlink workspace + encrypted staging)
    #[arg(long, conflicts_with = "fuse")]
    pub compat: bool,
    /// Force FUSE mode (fail instead of falling back)
    #[arg(long)]
    pub fuse: bool,
    /// Print the redacted launch command without starting anything
    #[arg(long)]
    pub dry_run: bool,
    /// Enter this singleplayer world directly (`--quickPlaySingleplayer`)
    #[arg(long)]
    pub quick_play_singleplayer: Option<String>,
    /// Force the game window size, e.g. 854x480
    #[arg(long)]
    pub resolution: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Overall HORIZON status
    Status,
    /// Instance lifecycle
    Instance {
        #[command(subcommand)]
        cmd: InstanceCmd,
    },
    /// Distributed storage management
    Storage {
        #[command(subcommand)]
        cmd: StorageCmd,
    },
    /// Virtual Filesystem status and recovery
    Vfs {
        #[command(subcommand)]
        cmd: VfsCmd,
    },
    /// Launch Minecraft from an instance
    Launch(LaunchArgs),
    /// Detached process sessions
    Process {
        #[command(subcommand)]
        cmd: ProcessCmd,
    },
    /// Minecraft version engine
    Minecraft {
        #[command(subcommand)]
        cmd: MinecraftCmd,
    },
    /// Fabric Loader engine
    Fabric {
        #[command(subcommand)]
        cmd: FabricCmd,
    },
    /// Modrinth .mrpack import/export
    Modpack {
        #[command(subcommand)]
        cmd: ModpackCmd,
    },
    /// Fabric mod manager
    Mod {
        #[command(subcommand)]
        cmd: ModCmd,
    },
    /// Resource packs
    Resource {
        #[command(subcommand)]
        cmd: ResourceCmd,
    },
    /// Shader packs
    Shader {
        #[command(subcommand)]
        cmd: ShaderCmd,
    },
    /// World saves
    World {
        #[command(subcommand)]
        cmd: WorldCmd,
    },
    /// Microsoft authentication
    Auth {
        #[command(subcommand)]
        cmd: AuthCmd,
    },
    /// HLOG diagnostics
    Logs {
        #[command(subcommand)]
        cmd: LogsCmd,
    },
    /// Commercial license
    License {
        #[command(subcommand)]
        cmd: LicenseCmd,
    },
    /// Signed self-update
    Update {
        #[command(subcommand)]
        cmd: UpdateCmd,
    },
    /// Configuration
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Environment and integrity diagnostics
    Doctor,
    /// Internal: detached supervisor entry point
    #[command(name = "_supervise", hide = true)]
    Supervise { spec: PathBuf },
}

#[derive(Subcommand)]
enum InstanceCmd {
    Create {
        name: String,
        #[arg(long)]
        minecraft: Option<String>,
        #[arg(long, default_value = "fabric")]
        loader: String,
        #[arg(long, default_value = "latest")]
        loader_version: String,
        #[arg(long, default_value_t = 4096)]
        ram: u64,
        #[arg(long = "jvm-arg")]
        jvm_args: Vec<String>,
        #[arg(long = "root", value_name = "KIND=PATH")]
        roots: Vec<String>,
        /// Create the instance with independent per-component stores (always the default)
        #[arg(long)]
        distributed: bool,
    },
    List,
    Info { name: String },
    Clone { source: String, target: String },
    Delete {
        name: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        keep_stores: bool,
    },
    Backup { name: String },
    Restore {
        name: String,
        backup: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    Migrate {
        name: String,
        #[arg(long)]
        minecraft: String,
        #[arg(long)]
        loader_version: Option<String>,
    },
    Set {
        name: String,
        #[arg(long)]
        ram: Option<u64>,
        #[arg(long = "jvm-arg", num_args = 0..)]
        jvm_args: Option<Vec<String>>,
        #[arg(long)]
        java: Option<PathBuf>,
        #[arg(long, conflicts_with = "java")]
        default_java: bool,
    },
}

#[derive(Subcommand)]
enum StorageCmd {
    Locations,
    Verify,
    Relocate {
        component: String,
        destination: PathBuf,
    },
    RebuildIndex,
    Recover,
    Gc {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum VfsCmd {
    List,
    Status { selector: Option<String> },
    Unmount { selector: String },
    Recover { selector: Option<String> },
}

#[derive(Subcommand)]
enum ProcessCmd {
    List,
    Status { session: String },
    Attach {
        session: String,
        #[arg(long)]
        from_start: bool,
    },
    Stop {
        session: String,
        #[arg(long)]
        force: bool,
    },
    Logs {
        session: String,
        #[arg(long)]
        from_start: bool,
    },
    Recover,
}

#[derive(Subcommand)]
enum MinecraftCmd {
    Versions {
        #[arg(long = "type", default_value = "release")]
        version_type: String,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        refresh: bool,
    },
    Info {
        version: String,
    },
    Install {
        version: String,
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum FabricCmd {
    Versions {
        minecraft: String,
    },
    Install {
        minecraft: String,
        #[arg(long, default_value = "latest")]
        loader: String,
        #[arg(long)]
        instance: Option<String>,
    },
}

#[derive(Subcommand)]
enum ModpackCmd {
    Import {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    Export {
        instance: String,
        file: PathBuf,
        #[arg(long)]
        include_worlds: bool,
    },
}

#[derive(Subcommand)]
enum ModCmd {
    List {
        #[arg(long)]
        instance: String,
    },
    Install {
        file: PathBuf,
        #[arg(long)]
        instance: String,
    },
    InstallModrinth {
        project: String,
        #[arg(long)]
        instance: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        with_deps: bool,
    },
    InstallCurseforge {
        mod_id: u64,
        #[arg(long)]
        instance: String,
        #[arg(long)]
        file: Option<u64>,
        #[arg(long)]
        with_deps: bool,
    },
    Search {
        query: String,
        #[arg(long)]
        instance: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    Remove {
        selector: String,
        #[arg(long)]
        instance: String,
    },
    Enable {
        selector: String,
        #[arg(long)]
        instance: String,
    },
    Disable {
        selector: String,
        #[arg(long)]
        instance: String,
    },
    Update {
        selector: String,
        #[arg(long)]
        instance: String,
    },
    Deps {
        #[arg(long)]
        instance: String,
    },
    Info {
        selector: String,
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum ResourceCmd {
    Install {
        file: PathBuf,
        #[arg(long)]
        instance: String,
    },
    List {
        #[arg(long)]
        instance: String,
    },
    Remove {
        selector: String,
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum ShaderCmd {
    Install {
        file: PathBuf,
        #[arg(long)]
        instance: String,
    },
    List {
        #[arg(long)]
        instance: String,
    },
    Remove {
        selector: String,
        #[arg(long)]
        instance: String,
    },
}

#[derive(Subcommand)]
enum WorldCmd {
    List {
        #[arg(long)]
        instance: String,
    },
    Import {
        source: PathBuf,
        #[arg(long)]
        instance: String,
        #[arg(long)]
        name: Option<String>,
    },
    Export {
        folder: String,
        destination: PathBuf,
        #[arg(long)]
        instance: String,
    },
    Delete {
        folder: String,
        #[arg(long)]
        instance: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AuthCmd {
    Login {
        #[arg(long)]
        client_id: Option<String>,
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Open the authorization URL in the default browser
        #[arg(long)]
        open: bool,
    },
    Status,
    Refresh,
    Logout,
    /// Diagnose operator configuration for real Microsoft login (no secrets printed)
    Check {
        /// Skip network reachability probes
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Subcommand)]
enum LogsCmd {
    List,
    Analyze {
        #[arg(long, default_value = "latest")]
        session: String,
        #[arg(long)]
        password: Option<String>,
    },
    Decode {
        file: PathBuf,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Export {
        #[arg(long, default_value = "latest")]
        session: String,
        #[arg(long, default_value = "text")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        redact: bool,
        #[arg(long)]
        password: Option<String>,
    },
    Redact {
        file: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        new_password: Option<String>,
    },
    AiExport {
        #[arg(long, default_value = "latest")]
        session: String,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Explicit consent to export redacted diagnostics to an external agent
        #[arg(long)]
        consent: bool,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, default_value_t = 5000)]
        max_records: usize,
        #[arg(long)]
        no_personal_redaction: bool,
    },
}

#[derive(Subcommand)]
enum LicenseCmd {
    Activate { key: String },
    Status,
    Validate,
    Renew,
    Deactivate,
    MachineId,
}

#[derive(Subcommand)]
enum UpdateCmd {
    Check {
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long)]
        url: Option<String>,
    },
    Apply {
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Get { key: String },
    Set { key: String, value: String },
    List,
}

async fn dispatch(ctx: &CliContext, command: Commands) -> Result<()> {
    match command {
        Commands::Supervise { .. } => unreachable!("handled in main"),
        Commands::Status => cmd_instance::cmd_status(ctx),
        Commands::Doctor => cmd_instance::cmd_doctor(ctx),
        Commands::Config { cmd } => cmd_instance::cmd_config(ctx, cmd),
        Commands::Instance { cmd } => cmd_instance::cmd_instance(ctx, cmd).await,
        Commands::Storage { cmd } => cmd_instance::cmd_storage(ctx, cmd),
        Commands::Vfs { cmd } => cmd_launch::cmd_vfs(ctx, cmd),
        Commands::Launch(args) => cmd_launch::cmd_launch(ctx, args).await,
        Commands::Process { cmd } => cmd_launch::cmd_process(ctx, cmd),
        Commands::Minecraft { cmd } => cmd_content::cmd_minecraft(ctx, cmd).await,
        Commands::Fabric { cmd } => cmd_content::cmd_fabric(ctx, cmd).await,
        Commands::Modpack { cmd } => cmd_content::cmd_modpack(ctx, cmd).await,
        Commands::Mod { cmd } => cmd_content::cmd_mod(ctx, cmd).await,
        Commands::Resource { cmd } => cmd_content::cmd_resource(ctx, cmd),
        Commands::Shader { cmd } => cmd_content::cmd_shader(ctx, cmd),
        Commands::World { cmd } => cmd_content::cmd_world(ctx, cmd),
        Commands::Auth { cmd } => cmd_system::cmd_auth(ctx, cmd).await,
        Commands::Logs { cmd } => cmd_system::cmd_logs(ctx, cmd),
        Commands::License { cmd } => cmd_system::cmd_license(ctx, cmd).await,
        Commands::Update { cmd } => cmd_system::cmd_update(ctx, cmd).await,
    }
}

fn main() {
    let cli = Cli::parse();
    if let Commands::Supervise { spec } = &cli.command {
        if let Err(e) = horizon_supervisor::run_supervisor(spec) {
            eprintln!("horizon supervisor error: {e}");
            std::process::exit(1);
        }
        return;
    }
    let ctx = match CliContext::discover(cli.json) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start async runtime: {e}");
            std::process::exit(1);
        }
    };
    match rt.block_on(dispatch(&ctx, cli.command)) {
        Ok(()) => {}
        Err(e) => {
            if ctx.json {
                let code = error_exit_code(&e);
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e.to_string(), "exit_code": code})
                );
                std::process::exit(code);
            } else {
                eprintln!("error: {e}");
                std::process::exit(error_exit_code(&e));
            }
        }
    }
}

fn error_exit_code(e: &HorizonError) -> i32 {
    match e {
        HorizonError::LicenseRequired(_) => 3,
        HorizonError::License(_) => 4,
        HorizonError::Locked(_) => 5,
        HorizonError::NotFound(_) => 6,
        HorizonError::Security(_) => 7,
        _ => 1,
    }
}
