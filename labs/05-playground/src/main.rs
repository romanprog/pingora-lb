use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(ValueEnum, Clone, Copy, Debug)]
enum OutputFormat {
    Text,
    Json,
}

/// Sandbox CLI demonstrating global flags and subcommands
#[derive(Parser, Debug)]
#[command(name = "sandbox-cli", version, about)]
struct Cli {
    /// Global flag: can be passed before OR after any subcommand
    #[arg(short, long, global = true, default_value_t = false)]
    verbose: bool,

    /// Global output format (`text` or `json`)
    #[arg(short, long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    output: OutputFormat,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 1. Unit variant: command with NO extra arguments (`sandbox-cli ping`)
    Ping,

    /// 2. Struct variant: command with inline arguments (`sandbox-cli serve -p 9000`)
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value_t = 8080)]
        port: u16,

        /// Number of worker threads
        #[arg(short, long, default_value_t = 4)]
        workers: usize,
    },

    /// 3. Tuple variant: delegates to a separate struct with nested subcommands (`sandbox-cli cache ...`)
    Cache(CacheCommand),
}

#[derive(Args, Debug)]
struct CacheCommand {
    /// Bucket name for cache operations
    #[arg(long, default_value = "origin-cache")]
    bucket: String,

    #[command(subcommand)]
    action: CacheAction,
}

#[derive(Subcommand, Debug)]
enum CacheAction {
    /// Show cache statistics
    Stats,

    /// Purge specific tenant from cache
    Purge {
        /// Tenant UUID
        #[arg(long)]
        tenant: String,

        /// Simulate purge without deleting data
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    println!(
        "[Global] verbose={}, output={:?}",
        cli.verbose, cli.output
    );

    match cli.command {
        // 1. Unit variant match
        Commands::Ping => {
            println!("[Ping] Pong! (no command-specific args)");
        }

        // 2. Struct variant match (unpacks fields directly)
        Commands::Serve { port, workers } => {
            println!("[Serve] Starting on port {port} with {workers} workers");
        }

        // 3. Tuple variant match (unpacks `CacheCommand` struct)
        Commands::Cache(cache_cmd) => {
            match cache_cmd.action {
                CacheAction::Stats => {
                    println!("[Cache::Stats] Bucket: {}", cache_cmd.bucket);
                }
                CacheAction::Purge { tenant, dry_run } => {
                    println!(
                        "[Cache::Purge] Bucket: {}, Tenant: {tenant}, dry_run: {dry_run}",
                        cache_cmd.bucket
                    );
                }
            }
        }
    }
}