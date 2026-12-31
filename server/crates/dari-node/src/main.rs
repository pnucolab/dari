use std::path::Path;

use dari_node::config::{self, Role};
use dari_node::{apicall, cli, clientcert, enroll, labd, ops, relay, scratch, sudofwd};

const USAGE: &str = "usage: dari-node <labd | ops [--role compute|storage] | sudo-forward | scratch-purge | ldap-relay | client-cert | enroll | api <GET|POST> <path> | nfssudo …>";

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false);
    // under systemd the journal adds its own timestamps
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

fn block_on<F: std::future::Future<Output = anyhow::Result<()>>>(f: F) -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("dari-node: {e}");
            return 1;
        }
    };
    match rt.block_on(f) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("{e:#}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let argv0 = args
        .first()
        .and_then(|a| Path::new(a).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if argv0 == "nfssudo" {
        std::process::exit(cli::main(&args[1..]));
    }
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    if sub == "nfssudo" {
        std::process::exit(cli::main(&args[2..]));
    }
    init_tracing();
    let code = match sub {
        "labd" => block_on(labd::run()),
        "ops" => {
            let explicit = match args.get(2).map(String::as_str) {
                None => None,
                Some("--role") => match args.get(3).and_then(|r| Role::parse(r)) {
                    Some(r) => Some(r),
                    None => {
                        eprintln!("{USAGE}");
                        std::process::exit(2);
                    }
                },
                Some(_) => {
                    eprintln!("{USAGE}");
                    std::process::exit(2);
                }
            };
            match config::detect_role(explicit) {
                Ok(role) => block_on(ops::run(role)),
                Err(e) => {
                    tracing::error!("{e:#}");
                    1
                }
            }
        }
        "sudo-forward" => block_on(sudofwd::run()),
        "ldap-relay" => block_on(relay::run()),
        "client-cert" => block_on(clientcert::run()),
        "enroll" => block_on(enroll::run()),
        "api" => match (args.get(2), args.get(3), args.len()) {
            (Some(method), Some(path), 4) => block_on(apicall::run(method, path)),
            _ => {
                eprintln!("{USAGE}");
                2
            }
        },
        "scratch-purge" => match scratch::run() {
            Ok(()) => 0,
            Err(e) => {
                tracing::error!("{e:#}");
                1
            }
        },
        "--version" | "version" => {
            println!("dari-node {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}
