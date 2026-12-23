//! `oxarium-router [serve|healthcheck|version]`

use std::process::ExitCode;

use oxarium_router::config::{Config, ProcessEnv};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn init_tracing(config: &Config) {
    let builder = tracing_subscriber::fmt().with_max_level(config.log_level).with_target(false);
    if config.log_json {
        builder.json().flatten_event(true).with_current_span(false).init();
    } else {
        builder.init();
    }
}

/// Raises the open-file soft limit to the hard limit (one descriptor per
/// client and per server connection).
fn raise_nofile() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut limit = getrlimit(Resource::Nofile);
    if let Some(max) = limit.maximum
        && limit.current.is_none_or(|c| c < max)
    {
        limit.current = Some(max);
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

fn runtime(workers: Option<usize>) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all().thread_name("oxarium-router");
    if let Some(n) = workers {
        builder.worker_threads(n);
    }
    builder.build()
}

fn serve() -> ExitCode {
    let config = match Config::from_env(&ProcessEnv) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("configuration error: {e}\n").as_bytes());
            return ExitCode::from(2);
        }
    };
    init_tracing(&config);
    raise_nofile();
    let rt = match runtime(config.worker_threads) {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the runtime");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        let listeners = match oxarium_router::Listeners::bind(&config).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "cannot bind the listeners");
                return ExitCode::FAILURE;
            }
        };
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            node_id = %config.node_id,
            instance_id = %config.instance_id,
            pg = %config.pg_listen,
            control = %config.control_listen,
            health = %config.health_listen,
            memory_bytes = config.memory_bytes,
            max_client_connections = config.max_client_connections,
            buffer_budget_bytes = config.buffer_budget_bytes,
            "oxarium-router starting"
        );
        for w in &config.warnings {
            tracing::warn!("{w}");
        }
        let router = oxarium_router::start(config, listeners);
        wait_for_signal().await;
        tracing::info!("shutting down");
        oxarium_router::shutdown(&router).await;
        ExitCode::SUCCESS
    })
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        _ => std::future::pending::<()>().await,
    }
}

fn healthcheck() -> ExitCode {
    let addr = std::env::var("OXARIUM_ROUTER_HEALTH_LISTEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(std::net::SocketAddr::from(([127, 0, 0, 1], 9432)));
    let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
        return ExitCode::FAILURE;
    };
    if rt.block_on(oxarium_router::listener::healthcheck(addr)) { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    match arg.as_deref() {
        None | Some("serve") => serve(),
        Some("healthcheck") => healthcheck(),
        Some("version" | "--version" | "-V") => {
            let _ = std::io::Write::write_all(
                &mut std::io::stdout(),
                concat!("oxarium-router ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
            );
            ExitCode::SUCCESS
        }
        Some(other) => {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("unknown command `{other}`; usage: oxarium-router [serve|healthcheck|version]\n").as_bytes(),
            );
            ExitCode::from(2)
        }
    }
}
