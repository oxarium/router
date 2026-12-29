//! Integration tests against a real Postgres 18 (Docker), a fake control
//! plane over mTLS and a fake agent wake endpoint.
//!
//! `cargo test --test integration [-- <name filter>...]`. Containers are
//! named `oxarium-router-test-<pid>-<n>` and removed at the end of the run,
//! also when a test fails or the run is interrupted. Set
//! `OXARIUM_TEST_LOG=debug` to see the router's logs.

// A test binary (custom harness): panics and output are how it reports.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout, clippy::print_stderr)]

mod apps;
mod auth;
mod control;
mod data;
mod harness;
mod memory;
mod pooling;
mod rest;
mod robustness;
mod rotation;
mod wake;

use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use harness::{Env, TestResult};

type TestFn = fn(Arc<Env>) -> Pin<Box<dyn Future<Output = TestResult> + Send>>;

macro_rules! tests {
    ($($path:path),* $(,)?) => {
        vec![$((stringify!($path), (|env| Box::pin($path(env))) as TestFn)),*]
    };
}

fn all_tests() -> Vec<(&'static str, TestFn)> {
    tests![
        auth::scram_success_and_failure,
        auth::enumeration_resistance,
        auth::unknown_database_and_options,
        auth::ssl_and_gss_requests_are_declined,
        auth::code_that_insists_on_tls,
        auth::tls_waits_until_its_port_is_free,
        auth::per_database_client_cap,
        pooling::transaction_pooling_many_clients,
        pooling::tracked_parameters_follow_the_client,
        pooling::untracked_set_does_not_leak,
        pooling::session_clients_are_capped,
        pooling::prepared_statements_reprepared_on_another_server,
        pooling::statement_names_do_not_collide,
        pooling::a_statement_without_a_name_is_never_another_clients,
        pooling::a_client_that_holds_a_lock_keeps_its_connection,
        pooling::a_client_that_listens_hears_what_is_said,
        pooling::session_mode_discard_all,
        pooling::cancel_in_transaction_mode,
        pooling::cancel_in_session_mode,
        pooling::no_cross_client_cancel,
        pooling::queue_timeout,
        pooling::idle_server_connections_close,
        robustness::disconnect_mid_transaction_rolls_back,
        robustness::goodbye_leaves_nothing_with_the_client,
        robustness::stopping_cuts_no_transaction,
        robustness::replacing_a_router_cuts_no_transaction,
        robustness::disconnect_mid_query_discards,
        robustness::slow_auth_timeout,
        robustness::oversize_startup,
        robustness::oversize_message_and_large_streams,
        robustness::control_plane_down_keeps_snapshot,
        robustness::routes_update_while_connected,
        robustness::session_expiry,
        robustness::upstream_change_ends_session_clients,
        robustness::reports_and_health,
        robustness::traffic_control,
        rotation::the_old_password_works_until_the_restart_is_through,
        rotation::an_immediate_rotation_ends_the_old_connections,
        rotation::the_old_password_ends_on_time_without_the_control_plane,
        rotation::the_upstream_key_changes_in_either_order,
        rotation::a_held_handshake_does_not_outlive_a_revocation,
        memory::a_large_bind_streams_and_a_large_parse_is_refused,
        memory::one_address_gets_half_then_a_quarter_of_what_is_free,
        memory::a_held_message_needs_progress_and_nobody_waits_for_ever,
        memory::statement_names_are_cut_where_postgres_cuts_them,
        memory::a_full_statement_share_ends_the_one_that_asks_without_stopping_the_pool,
        memory::a_large_message_keeps_its_place_while_it_waits_for_its_share,
        memory::large_inserts_of_600_clients_never_stop_the_pool,
        control::trusted_console,
        control::relay_tunnel,
        control::refused_client_certificates,
        control::relay_encryption_requests_are_declined,
        control::platform_role_trusted_only,
        data::two_logins_on_the_data_listener_only,
        data::data_cancel_timeouts_and_cap,
        data::a_data_write_as_the_router_decides_is_answered_or_never_ran,
        data::replacing_a_router_cuts_no_data_request,
        wake::wake_and_coalescing,
        wake::wake_errors,
        wake::hold_during_restoring,
        wake::wake_outlasts_agent_restart,
        // The last ones: while the routes have an app, a user without a ref waits (crate::apps).
        apps::two_apps_with_the_same_names_never_meet,
        apps::an_address_that_changed_hands_waits_for_its_routes,
        apps::an_app_may_be_faster_than_its_route,
        apps::an_apps_login_works_at_its_own_address_only,
        apps::another_database_and_a_wrong_password,
        apps::a_cancel_reaches_its_own_query_only,
        apps::a_rotation_and_a_removed_app,
        apps::an_app_has_no_more_connections_than_its_role,
        apps::the_agent_may_be_away_for_a_moment,
        rest::an_apps_own_setting_is_never_lost,
        rest::a_session_that_rests_goes_on_as_it_was,
        rest::what_a_session_holds_keeps_its_connection,
        rest::a_result_that_changed_is_said_as_postgres_says_it,
        rest::a_cancel_finds_its_session_after_a_rest,
        rest::a_session_that_wakes_waits_for_a_place,
        rest::a_place_that_is_not_free_yet_is_waited_for,
        rest::many_sessions_share_few_connections,
        rest::a_session_rests_through_a_restart,
        rest::an_apps_extensions_leave_nothing_unseen,
        rest::a_session_that_rests_wakes_its_instance,
        rest::sessions_that_rest_count_for_an_apps_limit,
        rest::an_apps_next_session_has_its_new_defaults,
    ]
}

/// Measurements too long for every push, run with `--ignored` (bench.yml).
fn ignored_tests() -> Vec<(&'static str, TestFn)> {
    tests![robustness::replacement_table, data::data_replacement_table]
}

fn main() -> ExitCode {
    oxarium_router_testkit::init_crypto();
    if let Ok(level) = std::env::var("OXARIUM_TEST_LOG") {
        let level = level.parse().unwrap_or(tracing::Level::DEBUG);
        tracing_subscriber::fmt().with_max_level(level).with_test_writer().init();
    }
    let filters: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let ignored = std::env::args().any(|a| a == "--ignored");
    let tests: Vec<_> = if ignored { ignored_tests() } else { all_tests() }
        .into_iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    if std::env::args().any(|a| a == "--list") {
        for (name, _) in &tests {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    let prefix = format!("{}{}-", oxarium_router_testkit::docker::NAME_PREFIX, std::process::id());
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() else {
        return ExitCode::FAILURE;
    };
    let failed = rt.block_on(async {
        let cleanup_prefix = prefix.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                oxarium_router_testkit::docker::remove_leftovers_sync(&cleanup_prefix);
                std::process::exit(130);
            }
        });
        println!("setting up Postgres 18 and the fake control plane…");
        let env = match Env::setup().await {
            Ok(e) => e,
            Err(e) => {
                println!("setup failed: {e}");
                return 1;
            }
        };
        let mut failed = 0;
        println!("running {} tests", tests.len());
        for (name, f) in &tests {
            let started = Instant::now();
            let fut = f(env.clone());
            let result = match tokio::time::timeout(Duration::from_secs(180), tokio::spawn(fut)).await {
                Ok(Ok(r)) => r,
                Ok(Err(join)) => Err(format!("panicked: {join}")),
                Err(_) => Err("timed out".to_owned()),
            };
            match result {
                Ok(()) => println!("test {name} ... ok ({:.1}s)", started.elapsed().as_secs_f64()),
                Err(e) => {
                    failed += 1;
                    println!("test {name} ... FAILED ({:.1}s)\n    {e}", started.elapsed().as_secs_f64());
                }
            }
        }
        println!(
            "\ntest result: {}. {} passed; {failed} failed",
            if failed == 0 { "ok" } else { "FAILED" },
            tests.len() - failed
        );
        drop(env);
        failed
    });
    drop(rt);
    oxarium_router_testkit::docker::remove_leftovers_sync(&prefix);
    if failed == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
