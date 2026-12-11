//! Supervisor tests: persistent slot, timeout kill and restart gating.
//! Gated on bubblewrap + user namespaces, exactly like the proxy e2e tests.

use hydra_request_checkers::{CheckerSupervisor, Runtime, SpawnOptions, SupervisorError};
use std::os::unix::fs::DirBuilderExt;
use std::time::Duration;

fn bwrap_python_available() -> bool {
    // A cheap synchronous probe would block; the async probe below mirrors the
    // proxy's gating. Presence of both binaries is the practical check.
    std::path::Path::new("/usr/bin/bwrap").is_file()
        && std::path::Path::new("/usr/bin/python3").is_file()
}

fn options(state: &std::path::Path, script: &std::path::Path) -> SpawnOptions {
    SpawnOptions {
        script: script.to_path_buf(),
        state: state.to_path_buf(),
        runtime: Runtime::Python,
    }
}

/// A checker that sleeps on "timeout" input: proves the deadline produces a
/// typed TimedOut and the worker is killed (the next decision spawns fresh).
#[tokio::test]
async fn supervisor_enforces_deadline_and_reports_timeout() {
    if !bwrap_python_available() {
        eprintln!("Skipping: bubblewrap/python3 unavailable.");
        return;
    }
    let root = std::env::temp_dir().join(format!("hrc-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let script = root.join("check.py");
    std::fs::write(
        &script,
        r#"
import time
def check(request):
    if request == b'timeout':
        time.sleep(5)
    return request == b'ok'
"#,
    )
    .unwrap();
    let state = root.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let opts = options(&state, &script);
    let supervisor = CheckerSupervisor::new();

    // Persistent slot: two healthy decisions reuse one worker.
    assert!(
        supervisor
            .decide(&opts, b"ok", Duration::from_secs(3))
            .await
            .unwrap()
    );
    assert!(
        supervisor
            .decide(&opts, b"ok", Duration::from_secs(3))
            .await
            .unwrap()
    );

    // Deadline: 50 ms against a 5 s sleep.
    let error = supervisor
        .decide(&opts, b"timeout", Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::TimedOut, "{error:?}");

    // Immediately after a failure the slot serves the restart gate.
    let error = supervisor
        .decide(&opts, b"ok", Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::Restarting);

    // After the restart delay the worker recovers.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        supervisor
            .decide(&opts, b"ok", Duration::from_secs(3))
            .await
            .unwrap()
    );

    std::fs::remove_dir_all(root).unwrap();
}

/// An exception in `check` kills the worker: typed WorkerExited, restart gate.
#[tokio::test]
async fn supervisor_reports_worker_exit_on_exception() {
    if !bwrap_python_available() {
        eprintln!("Skipping: bubblewrap/python3 unavailable.");
        return;
    }
    let root = std::env::temp_dir().join(format!("hrc-exit-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let script = root.join("check.py");
    std::fs::write(&script, "def check(request):\n    raise ValueError()\n").unwrap();
    let state = root.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let opts = options(&state, &script);
    let supervisor = CheckerSupervisor::new();
    let error = supervisor
        .decide(&opts, b"anything", Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::WorkerExited, "{error:?}");
    std::fs::remove_dir_all(root).unwrap();
}

/// A missing sandbox interpreter is a typed spawn failure, never a panic.
#[tokio::test]
async fn missing_sandbox_is_typed_spawn_failure() {
    if std::path::Path::new("/usr/bin/bwrap").is_file() {
        eprintln!("Skipping: bwrap exists, cannot simulate absence.");
        return;
    }
    let root = std::env::temp_dir().join(format!("hrc-spawn-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let script = root.join("check.py");
    std::fs::write(&script, "def check(request):\n    return True\n").unwrap();
    let opts = options(&root, &script);
    let supervisor = CheckerSupervisor::new();
    let error = supervisor
        .decide(&opts, b"x", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::SpawnFailed);
    std::fs::remove_dir_all(root).unwrap();
}

/// Concurrent decisions on one supervisor: exactly one wins the slot, the
/// other is told Busy (never queued, never double-spent).
#[tokio::test]
async fn concurrent_decisions_never_share_the_slot() {
    if !bwrap_python_available() {
        eprintln!("Skipping: bubblewrap/python3 unavailable.");
        return;
    }
    let root = std::env::temp_dir().join(format!("hrc-busy-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let script = root.join("check.py");
    std::fs::write(&script, "def check(request):\n    return True\n").unwrap();
    let state = root.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let opts = options(&state, &script);
    let supervisor = std::sync::Arc::new(CheckerSupervisor::new());
    // First decision takes the slot and holds it while the sandbox starts.
    let first = tokio::time::timeout(
        Duration::from_secs(3),
        supervisor.decide(&opts, b"a", Duration::from_secs(3)),
    );
    let second = tokio::time::timeout(
        Duration::from_secs(3),
        supervisor.decide(&opts, b"b", Duration::from_secs(3)),
    );
    let (first, second) = tokio::join!(first, second);
    let outcomes = [
        first.unwrap().map_err(|e| e.as_str().to_string()),
        second.unwrap().map_err(|e| e.as_str().to_string()),
    ];
    let busy = outcomes
        .iter()
        .any(|o| o.as_ref().is_err_and(|e| e.contains("busy")));
    let ok = outcomes.iter().any(|o| o.as_ref().is_ok_and(|r| *r));
    assert!(busy && ok, "{outcomes:?}");
    std::fs::remove_dir_all(root).unwrap();
}
