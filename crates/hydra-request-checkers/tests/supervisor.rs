//! Supervisor tests: persistent slot, timeout kill and restart gating.
//! Gated on bubblewrap + user namespaces, exactly like the proxy e2e tests.

use hydra_request_checkers::{
    CheckerSupervisor, Decision, Metadata, Request, Runtime, SpawnOptions, SupervisorError,
};
use std::os::unix::fs::DirBuilderExt;
use std::time::Duration;

fn bwrap_python_available() -> bool {
    // A cheap synchronous probe would block; the async probe below mirrors the
    // proxy's gating. Presence of both binaries is the practical check.
    std::path::Path::new("/usr/bin/bwrap").is_file()
        && std::path::Path::new("/usr/bin/python3").is_file()
}

fn request(data: &[u8]) -> Request {
    Request {
        metadata: Metadata {
            rule_id: "check".into(),
            kind: "raw".into(),
            direction: Some("client_to_server".into()),
            transport: Some("tcp".into()),
            truncated: false,
        },
        payload: data.to_vec(),
    }
}
fn options(_state: &std::path::Path, script: &std::path::Path) -> SpawnOptions {
    SpawnOptions {
        program_root: script.parent().unwrap().to_path_buf(),
        runtime: Runtime::Python,
    }
}

#[tokio::test]
async fn typed_context_rule_selection_reload_and_validation() {
    if !bwrap_python_available() {
        return;
    }
    let root = std::env::temp_dir().join(format!("hrc-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let script = root.join("check.py");
    let opts = options(&root, &script);
    let worker = CheckerSupervisor::new();
    let run = async |req: Request| {
        worker
            .decide(&opts, &req, Duration::from_secs(2))
            .await
            .unwrap()
    };
    std::fs::write(
        &script,
        r#"
from hydra_filters import ACCEPT, DROP, RawPacket
def http_filter(p): raise AssertionError()
def raw_filter(p: RawPacket):
    assert p.data == b'ab' and p.direction == 'client_to_server'
    assert p.is_input is True and p.transport == 'tcp' and not p.truncated
    return DROP
"#,
    )
    .unwrap();
    assert_eq!(run(request(b"ab")).await, Decision::Match);
    let mut b = request(b"ab");
    b.metadata.rule_id = "other".into();
    assert_eq!(run(b.clone()).await, Decision::Failure("no_program".into()));
    let accept = "from hydra_filters import ACCEPT\ndef raw_filter(p): return ACCEPT";
    std::fs::write(root.join("other.py"), accept).unwrap();
    assert_eq!(run(b).await, Decision::NoMatch);
    assert_eq!(run(request(b"ab")).await, Decision::Match);
    std::fs::rename(root.join("other.py"), &script).unwrap();
    assert_eq!(run(request(b"ab")).await, Decision::NoMatch);
    for (code, reason) in [
        ("def check(request): return True", "no_handler"),
        (
            "def raw_filter(p): pass\ndef raw_filter(p): pass",
            "duplicate_handler",
        ),
        ("def raw_filter(p): return 'yes'", "bad_return"),
        ("def raw_filter(", "syntax_error"),
        ("def raw_filter(p): raise RuntimeError()", ""),
    ] {
        std::fs::write(&script, code).unwrap();
        let mut req = request(b"");
        req.metadata.kind = "validate".into();
        if reason.is_empty() {
            assert_eq!(run(req).await, Decision::Match);
        } else {
            assert_eq!(run(req).await, Decision::Failure(reason.into()));
            assert_eq!(run(request(b"ab")).await, Decision::Failure(reason.into()));
        }
    }
    std::fs::remove_dir_all(root).unwrap();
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
from hydra_filters import ACCEPT, DROP
def raw_filter(packet):
    if packet.data == b'timeout':
        time.sleep(5)
    return DROP if packet.data == b'ok' else ACCEPT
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
    for _ in 0..2 {
        assert_eq!(
            supervisor
                .decide(&opts, &request(b"ok"), Duration::from_secs(3))
                .await
                .unwrap(),
            Decision::Match
        );
    }

    // Deadline: 50 ms against a 5 s sleep.
    let error = supervisor
        .decide(&opts, &request(b"timeout"), Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::TimedOut, "{error:?}");

    // Immediately after a failure the slot serves the restart gate.
    let error = supervisor
        .decide(&opts, &request(b"ok"), Duration::from_secs(3))
        .await
        .unwrap_err();
    assert_eq!(error, SupervisorError::Restarting);

    // After the restart delay the worker recovers.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        supervisor
            .decide(&opts, &request(b"ok"), Duration::from_secs(3))
            .await
            .unwrap(),
        Decision::Match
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
    std::fs::write(&script, "def raw_filter(packet):\n    raise ValueError()\n").unwrap();
    let state = root.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let opts = options(&state, &script);
    let supervisor = CheckerSupervisor::new();
    let error = supervisor
        .decide(&opts, &request(b"anything"), Duration::from_secs(3))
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
    std::fs::write(&script, "def raw_filter(p): return 'drop'").unwrap();
    let opts = options(&root, &script);
    let supervisor = CheckerSupervisor::new();
    let error = supervisor
        .decide(&opts, &request(b"x"), Duration::from_secs(1))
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
    std::fs::write(&script, "def raw_filter(p): return 'drop'").unwrap();
    let state = root.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let opts = options(&state, &script);
    let supervisor = std::sync::Arc::new(CheckerSupervisor::new());
    // First decision takes the slot and holds it while the sandbox starts.
    let a = request(b"a");
    let b = request(b"b");
    let first = tokio::time::timeout(
        Duration::from_secs(3),
        supervisor.decide(&opts, &a, Duration::from_secs(3)),
    );
    let second = tokio::time::timeout(
        Duration::from_secs(3),
        supervisor.decide(&opts, &b, Duration::from_secs(3)),
    );
    let (first, second) = tokio::join!(first, second);
    let outcomes = [
        first.unwrap().map_err(|e| e.as_str().to_string()),
        second.unwrap().map_err(|e| e.as_str().to_string()),
    ];
    let busy = outcomes
        .iter()
        .any(|o| o.as_ref().is_err_and(|e| e.contains("busy")));
    let ok = outcomes.contains(&Ok(Decision::Match));
    assert!(busy && ok, "{outcomes:?}");
    std::fs::remove_dir_all(root).unwrap();
}
