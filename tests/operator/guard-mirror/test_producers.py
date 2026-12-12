#!/usr/bin/env python3
"""Producer-level tests: the real CLIs and shell helpers, not fabricated gates.

These run subprocesses of the harness's own commands and of a **stub** Core
binary. No socket is opened, no listener is bound, no lab/netns/mount/BPF is
created, and no VM is contacted. `ss` is shimmed on PATH; the stub Core only
records its argv and sleeps.

Run: python3 tests/operator/guard-mirror/test_producers.py
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mirror_config as mc  # noqa: E402
from test_mirror_archive import ARCHIVE_ID  # noqa: E402
from test_verify_mirror import (  # noqa: E402
    ACTOR_ID,
    USER,
    build_lab,
    verify,
)

FAILS = 0
CHECKS = 0


def ok(_label: str) -> None:
    global CHECKS
    CHECKS += 1


def bad(label: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {label}{(': ' + detail) if detail else ''}")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        ok(label)
    else:
        bad(label, detail)


def expect_eq(actual, want, label: str, detail: str = "") -> None:
    expect(actual == want, label, detail or f"got {actual!r}, want {want!r}")


def run(argv: list[str], *, env: dict | None = None, cwd: str | None = None,
        input_text: str | None = None) -> subprocess.CompletedProcess:
    merged = dict(os.environ)
    merged.pop("HTTP_PROXY", None)
    merged.pop("HTTPS_PROXY", None)
    if env:
        merged.update(env)
    return subprocess.run(
        argv, capture_output=True, text=True, env=merged, cwd=cwd,
        input=input_text, timeout=120,
    )


# ---------------------------------------------------------------------------
# C1: the Core serve argv must carry a real numeric loopback port.
# ---------------------------------------------------------------------------

def make_stubs(tmp: Path, port: int) -> dict:
    bindir = tmp / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    core = bindir / "hydra-core"
    core.write_text(
        "#!/bin/bash\n"
        'printf "%s\\n" "$@" > "$ARGV_FILE"\n'
        "sleep 5\n",
        encoding="utf-8",
    )
    core.chmod(0o755)
    # `ss` succeeds only for the expected port, mimicking a bound listener.
    ss = bindir / "ss"
    ss.write_text(
        "#!/bin/bash\n"
        'case "$*" in\n'
        f'  *":{port}"*) echo "LISTEN 0 128 127.0.0.1:{port} 0.0.0.0:*"; exit 0 ;;\n'
        "esac\n"
        "exit 0\n",
        encoding="utf-8",
    )
    ss.chmod(0o755)
    return {"PATH": f"{bindir}:{os.environ.get('PATH', '')}", "ARGV_FILE": str(tmp / "argv")}


def source_driver(snippet: str, *, env: dict) -> subprocess.CompletedProcess:
    script = (
        'set -uo pipefail\n'
        f'source "{HERE / "driver.sh"}"\n'
        f"{snippet}\n"
    )
    return run(["bash", "-c", script], env=env)


def test_api_port_valid_pure() -> None:
    cases = {
        "20000": 0, "28080": 0, "39999": 0,
        "": 1, "0": 1, "19999": 1, "40000": 1, "abc": 1, "-1": 1, "28080x": 1,
    }
    for value, want in cases.items():
        result = source_driver(f'api_port_valid "{value}"', env={})
        expect_eq(result.returncode, want, f"api_port_valid {value!r}")


def test_allocate_api_port_numeric() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        stubs = make_stubs(Path(tmp), 28080)
        result = source_driver('p="$(allocate_api_port)"; printf "%s\\n" "$p"',
                               env=stubs)
        expect_eq(result.returncode, 0, "allocate_api_port succeeds with a free port")
        value = result.stdout.strip()
        expect(value.isdigit() and 20000 <= int(value) <= 39999,
               "allocate_api_port returns a numeric 20000..39999 port", value)


def test_allocate_api_port_fails_closed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        stubs = make_stubs(Path(tmp), 28080)
        # Force every candidate to be "in use" by shimming ss to always report.
        ss = Path(stubs["PATH"].split(":")[0]) / "ss"
        ss.write_text("#!/bin/bash\necho 'LISTEN'\n", encoding="utf-8")
        ss.chmod(0o755)
        result = source_driver('allocate_api_port || echo "refused"', env=stubs)
        expect_eq(result.stdout.strip(), "refused",
                  "allocate_api_port fails closed when none is free")


def test_core_serve_argv_numeric() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        stubs = make_stubs(Path(tmp), 28080)
        snippet = (
            'mapfile -d "" -t CORE_ARGV < <(core_serve_argv /bin/true '
            '/lab/run/guard-plane.sock /lab/run/guard.sock /lab/core/db /lab/core/jwt.pem '
            '/lab/core/snapshot.json 28080)\n'
            'printf "%s\\n" "${CORE_ARGV[@]}"\n'
        )
        result = source_driver(snippet, env=stubs)
        expect_eq(result.returncode, 0, "core_serve_argv accepts a numeric port")
        argv = result.stdout.splitlines()
        expect("--listen" in argv, "argv has --listen")
        listen = argv[argv.index("--listen") + 1] if "--listen" in argv else ""
        expect_eq(listen, "127.0.0.1:28080", "listen address carries the real port")
        origin = argv[argv.index("--origin") + 1] if "--origin" in argv else ""
        expect_eq(origin, "https://localhost:28080", "origin carries the real port")
        expect("serve" in argv and "--snapshot" in argv, "argv is the serve subcommand")

        empty = source_driver(
            'core_serve_argv /bin/true /a /b /c /d /e "" || echo refused', env=stubs
        )
        expect_eq(empty.stdout.strip(), "refused",
                  "core_serve_argv refuses an empty port")


def test_start_core_passes_numeric_argv() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        stubs = make_stubs(tmp_path, 28080)
        lab = tmp_path / "lab"
        for sub in ("run", "core"):
            (lab / sub).mkdir(parents=True, exist_ok=True)
        evidence = tmp_path / "evidence"
        (evidence / "logs").mkdir(parents=True, exist_ok=True)
        (evidence / "core").mkdir(parents=True, exist_ok=True)
        snippet = (
            f'LAB_ROOT="{lab}"\n'
            f'EVIDENCE_ROOT="{evidence}"\n'
            'CORE_BIN="$PATH_BIN/hydra-core"\n'
            'API_PORT=28080\n'
            'CORE_PID=""\n'
            'OWNED_PIDS=(); OWNED_STARTS=(); OWNED_EXES=()\n'
            'start_core && echo "started pid=$CORE_PID"\n'
            'stop_pid "$CORE_PID" >/dev/null 2>&1 || true\n'
        )
        env = dict(stubs)
        env["PATH_BIN"] = stubs["PATH"].split(":")[0]
        result = source_driver(snippet, env=env)
        expect_eq(result.returncode, 0, "start_core succeeds with a stub Core")
        argv_file = Path(stubs["ARGV_FILE"])
        expect(argv_file.is_file(), "the stub Core was executed")
        if argv_file.is_file():
            argv = argv_file.read_text(encoding="utf-8").splitlines()
            expect("--listen" in argv, "stub Core received --listen")
            listen = argv[argv.index("--listen") + 1] if "--listen" in argv else ""
            expect_eq(listen, "127.0.0.1:28080",
                      "stub Core received a numeric loopback listen address")
            expect(not any(arg.endswith("127.0.0.1:") for arg in argv),
                   "no empty-port listen address reaches Core")


# ---------------------------------------------------------------------------
# C4: the shell producer must not write contract rows.
# ---------------------------------------------------------------------------

def test_compare_baseline_writes_no_contract_rows() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        lab = tmp_path / "lab"
        evidence = tmp_path / "evidence"
        for sub in ("run", "guard", "core", "fixture", "logs"):
            (lab / sub).mkdir(parents=True, exist_ok=True)
        for sub in ("artifacts", "preflight/baseline"):
            (evidence / sub).mkdir(parents=True, exist_ok=True)
        status = evidence / "status.tsv"
        status.write_text("phase\tgate\tresult\treason\n", encoding="utf-8")
        snippet = (
            f'LAB_ROOT="{lab}"\nEVIDENCE_ROOT="{evidence}"\n'
            f'ARTIFACTS_DIR="{evidence}/artifacts"\n'
            f'RESULTS_FILE="{status}"\n'
            'capture_snapshot "$(baseline_dir)" >/dev/null\n'
            'compare_baseline >/dev/null 2>&1 || true\n'
        )
        result = source_driver(snippet, env={})
        expect_eq(result.returncode, 0, "compare_baseline runs")
        rows = [line for line in status.read_text().splitlines() if line.strip()]
        expect_eq(rows, ["phase\tgate\tresult\treason"],
                  "compare_baseline writes no contract rows")
        compare = evidence / "artifacts/host-compare.json"
        expect(compare.is_file(), "compare_baseline writes host-compare.json")
        if compare.is_file():
            data = json.loads(compare.read_text())
            expect(set(data) == set(verify.HOST_ITEMS),
                   "host-compare.json covers every host item")
            expect(all(value in (True, False, None) for value in data.values()),
                   "host-compare.json values are tri-state")


def test_producer_then_evaluator_one_row_each() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for case in mc.ACCEPTANCE_CASES:
            lab = build_lab(tmp_path, case)
            status = lab / "status.tsv"
            # Re-run the shell host comparison over the fixture evidence dir, as
            # the driver does, then evaluate: each gate must appear exactly once.
            snippet = (
                f'LAB_ROOT="{lab}/lab"\nEVIDENCE_ROOT="{lab}"\n'
                f'ARTIFACTS_DIR="{lab}/artifacts"\n'
                f'RESULTS_FILE="{status}"\n'
                'mkdir -p "$LAB_ROOT"\n'
                'capture_snapshot "$(baseline_dir)" >/dev/null\n'
                'compare_baseline >/dev/null 2>&1 || true\n'
            )
            result = source_driver(snippet, env={})
            expect_eq(result.returncode, 0, f"{case}: host comparison ran")
            proc = run([
                sys.executable, str(HERE / "verify_mirror.py"),
                "--phase", "archive", "--case", case, "--lab", str(lab),
                "--user", USER, "--actor-id", ACTOR_ID,
                "--status", str(status),
            ])
            # The real host comparison on a builder may mark an unavailable tool
            # NOT RUN, so the evaluator may legitimately exit 3; it must never
            # exit 1 or 2, and every contract gate must still appear once.
            expect(proc.returncode in (0, 3),
                   f"{case}: evaluator exits 0 or 3", proc.stdout[-400:])
            rows = [line.split("\t") for line in status.read_text().splitlines()
                    if line.strip() and not line.startswith("phase\t")]
            counts: dict[str, int] = {}
            for row in rows:
                counts[row[1]] = counts.get(row[1], 0) + 1
            expect(all(count == 1 for count in counts.values()),
                   f"{case}: every gate recorded exactly once", str(counts))
            expect_eq(set(counts), set(verify.expected_gates(case)),
                      f"{case}: the status carries exactly the contract gates")


# ---------------------------------------------------------------------------
# C3: the audit CLI must filter by the JWT subject id, not the username.
# ---------------------------------------------------------------------------

def test_audit_cli_uses_actor_uuid() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "core.sqlite3"
        connection = sqlite3.connect(db)
        connection.execute(
            "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,"
            " actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL,"
            " target TEXT NOT NULL, request_id TEXT NOT NULL, success INTEGER NOT NULL,"
            " metadata TEXT NOT NULL)"
        )
        for actor_id, kind in ((ACTOR_ID, "user"), (USER, "user"),
                               ("11111111-1111-4111-8111-111111111111", "system")):
            for action in verify.AUDIT_ACTIONS:
                connection.execute(
                    "INSERT INTO audit(at,actor_kind,actor_id,action,target,request_id,"
                    "success,metadata) VALUES(1,?,?,?,?,'req',1,'{}')",
                    (kind, actor_id, action, "t"),
                )
        connection.commit()
        connection.close()
        out = Path(tmp) / "audit.json"
        proc = run([
            sys.executable, str(HERE / "mirror_api.py"), "audit",
            "--db", str(db), "--actor-id", ACTOR_ID, "--out", str(out),
        ])
        expect_eq(proc.returncode, 0, "audit CLI exits 0", proc.stderr[-300:])
        data = json.loads(out.read_text())
        expect_eq(data["actor_id"], ACTOR_ID, "audit result is keyed by the actor id")
        expect_eq(data["count"], 4, "only the actor's four rows are returned")
        expect(all(row["actor_id"] == ACTOR_ID for row in data["rows"]),
               "no username or foreign row is returned")
        expect(all(row["actor_kind"] == "user" for row in data["rows"]),
               "the actor kind is preserved")


# ---------------------------------------------------------------------------
# Parser/acceptance CLIs.
# ---------------------------------------------------------------------------

def test_archive_inspect_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-archive-tcp")
        root = lab / "guard/mirror"
        proc = run([
            sys.executable, str(HERE / "mirror_archive.py"), "inspect",
            "--root", str(root),
        ])
        expect_eq(proc.returncode, 0, "archive inspect exits 0", proc.stderr[-300:])
        data = json.loads(proc.stdout)
        expect_eq(data["record_count"], 10, "inspect counts the ten tcp records")
        expect(data["parse_error"] is None, "inspect reports no parse error")
        expect(all("payload" not in row for row in data["records"]),
               "inspect never emits payload fields")


def test_acceptance_cli_reports() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        paths = []
        for case in mc.ACCEPTANCE_CASES:
            lab = build_lab(Path(tmp), case)
            status = lab / "status.tsv"
            proc = run([
                sys.executable, str(HERE / "verify_mirror.py"),
                "--phase", "archive", "--case", case, "--lab", str(lab),
                "--user", USER, "--actor-id", ACTOR_ID, "--status", str(status),
            ])
            expect_eq(proc.returncode, 0, f"{case}: verify exits 0", proc.stderr[-300:])
            paths.append(str(status))
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", *paths])
        expect_eq(proc.returncode, 0, "acceptance exits 0 for three green reports",
                  proc.stdout[-400:])
        # Truncated report: remove one row and expect exit 3.
        truncated = Path(paths[0]).read_text().splitlines()
        Path(paths[0]).write_text("\n".join(truncated[:-1]) + "\n")
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", *paths])
        expect_eq(proc.returncode, 3, "acceptance exits 3 for a truncated report")
        # Duplicate row: expect exit 1.
        Path(paths[0]).write_text("\n".join(truncated) + "\n" + truncated[-1] + "\n")
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", *paths])
        expect_eq(proc.returncode, 1, "acceptance exits 1 for a duplicate row")


# ---------------------------------------------------------------------------
# I1: real PID/start-time/exe/netns identity helper (no sockets).
# ---------------------------------------------------------------------------

def test_guard_identity_snapshot_real_process() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "identity.json"
        snippet = (
            f'sleep 20 & pid=$!\n'
            f'guard_identity_snapshot "$pid" "{out}" && echo written\n'
            f'kill "$pid" 2>/dev/null || true\n'
        )
        result = source_driver(snippet, env={})
        expect_eq(result.returncode, 0, "identity snapshot succeeds", result.stderr[-300:])
        data = json.loads(out.read_text())
        expect(isinstance(data.get("pid"), int) and data["pid"] > 1,
               "identity records the real pid")
        expect(bool(data.get("start")) and data["start"] != "unknown",
               "identity records a start time")
        expect(str(data.get("exe", "")).endswith("sleep") or data.get("exe"),
               "identity records the executable")
        expect(str(data.get("netns", "")).startswith("net:["),
               "identity records the network namespace id")
        expect(data.get("alive") is True, "identity records liveness")


def test_guard_identity_match_pure() -> None:
    base = {"pid": 42, "start": "100", "exe": "/bin/guard", "netns": "net:[1]",
            "alive": True}
    expect(source_driver(
        'guard_identity_matches "42|100|/bin/guard|net:[1]|true" '
        '"42|100|/bin/guard|net:[1]|true"', env={}).returncode == 0,
        "identical identity tuples match")
    expect(source_driver(
        'guard_identity_matches "42|100|/bin/guard|net:[1]|true" '
        '"43|100|/bin/guard|net:[1]|true"', env={}).returncode != 0,
        "a changed pid does not match")
    expect(source_driver(
        'guard_identity_matches "42|100|/bin/guard|net:[1]|true" '
        '"42|101|/bin/guard|net:[1]|true"', env={}).returncode != 0,
        "a changed start time does not match")
    expect(source_driver(
        'guard_identity_matches "42|100|/bin/guard|net:[1]|true" '
        '"42|100|/bin/other|net:[1]|true"', env={}).returncode != 0,
        "a changed executable does not match")
    expect(source_driver(
        'guard_identity_matches "42|100|/bin/guard|net:[1]|true" '
        '"42|100|/bin/guard|net:[2]|true"', env={}).returncode != 0,
        "a changed network namespace does not match")
    expect(base["alive"] is True, "fixture sanity")


# ---------------------------------------------------------------------------
# I2: unapproved pins are refused.
# ---------------------------------------------------------------------------

def test_unapproved_pin_refused() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        guard = tmp_path / "hydra-guard"
        core = tmp_path / "hydra-core"
        guard.write_bytes(b"guard")
        core.write_bytes(b"core")
        env = {
            "HYDRA_GUARD_MIRROR_CONFIRM": "yes",
            "PATH": os.environ.get("PATH", ""),
        }
        proc = run([
            "bash", str(HERE / "driver.sh"), "--phase", "preflight",
            "--guard-bin", str(guard), "--core-bin", str(core),
            "--guard-sha256", "0" * 64, "--core-sha256", "0" * 64,
            "--lab-root", "/root/hydra-mirror-pin-test",
            "--evidence-root", "/root/hydra-mirror-evidence-pin-test",
        ], env=env)
        # Runs as non-root here, so the pin check must still be the refusal we see
        # when the caller is root; assert the message when present, otherwise the
        # non-zero refusal (root is required before any lab work).
        combined = proc.stdout + proc.stderr
        expect(proc.returncode == 2, "an unapproved pin is refused (exit 2)", combined[-300:])
        expect("reviewed" in combined.lower() or "refus" in combined.lower(),
               "the refusal names the reviewed-pin rule", combined[-300:])


# ---------------------------------------------------------------------------
# I9: bounded re-login decision (no sockets).
# ---------------------------------------------------------------------------

def test_api_retry_decision_pure() -> None:
    cases = {
        "0 0": "ok", "1 0": "fail", "3 0": "fail", "4 0": "retry",
        "4 1": "fail", "2 0": "fail",
    }
    for args, want in cases.items():
        result = source_driver(f'api_retry_decision {args}', env={})
        expect_eq(result.stdout.strip(), want, f"api_retry_decision {args}")


def test_reauth_retries_once_then_fails() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        counter = tmp_path / "calls"
        snippet = (
            f'calls=0\nRELOGINS=0\n'
            f'api_call() {{ calls=$((calls+1)); '
            f'if [ "$calls" -le "$FIRST_FAILS" ]; then return 4; fi; return 0; }}\n'
            f'relogin_lab_user() {{ RELOGINS=$((RELOGINS+1)); return 0; }}\n'
            f'api_with_reauth api_call || rc=$?\n'
            f'printf "rc=%s calls=%s relogins=%s\\n" "${{rc:-0}}" "$calls" "$RELOGINS"\n'
        )
        result = source_driver(snippet, env={"FIRST_FAILS": "1"})
        expect_eq(result.returncode, 0, "reauth wrapper runs")
        expect("rc=0" in result.stdout, "one 401 is retried once and succeeds",
               result.stdout)
        expect("relogins=1" in result.stdout, "exactly one re-login happened")

        result = source_driver(snippet, env={"FIRST_FAILS": "5"})
        expect("rc=4" in result.stdout, "a second 401 fails closed", result.stdout)
        expect("relogins=1" in result.stdout, "re-login is attempted only once")


def test_acceptance_bindings() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bindings = []
        statuses = []
        for case in mc.ACCEPTANCE_CASES:
            lab = build_lab(Path(tmp), case)
            status = lab / "status.tsv"
            proc = run([
                sys.executable, str(HERE / "verify_mirror.py"),
                "--phase", "archive", "--case", case, "--lab", str(lab),
                "--user", USER, "--actor-id", ACTOR_ID, "--status", str(status),
            ])
            expect_eq(proc.returncode, 0, f"{case}: verify exits 0", proc.stderr[-300:])
            statuses.append(str(status))
            binding = _binding_for(lab, status, case)
            path = lab / "artifacts/run-bindings.json"
            path.write_text(json.dumps(binding), encoding="utf-8")
            bindings.append(str(path))

        binding_args = [arg for path in bindings for arg in ("--bindings", path)]
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", "--require-bindings",
                    *binding_args, *statuses])
        expect_eq(proc.returncode, 0, "acceptance accepts matching bindings",
                  proc.stdout[-400:])

        # A non-reviewed pin in the binding is a failure.
        data = json.loads(Path(bindings[0]).read_text())
        data["pins"]["guard"] = "0" * 64
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", "--require-bindings",
                    *binding_args, *statuses])
        expect_eq(proc.returncode, 1, "a non-reviewed pin in bindings exits 1")

        # A status file that no longer matches its binding is a failure.
        data["pins"]["guard"] = verify.REVIEWED_PINS["guard"]
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        original = Path(statuses[0]).read_text()
        with open(statuses[0], "a", encoding="utf-8") as handle:
            handle.write("mirror-off\textra\tPASS\trebound\n")
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", "--require-bindings",
                    *binding_args, *statuses])
        expect_eq(proc.returncode, 1, "a re-written status file breaks its binding")
        Path(statuses[0]).write_text(original)

        # Required bindings that are absent are unproven.
        proc = run([sys.executable, str(HERE / "mirror_acceptance.py"),
                    "--phase", "archive", "--require-bindings", *statuses])
        expect_eq(proc.returncode, 3, "missing required bindings exit 3")


# ---------------------------------------------------------------------------
# Y2 / D2: the binding must prove the ACTUAL binary hashes equal the reviewed
# pins (not just the operator-requested pins), and must reject a None/missing
# digest that would otherwise compare equal to a missing file.
# ---------------------------------------------------------------------------

def _binding_for(lab: Path, status: Path, case: str) -> dict:
    import hashlib
    return {
        "case": case,
        "actor_id": ACTOR_ID,
        "pins": dict(verify.REVIEWED_PINS),
        "actual": {"guard": verify.REVIEWED_PINS["guard"],
                   "core": verify.REVIEWED_PINS["core"]},
        "status_sha256": hashlib.sha256(status.read_bytes()).hexdigest(),
        "artifacts": {},
    }


def _run_acceptance(binding_paths: list[str], statuses: list[str]) -> subprocess.CompletedProcess:
    args = [arg for path in binding_paths for arg in ("--bindings", path)]
    return run([sys.executable, str(HERE / "mirror_acceptance.py"),
                "--phase", "archive", "--require-bindings", *args, *statuses])


def test_acceptance_binding_actual_hashes() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bindings = []
        statuses = []
        for case in mc.ACCEPTANCE_CASES:
            lab = build_lab(Path(tmp), case)
            status = lab / "status.tsv"
            proc = run([
                sys.executable, str(HERE / "verify_mirror.py"),
                "--phase", "archive", "--case", case, "--lab", str(lab),
                "--user", USER, "--actor-id", ACTOR_ID, "--status", str(status),
            ])
            expect_eq(proc.returncode, 0, f"{case}: verify exits 0", proc.stderr[-300:])
            statuses.append(str(status))
            path = lab / "artifacts/run-bindings.json"
            path.write_text(json.dumps(_binding_for(lab, status, case)), encoding="utf-8")
            bindings.append(str(path))

        # Approved actual hashes pass.
        expect_eq(_run_acceptance(bindings, statuses).returncode, 0,
                  "approved actual hashes are accepted")

        def mutate(index: int, **changes) -> None:
            data = json.loads(Path(bindings[index]).read_text())
            data.update(changes)
            Path(bindings[index]).write_text(json.dumps(data), encoding="utf-8")

        original = Path(bindings[0]).read_text()

        # A valid but foreign actual guard hash (not the reviewed pin) fails.
        data = json.loads(original)
        data["actual"]["guard"] = "ab" * 32
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a valid foreign actual guard hash fails")

        # The actual guard hash missing / None fails.
        for bad in (None, "", "not-a-sha"):
            data = json.loads(original)
            data["actual"]["guard"] = bad
            Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
            expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                      f"an actual guard hash of {bad!r} fails")
        data = json.loads(original)
        del data["actual"]["guard"]
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a missing actual guard hash fails")

        # A swapped record (actual.guard = pins.core) fails.
        data = json.loads(original)
        data["actual"]["guard"] = verify.REVIEWED_PINS["core"]
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a swapped actual guard/core hash fails")

        # A case mismatch (bindings for mirror-off claim mirror-archive-tcp) fails.
        data = json.loads(original)
        data["case"] = "mirror-archive-tcp"
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a case mismatch in the binding fails")

        # D2: a None status digest must not compare equal to a missing file.
        Path(bindings[0]).write_text(original, encoding="utf-8")
        data = json.loads(original)
        data["status_sha256"] = None
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a None status digest is rejected")

        # D2: a None artifact digest must not skip the hash check.
        data = json.loads(original)
        data["artifacts"] = {"destination.json": None}
        Path(bindings[0]).write_text(json.dumps(data), encoding="utf-8")
        expect_eq(_run_acceptance(bindings, statuses).returncode, 1,
                  "a None artifact digest is rejected")

        Path(bindings[0]).write_text(original, encoding="utf-8")


# ---------------------------------------------------------------------------
# X1: the evaluator's required artifacts must be a subset of what the driver
# actually writes. The driver writes `policy-create.json` and the post-ACK
# `status-disabled.json`, never `policy.json`.
# ---------------------------------------------------------------------------

def _driver_artifact_names() -> set[str]:
    """Every artifact filename the driver/lab shell writes, parsed from source."""
    import re
    names: set[str] = set()
    for script in ("driver.sh", "mirror_lab.sh"):
        text = (HERE / script).read_text(encoding="utf-8")
        names.update(re.findall(r"ARTIFACTS_DIR/([a-z0-9_-]+\.(?:json|tsv|rc))", text))
    return names


def _evaluator_artifact_reads() -> set[str]:
    """Every literal artifact filename the evaluator reads directly."""
    import re
    text = (HERE / "verify_mirror.py").read_text(encoding="utf-8")
    return set(re.findall(r'lab\.artifact\("([a-z0-9_-]+\.json)"\)', text))


def test_evaluator_artifacts_are_produced() -> None:
    written = _driver_artifact_names()
    required = _evaluator_artifact_reads()
    expect(required, "the evaluator reads at least one artifact")
    missing = sorted(required - written)
    expect_eq(missing, [],
              "every artifact the evaluator reads is written by the driver",
              f"evaluator reads {sorted(required)}; driver writes {sorted(written)}")
    # The accessors must also resolve to produced files.
    expect("policy-create.json" in written, "the driver writes policy-create.json")
    expect("status-disabled.json" in written, "the driver writes status-disabled.json")
    expect("policy.json" not in written,
           "the driver never writes the obsolete policy.json")


def test_driver_writes_actual_binding_hashes() -> None:
    """Y2: the driver's own run-bindings must record real actual hashes."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        lab = tmp_path / "lab"
        evidence = tmp_path / "evidence"
        artifacts = evidence / "artifacts"
        for sub in (lab, artifacts):
            sub.mkdir(parents=True, exist_ok=True)
        status = evidence / "status.tsv"
        status.write_text("phase\tgate\tresult\treason\n", encoding="utf-8")
        (artifacts / "destination.json").write_text('{"id": "d"}', encoding="utf-8")
        guard_bin = tmp_path / "hydra-guard"
        core_bin = tmp_path / "hydra-core"
        guard_bin.write_bytes(b"guard-bytes")
        core_bin.write_bytes(b"core-bytes")
        import hashlib
        guard_sha = hashlib.sha256(b"guard-bytes").hexdigest()
        core_sha = hashlib.sha256(b"core-bytes").hexdigest()
        out = artifacts / "run-bindings.json"
        snippet = (
            f'source "{HERE / "driver.sh"}"\n'
            f'PHASE=mirror-archive-tcp\n'
            f'ACTOR_ID="{ACTOR_ID}"\nUSER_NAME="{USER}"\n'
            f'GUARD_SHA="{guard_sha}"\nCORE_SHA="{core_sha}"\n'
            f'OBJECT_SHA="{verify.REVIEWED_PINS["object"]}"\n'
            f'GUARD_BIN="{guard_bin}"\nCORE_BIN="{core_bin}"\n'
            f'LAB_ROOT="{lab}"\nEVIDENCE_ROOT="{evidence}"\n'
            f'ARTIFACTS_DIR="{artifacts}"\nRESULTS_FILE="{status}"\n'
            f'write_run_bindings "{out}"\n'
        )
        proc = run(["bash", "-c", snippet])
        expect_eq(proc.returncode, 0, "write_run_bindings runs", proc.stderr[-300:])
        data = json.loads(out.read_text())
        expect_eq(data["actual"]["guard"], guard_sha,
                  "the binding records the measured guard hash")
        expect_eq(data["actual"]["core"], core_sha,
                  "the binding records the measured core hash")
        expect(isinstance(data["status_sha256"], str) and len(data["status_sha256"]) == 64,
               "the binding records a real status digest")
        expect(data["artifacts"]["destination.json"] == hashlib.sha256(b'{"id": "d"}').hexdigest(),
               "the binding records a real artifact digest")


def test_off_inspection_order_in_driver() -> None:
    """D1: the driver must inspect the archive AFTER the off traffic, and the
    evaluator must read that post-traffic artifact."""
    text = (HERE / "driver.sh").read_text(encoding="utf-8")
    case_start = text.index("run_archive_case() {")
    case_end = text.index("\n}\n", case_start)
    body = text[case_start:case_end]
    traffic = body.find('run_client "$transport" in-scope "$EVIDENCE_ROOT/fixture/client-off.jsonl"')
    post = body.find('inspect_archive "$ARTIFACTS_DIR/archive-off.json"')
    expect(traffic >= 0, "the off traffic call is present")
    expect(post >= 0, "a post-traffic archive inspection is present")
    expect(traffic >= 0 and post >= 0 and post > traffic,
           "the post-traffic inspection follows the off traffic call")
    verify_text = (HERE / "verify_mirror.py").read_text(encoding="utf-8")
    gate = verify_text[verify_text.index("def gate_off_bytes_identical"):
                       verify_text.index("def gate_policy_enabled")]
    expect('lab.artifact("archive-off.json")' in gate,
           "the off gate reads the post-traffic archive-off.json")
    expect('lab.artifact("archive-before.json")' not in gate,
           "the off gate does not rely on the pre-traffic snapshot")


def _producer_shaped_lab(root: Path, case: str) -> Path:
    """Build an artifact directory shaped exactly like the driver's output.

    Deliberately independent of `build_lab`: it writes only names the driver
    actually produces (no `policy.json`) and fails loudly if a required
    artifact name is not in the driver's written set.
    """
    from test_verify_mirror import (
        archive_records,
        build_archive_bytes,
        expected_binary_sha,
        fixture_pair,
        out_of_scope,
        write_json,
        write_jsonl,
        frame,
        TCP_LENGTHS,
        UDP_LENGTHS,
        SERVICE,
    )
    written = _driver_artifact_names()
    lab = root / case
    for sub in ("artifacts", "guard", "core", "fixture"):
        (lab / sub).mkdir(parents=True, exist_ok=True)

    guard_text, core_text = mc.render(
        case, lab_root=str(lab), lab_uid=0, token="abcd1234",
        object_sha="013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410",
        veth="vm-abcd1234s", subnet="10.213.77",
    )
    (lab / "guard/guard.toml").write_text(guard_text, encoding="utf-8")
    (lab / "core/snapshot.json").write_text(core_text, encoding="utf-8")
    gates, detail = mc.check(case, guard_text, core_text)
    write_json(lab / "artifacts/guard-config-check.json",
               {"ok": all(gates.values()), "gates": gates, "detail": detail})
    (lab / "artifacts/guard-check.rc").write_text("0\n", encoding="utf-8")
    write_json(lab / "artifacts/host-compare.json",
               {item: True for item in verify.HOST_ITEMS})
    write_json(lab / "artifacts/lab.json",
               {"removed": True, "pgrep_empty": True,
                "netns_matches_baseline": True, "marker_removed": True})
    write_json(lab / "artifacts/host-attestation.json",
               {"phase": "post-cleanup", "measurement_namespace": "host-init-namespace",
                "mounts_from_host_namespace": True, "lab_root": str(lab),
                "evidence_root": str(lab), "at": "2026-12-05T00:00:00Z"})

    if case == "mirror-off":
        write_json(lab / "artifacts/guard-status-off.json",
                   {"connected": True, "installed": True, "mirror_enabled": False})
        write_json(lab / "artifacts/status-off.json",
                   {"desired_revision": 0, "applied_revision": 0,
                    "has_enabled_policy": False, "policies": [], "destinations": []})
        write_json(lab / "artifacts/archive.json",
                   {"root": str(lab / "guard/mirror"), "exists": False,
                    "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                    "others": [], "archives": [], "header": None, "magic": None,
                    "records": [], "record_count": 0, "total_bytes": 0,
                    "parse_error": None})
        for transport in ("tcp", "udp"):
            lengths = TCP_LENGTHS if transport == "tcp" else UDP_LENGTHS
            client, server = fixture_pair(transport, lengths)
            write_jsonl(lab / f"fixture/client-off-{transport}.jsonl", client)
            write_jsonl(lab / f"fixture/server-{transport}.jsonl", server)
        if (lab / "artifacts/policy.json").exists():
            raise AssertionError("producer-shaped lab unexpectedly wrote policy.json")
        return lab

    service, port, transport = SERVICE[case]
    write_json(lab / "artifacts/actor.json", {"kind": "user", "id": ACTOR_ID})
    write_json(lab / "artifacts/status-baseline.json",
               {"desired_revision": 0, "applied_revision": 0,
                "has_enabled_policy": False, "policies": [], "destinations": []})
    write_json(lab / "artifacts/destination.json",
               {"id": "dest-1", "name": "M1 lab managed archive",
                "kind": "managed_archive", "target_id": ARCHIVE_ID,
                "enabled": True, "credential_configured": False,
                "owner": ACTOR_ID, "created_at_ms": 1, "updated_at_ms": 1})
    policy_row = {
        "id": "pol-1", "name": "M1 metadata", "enabled": False,
        "destination_id": "dest-1", "desired_revision": 1,
        "applied_revision": 1, "raw_content_approved": False,
        "created_by": ACTOR_ID, "updated_by": ACTOR_ID,
        "capture_level": "metadata_only",
        "redaction": {"kind": "metadata_only", "max_bytes": None},
        "selection": {"service_ids": [service], "directions":
                      ["client_to_server", "server_to_client"],
                      "transport": transport, "local_ports": [port],
                      "remote_ports": []},
        "limits": dict(mc.POLICY_LIMITS),
    }
    write_json(lab / "artifacts/policy-create.json",
               {**policy_row, "applied_revision": None})
    write_json(lab / "artifacts/status-disabled.json",
               {"desired_revision": 1, "applied_revision": 1,
                "has_enabled_policy": False, "policies": [policy_row],
                "destinations": []})
    write_json(lab / "artifacts/archive-before.json",
               {"root": str(lab / "guard/mirror"), "exists": False,
                "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                "others": [], "archives": [], "header": None, "magic": None,
                "records": [], "record_count": 0, "total_bytes": 0,
                "parse_error": None})
    write_json(lab / "artifacts/archive-off.json",
               {"root": str(lab / "guard/mirror"), "exists": False,
                "root_mode": None, "dirs": [], "files": [], "symlinks": [],
                "others": [], "archives": [], "header": None, "magic": None,
                "records": [], "record_count": 0, "total_bytes": 0,
                "parse_error": None})
    write_json(lab / "artifacts/toggle-on.json",
               {"id": "pol-1", "enabled": True, "desired_revision": 2,
                "applied_revision": 2})
    write_json(lab / "artifacts/status-enabled.json",
               {"desired_revision": 2, "applied_revision": 2,
                "has_enabled_policy": True, "policies": [], "destinations": []})
    write_json(lab / "artifacts/guard-status-on.json",
               {"connected": True, "installed": True, "mirror_enabled": True})
    write_json(lab / "artifacts/toggle-off.json",
               {"id": "pol-1", "enabled": False, "desired_revision": 3,
                "applied_revision": 3})
    write_json(lab / "artifacts/status-disabled-2.json",
               {"desired_revision": 3, "applied_revision": 3,
                "has_enabled_policy": False, "policies": [], "destinations": []})
    identity = {"pid": 4242, "start": "1000", "exe": "/lab/hydra-guard",
                "netns": "net:[4026533000]", "alive": True}
    write_json(lab / "artifacts/guard-before.json", dict(identity))
    write_json(lab / "artifacts/guard-after.json", dict(identity))
    write_json(lab / "artifacts/guard-pid.json",
               {"before": dict(identity), "after": dict(identity),
                "identity_match": True})
    write_json(lab / "artifacts/archive-counts.json",
               {"drain_seconds": 2.0, "quiet_seconds": 2.5,
                "before": {"record_count": 12, "total_bytes": 4096},
                "after": {"record_count": 12, "total_bytes": 4096}})
    write_json(lab / "artifacts/audit.json",
               {"actor_id": ACTOR_ID, "count": 4,
                "rows": [{"action": action, "actor_kind": "user",
                          "actor_id": ACTOR_ID, "success": 1}
                         for action in verify.AUDIT_ACTIONS]})
    write_json(lab / "artifacts/history.json", {"entries": []})

    mirror_root = lab / "guard/mirror"
    archive_dir = mirror_root / ARCHIVE_ID
    archive_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(mirror_root, 0o700)
    os.chmod(archive_dir, 0o700)
    records = archive_records(transport, service, port)
    body = b"".join(frame(record) for record in records)
    archive_file = archive_dir / "mirror-1765000000000-1-12.hym"
    archive_file.write_bytes(build_archive_bytes(body, created_ms=1765000000000))
    os.chmod(archive_file, 0o600)
    write_json(lab / "artifacts/archive.json",
               verify.mirror_archive.inspect_root(mirror_root))

    lengths = TCP_LENGTHS if transport == "tcp" else UDP_LENGTHS
    client_off, server_off = fixture_pair(transport, lengths)
    client_on, server_on = fixture_pair(transport, lengths)
    client_after, server_after = fixture_pair(transport, lengths)
    if transport == "tcp":
        binary_sha = expected_binary_sha()
        for rows in (client_off, client_on, client_after):
            rows.append({"event": "exchange", "transport": "tcp", "scope": "in_scope",
                         "len": 200, "sha256": binary_sha, "ok": True,
                         "binary": True})
        for rows in (server_off, server_on, server_after):
            rows.append({"event": "recv", "transport": "tcp", "scope": "in_scope",
                         "len": 200, "sha256": binary_sha})
    out_client, out_server = out_of_scope()
    write_jsonl(lab / "fixture/client-off.jsonl", client_off)
    write_jsonl(lab / "fixture/client-on.jsonl", client_on)
    write_jsonl(lab / "fixture/client-after.jsonl", client_after)
    write_jsonl(lab / "fixture/client-out.jsonl", out_client)
    write_jsonl(lab / "fixture/server.jsonl",
                server_off + server_on + server_after + out_server)

    # The producer-shaped set must not contain the obsolete policy.json.
    if (lab / "artifacts/policy.json").exists():
        raise AssertionError("producer-shaped lab unexpectedly wrote policy.json")
    return lab


def test_producer_shaped_artifacts_pass_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        for case in mc.ACCEPTANCE_CASES:
            lab = _producer_shaped_lab(Path(tmp), case)
            expect(not (lab / "artifacts/policy.json").exists(),
                   f"{case}: no fabricated policy.json")
            proc = run([
                sys.executable, str(HERE / "verify_mirror.py"),
                "--phase", "archive", "--case", case, "--lab", str(lab),
                "--user", USER, "--actor-id", ACTOR_ID,
            ])
            expect_eq(proc.returncode, 0,
                      f"{case}: CLI verify passes on the real artifact shape",
                      proc.stdout[-500:] + proc.stderr[-300:])
            if proc.returncode == 0 and case in mc.ARCHIVE_CASES:
                data = json.loads(proc.stdout)
                for gate in ("mirror_policy_enabled", "mirror_archive_records_parse",
                             "mirror_policy_created_disabled"):
                    expect_eq(data["gates"][gate]["result"], "PASS",
                              f"{case}: {gate} passes without policy.json")


# ---------------------------------------------------------------------------
# Fix-round 3: the REAL CLI token contract (run-1 defect) and evidence hygiene.
# ---------------------------------------------------------------------------

FAKE_TOKEN = "fakelab.jwttoken.signature-NOT-A-SECRET"
FAKE_JWT = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJmYWtlIn0.fakesignature"


def test_cli_refuses_token_files_before_network() -> None:
    """Every refusal happens locally, exits non-zero, and never echoes a secret."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        canonical = root / "canonical.json"
        canonical.write_text(json.dumps({"access_token": FAKE_JWT}), encoding="utf-8")
        canonical.chmod(0o600)

        # World-readable canonical file.
        world = root / "world.json"
        world.write_text(json.dumps({"access_token": FAKE_JWT}), encoding="utf-8")
        world.chmod(0o644)

        # Raw legacy token (the run-1 writer shape).
        legacy = root / "legacy"
        legacy.write_text(FAKE_JWT + "\n", encoding="utf-8")
        legacy.chmod(0o600)

        # A symlink to the canonical file.
        link = root / "link.json"
        link.symlink_to(canonical)

        # A canonical file with a CRLF-bearing token.
        crlf = root / "crlf.json"
        crlf.write_text(json.dumps({"access_token": "abc\r\nX: 1"}), encoding="utf-8")
        crlf.chmod(0o600)

        for label, path in (
            ("world-readable", world), ("raw legacy", legacy),
            ("symlink", link), ("CRLF token", crlf),
        ):
            out = root / f"out-{abs(hash(label))}.json"
            proc = run([
                sys.executable, str(HERE / "mirror_api.py"), "status",
                "--base", "http://127.0.0.1:1", "--origin", "https://localhost:1",
                "--token-file", str(path), "--out", str(out),
            ])
            combined = proc.stdout + proc.stderr
            expect(proc.returncode != 0, f"{label}: a bad token file exits non-zero",
                   combined[-300:])
            expect(FAKE_JWT not in combined,
                   f"{label}: the JWT never appears in CLI output")
            expect("eyJ" not in combined,
                   f"{label}: no JWT prefix appears in CLI output")
            # The token VALUE must never be echoed; the key name is harmless.
            expect("abc" not in combined,
                   f"{label}: the token value is not echoed", combined[-200:])
            expect(not out.exists(), f"{label}: no output artifact was written")

        # The CLI takes a token FILE path, never a token value.
        proc = run([sys.executable, str(HERE / "mirror_api.py"), "status",
                    "--help"])
        expect("--token-file" in proc.stdout, "the CLI documents --token-file")
        expect("--token " not in proc.stdout, "the CLI has no --token argument")


def test_cli_sanitize_evidence_command() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        token_file = root / "token.json"
        token_file.write_text(json.dumps({"access_token": FAKE_JWT}), encoding="utf-8")
        token_file.chmod(0o600)
        log = root / "logs" / "me.log"
        log.write_text(f"error: Invalid header value b'Bearer {FAKE_JWT}'\n",
                       encoding="utf-8")
        proc = run([sys.executable, str(HERE / "mirror_api.py"),
                    "sanitize-evidence", "--root", str(root)])
        expect_eq(proc.returncode, 0, "sanitize-evidence exits 0", proc.stderr[-300:])
        expect(not token_file.exists(), "the token file is removed")
        expect(FAKE_JWT not in log.read_text(encoding="utf-8"),
               "the JWT is redacted from the log")
        expect(FAKE_JWT not in proc.stdout, "the report never prints the JWT")


def test_login_writer_is_read_by_reader() -> None:
    """The REAL writer output is the REAL reader input (the run-1 gap)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "token.json"
        snippet = (
            f'source "{HERE / "driver.sh"}"\n'
            f'python3 "{HERE / "mirror_api.py"}" login --help >/dev/null\n'
        )
        # Use the module writer directly (same code path as the CLI login).
        proc = run([sys.executable, "-c", (
            "import sys; sys.path.insert(0, sys.argv[1]); import mirror_api;"
            "mirror_api.write_token_file(sys.argv[2], sys.argv[3])"
        ), str(HERE), str(path), FAKE_TOKEN])
        expect_eq(proc.returncode, 0, "the writer ran", proc.stderr[-300:])
        proc = run([sys.executable, "-c", (
            "import sys; sys.path.insert(0, sys.argv[1]); import mirror_api;"
            "print(mirror_api.read_token_file(sys.argv[2]))"
        ), str(HERE), str(path)])
        expect_eq(proc.returncode, 0, "the reader ran", proc.stderr[-300:])
        expect_eq(proc.stdout.strip(), FAKE_TOKEN,
                  "the reader returns exactly the raw token the writer stored")
        expect_eq(path.stat().st_mode & 0o777, 0o600,
                  "the writer created a 0600 token file")
        expect(bool(snippet), "sanity")


# ---------------------------------------------------------------------------
# Fix-round 4: the driver must fail closed when sanitisation fails (I-1).
# ---------------------------------------------------------------------------

def _driver_lab_fixture(tmp: Path) -> dict:
    lab = tmp / "lab"
    evidence = tmp / "evidence"
    artifacts = evidence / "artifacts"
    for sub in ("guard/mirror", "core", "run", "fixture"):
        (lab / sub).mkdir(parents=True, exist_ok=True)
    for sub in ("logs", "guard", "core", "fixture", "preflight"):
        (evidence / sub).mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    # A marker-owned lab, and a small valid metadata-only archive to copy.
    (lab / "LAB-MARKER").write_text("hydra-mirror-lab test\n", encoding="utf-8")
    from test_mirror_archive import (
        ARCHIVE_ID as archive_id, build_archive_bytes, build_record_bytes, frame,
    )
    archive_dir = lab / "guard" / "mirror" / archive_id
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive_dir.chmod(0o700)
    record = build_record_bytes(
        policy=b"pol-1", service=b"guard-tcp", instance=b"guard-mirror-test",
        local=b"10.0.0.1:21080", remote=b"10.0.0.2:40000",
        direction=1, transport=1, completeness=1, redaction=1,
        original_len=0, captured_len=0,
    )
    archive_file = archive_dir / "mirror-1-1-1.hym"
    archive_file.write_bytes(build_archive_bytes(frame(record), created_ms=1))
    archive_file.chmod(0o600)
    return {"lab": lab, "evidence": evidence, "artifacts": artifacts}


def _run_finalize(tmp: Path, *, sanitize_body: str) -> tuple[int, str]:
    fixture = _driver_lab_fixture(tmp)
    snippet = (
        f'set -uo pipefail\n'
        f'source "{HERE / "driver.sh"}"\n'
        f'LAB_ROOT="{fixture["lab"]}"\n'
        f'EVIDENCE_ROOT="{fixture["evidence"]}"\n'
        f'ARTIFACTS_DIR="{fixture["artifacts"]}"\n'
        f'KEEP_LAB=0\nOWNED_PIDS=(); OWNED_STARTS=(); OWNED_EXES=(); OWNED_NETNS=()\n'
        f'NETNS_BASELINE_PRESENT=0\n'
        f'sanitize_evidence() {{ {sanitize_body}; }}\n'
        f'finalize_lab_state success; echo "FINALIZE_RC=$?"\n'
    )
    proc = run(["bash", "-c", snippet])
    return proc.returncode, proc.stdout + proc.stderr


def test_driver_fails_closed_on_sanitize_failure() -> None:
    """The real driver finaliser must not copy/export when sanitise fails."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        rc, out = _run_finalize(tmp_path, sanitize_body="return 1")
        expect("FINALIZE_RC=2" in out,
               "finalize_lab_state reports the fail-closed code 2", out[-400:])
        fixture = {"lab": tmp_path / "lab", "evidence": tmp_path / "evidence",
                   "artifacts": tmp_path / "evidence" / "artifacts"}
        expect(not (fixture["artifacts"] / "archive-raw").exists(),
               "no archive copy is made after a sanitise failure")
        expect(fixture["lab"].is_dir(),
               "the owned lab (and its 0600/0700 token artefact) is retained")
        lab_state = fixture["artifacts"] / "lab.json"
        expect(lab_state.is_file(), "the lab state is still recorded")
        if lab_state.is_file():
            data = json.loads(lab_state.read_text())
            expect_eq(data.get("removed"), False,
                      "the lab is not reported removed after a sanitise failure")
        expect(not (fixture["artifacts"] / "run-bindings.json").exists(),
               "no run bindings are written after a sanitise failure")


def test_driver_copies_when_sanitize_succeeds() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        rc, out = _run_finalize(tmp_path, sanitize_body="return 0")
        expect("FINALIZE_RC=2" not in out,
               "a successful sanitise is not the fail-closed result", out[-400:])
        artifacts = tmp_path / "evidence" / "artifacts"
        expect((artifacts / "archive-raw").exists(),
               "the archive is copied only after a successful sanitise")


def test_sanitize_cli_nonzero_on_real_fault() -> None:
    """A token-named DIRECTORY cannot be unlinked: a real, root-proof fault."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        blocker = root / "token.json"
        blocker.mkdir()  # unlink() -> IsADirectoryError
        (root / "logs" / "me.log").write_text("safe\n", encoding="utf-8")
        proc = run([sys.executable, str(HERE / "mirror_api.py"),
                    "sanitize-evidence", "--root", str(root),
                    "--out", str(root / "report.json")])
        expect_eq(proc.returncode, 3,
                  "a real unremovable token path exits 3", proc.stderr[-300:])
        report = json.loads((root / "report.json").read_text())
        expect_eq(report["ok"], False, "the report says not ok")
        expect(any(item["category"] == "token_remove_failed"
                   for item in report["errors"]),
               "the report carries the safe category")
        expect("Traceback" not in proc.stdout + proc.stderr,
               "no traceback is printed")


# ---------------------------------------------------------------------------
# Fix-round 5: the driver must obtain backend readiness AFTER the ACK and BEFORE
# the guard-status-on capture and the on-traffic.
# ---------------------------------------------------------------------------

def test_driver_readiness_ordering() -> None:
    text = (HERE / "driver.sh").read_text(encoding="utf-8")
    start = text.index("run_archive_case() {")
    body = text[start:text.index("\n}\n", start)]

    ack = body.index("wait-applied")
    ready = body.index("wait-mirror-ready")
    status_on = body.index('$ARTIFACTS_DIR/guard-status-on.json')
    on_traffic = body.index('"$EVIDENCE_ROOT/fixture/client-on.jsonl"')
    expect(ack < ready, "the authoritative ACK is waited for before readiness")
    expect(ready < status_on,
           "backend readiness is confirmed before guard-status-on is captured")
    expect(ready < on_traffic,
           "backend readiness is confirmed before the on-traffic is sent")
    expect("--expect-enabled" in body,
           "the readiness wait requires the enabled backend state")
    expect("--expect-revision" in body,
           "the readiness wait is scoped to the ACKed revision")
    expect("--expect-instance-id" in body,
           "the readiness wait is scoped to the pinned Guard instance")
    # A bounded deadline, never a fixed sleep or an unbounded wait.
    expect("--timeout 20" in body and "--interval 0.25" in body,
           "the readiness wait has an explicit bounded deadline and interval")
    expect('|| die "backend did not report mirroring enabled' in body,
           "a readiness failure fails the case instead of continuing")


def test_driver_status_enabled_is_the_readiness_record() -> None:
    """The evaluator reads status-enabled.json; it must be the readiness record."""
    text = (HERE / "driver.sh").read_text(encoding="utf-8")
    start = text.index("run_archive_case() {")
    body = text[start:text.index("\n}\n", start)]
    expect("--out \"$ARTIFACTS_DIR/status-enabled.json\"" in body,
           "the readiness result is written to status-enabled.json")
    expect('$EVIDENCE_ROOT/logs/apply-on-ack.json' in body,
           "the raw ACK is kept separately as evidence")
    # The guard-status-on artifact is derived from the caught-up record, so the
    # gate and that artifact cannot disagree.
    expect('data.get("guard")' in body,
           "guard-status-on.json is derived from the readiness record's guard view")


def test_run2_stale_evidence_still_fails() -> None:
    """The actual run-2 artifacts remain a FAIL; no retroactive credit."""
    stale = Path("/tmp/run2-x/evidence-tcp/artifacts")
    if not (stale / "status-enabled.json").is_file():
        # The run-2 evidence is not always unpacked locally; skip honestly.
        ok("run-2 stale evidence not present locally; check skipped")
        return
    with tempfile.TemporaryDirectory() as tmp:
        lab = build_lab(Path(tmp), "mirror-archive-tcp")
        for name in ("status-enabled.json", "guard-status-on.json"):
            (lab / "artifacts" / name).write_text(
                (stale / name).read_text(encoding="utf-8"), encoding="utf-8")
        proc = run([
            sys.executable, str(HERE / "verify_mirror.py"),
            "--phase", "archive", "--case", "mirror-archive-tcp",
            "--lab", str(lab), "--user", USER, "--actor-id", ACTOR_ID,
        ])
        data = json.loads(proc.stdout)
        expect_eq(data["gates"]["mirror_apply_acked"]["result"], "FAIL",
                  "the real run-2 guard view still fails the gate")
        expect_eq(proc.returncode, 1, "the run-2 evidence is not green")


def main() -> int:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            try:
                function()
            except Exception as error:
                bad(name, f"raised {type(error).__name__}: {error}")
    print(f"checks={CHECKS} failures={FAILS}")
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
