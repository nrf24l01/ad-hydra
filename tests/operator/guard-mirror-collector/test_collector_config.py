#!/usr/bin/env python3
"""Pure tests for the M2 collector lab config renderer/validator.

RED/GREEN: written before ``collector_config.py``. No Guard, Core, socket,
network or VM is touched. The validator parses the rendered TOML/JSON with
``tomllib``/``json`` so a driver bug cannot smuggle a second service, a foreign
port, an HMAC collector or a path outside the lab into a run.
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent.parent
sys.path.insert(0, str(HERE))

import collector_config  # noqa: E402

LAB = "/root/hydra-mirror-collector-20261205T000000Z-abcd1234"
SOCKET = f"{LAB}/run/collector/collector.sock"
TOKEN = "abcd1234"
OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"


def render(case: str) -> dict:
    return collector_config.render(
        case,
        lab_root=LAB,
        lab_uid=0,
        token=TOKEN,
        object_sha=OBJECT_SHA,
        veth="hmc0",
        subnet="10.213.77",
        collector_path=SOCKET,
        expected_uid=0,
        collector_id="lab-collector",
    )


def test_off_template_is_disabled_and_has_no_trust() -> None:
    rendered = render("collector-off")
    guard = tomllib.loads(rendered["guard"])
    assert guard["mirror"]["enabled"] is False
    assert "mirror_trust" not in guard
    assert rendered["operations"] is None
    gates, details = collector_config.check(
        "collector-off",
        guard_text=rendered["guard"],
        core_text=rendered["core"],
        operations_text=None,
    )
    assert all(gates.values()), (gates, details)


def test_on_template_has_one_private_unix_collector() -> None:
    for case in ("collector-on-tcp", "collector-on-udp"):
        rendered = render(case)
        guard = tomllib.loads(rendered["guard"])
        assert guard["mirror"]["enabled"] is True
        trust = guard["mirror_trust"]
        assert trust["lab_mode"] is False
        assert trust["archive_root"] == guard["mirror"]["archive_root"]
        assert trust["workers"] == 2
        assert trust["opposing"] == []
        collectors = trust["collectors"]
        assert len(collectors) == 1
        collector = collectors[0]
        assert collector["collector_id"] == "lab-collector"
        assert collector["enabled"] is True
        assert collector["endpoint"] == {"kind": "unix", "path": SOCKET}
        assert collector["auth"] == {"kind": "unix_local_socket", "expected_uid": 0}
        gates, details = collector_config.check(
            case,
            guard_text=rendered["guard"],
            core_text=rendered["core"],
            operations_text=rendered["operations"],
            collector_path=SOCKET,
            expected_uid=0,
        )
        assert all(gates.values()), (gates, details)


def test_operations_json_matches_the_actual_core_dto_shape() -> None:
    rendered = render("collector-on-tcp")
    operations = json.loads(rendered["operations"])
    assert set(operations) == {"mirror_allowlist"}
    allowlist = operations["mirror_allowlist"]
    assert set(allowlist) == {"lab_mode", "collectors"}
    assert allowlist["lab_mode"] is False
    assert len(allowlist["collectors"]) == 1
    collector = allowlist["collectors"][0]
    assert set(collector) == {"collector_id", "endpoint", "auth", "enabled"}
    assert collector["endpoint"] == {"kind": "unix", "path": SOCKET}
    assert collector["auth"] == {"kind": "unix_local_socket", "expected_uid": 0}
    gates, details = collector_config.check_operations(
        rendered["operations"], collector_path=SOCKET, expected_uid=0
    )
    assert all(gates.values()), (gates, details)


def test_render_is_deterministic() -> None:
    assert render("collector-on-tcp") == render("collector-on-tcp")


def test_mismatched_archive_roots_are_rejected() -> None:
    rendered = render("collector-on-tcp")
    guard = tomllib.loads(rendered["guard"])
    guard["mirror_trust"]["archive_root"] = "/tmp/elsewhere"
    text = collector_config._dump_toml(guard)
    gates, details = collector_config.check(
        "collector-on-tcp",
        guard_text=text,
        core_text=rendered["core"],
        operations_text=rendered["operations"],
        collector_path=SOCKET,
        expected_uid=0,
    )
    assert gates["guard_trust_root_matches"] is False
    assert details["guard_trust_root_matches"] is False


def test_second_service_and_foreign_port_are_rejected() -> None:
    rendered = render("collector-on-tcp")
    core = json.loads(rendered["core"])
    core["services"].append(dict(core["services"][0], id="guard-extra"))
    gates, _ = collector_config.check(
        "collector-on-tcp",
        guard_text=rendered["guard"],
        core_text=json.dumps(core),
        operations_text=rendered["operations"],
        collector_path=SOCKET,
        expected_uid=0,
    )
    assert gates["snapshot_single_service"] is False
    core = json.loads(rendered["core"])
    core["services"][0]["backend"]["service_ports"] = [9999]
    gates, _ = collector_config.check(
        "collector-on-tcp",
        guard_text=rendered["guard"],
        core_text=json.dumps(core),
        operations_text=rendered["operations"],
        collector_path=SOCKET,
        expected_uid=0,
    )
    assert gates["snapshot_service_port"] is False


def test_unix_collector_path_validation() -> None:
    for bad in (
        "",
        "relative/collector.sock",
        "/root/../etc/collector.sock",
        "/" + "a" * 100,
        "/root/bad\x00path",
        "/root/bad\npath",
    ):
        try:
            collector_config.validate_collector_path(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted unsafe collector path {bad!r}")


def test_unix_without_uid_is_rejected() -> None:
    operations = json.loads(render("collector-on-tcp")["operations"])
    operations["mirror_allowlist"]["collectors"][0]["auth"] = {"kind": "unix_local_socket"}
    gates, details = collector_config.check_operations(json.dumps(operations))
    assert gates["operations_collector_expected_uid"] is False
    assert "collector_auth_required" in details["problems"] or any(
        "uid" in problem for problem in details["problems"]
    )


def test_hmac_is_rejected_as_unsupported() -> None:
    operations = json.loads(render("collector-on-tcp")["operations"])
    operations["mirror_allowlist"]["collectors"][0]["auth"] = {
        "kind": "hmac_shared_secret",
        "credential_ref": "env:COLLECTOR_KEY",
    }
    gates, details = collector_config.check_operations(json.dumps(operations))
    assert gates["operations_no_hmac"] is False
    assert any("collector_auth_unsupported" in problem for problem in details["problems"])


def test_tcp_collector_requires_lab_mode_and_loopback() -> None:
    operations = json.loads(render("collector-on-tcp")["operations"])
    operations["mirror_allowlist"]["collectors"][0]["endpoint"] = {
        "kind": "tcp",
        "address": "127.0.0.1:9000",
    }
    operations["mirror_allowlist"]["collectors"][0]["auth"] = {"kind": "lab_no_auth"}
    gates, details = collector_config.check_operations(json.dumps(operations))
    assert gates["operations_no_tcp"] is False
    assert any("lab_mode_required" in problem for problem in details["problems"])


def test_off_template_matches_the_reused_m1_off_shape() -> None:
    # Reuse the M1 renderer read-only as a cross-check of the Team2 off shape.
    sys.path.insert(0, str(HERE.parent / "guard-mirror"))
    import mirror_config  # noqa: E402

    ours = tomllib.loads(render("collector-off")["guard"])
    theirs = tomllib.loads(
        mirror_config.render_guard_toml(
            "mirror-off",
            lab_root=LAB,
            lab_uid=0,
            token=TOKEN,
            object_sha=OBJECT_SHA,
            veth="hmc0",
            subnet="10.213.77",
        )
    )
    assert ours["mirror"] == theirs["mirror"]
    assert "mirror_trust" not in theirs
    assert ours["snapshot"] == theirs["snapshot"]


def test_rust_dto_field_names_do_not_drift() -> None:
    dto = (REPO / "apps/hydra-core/src/modules/mirroring/dto.rs").read_text(encoding="utf-8")
    trust = (REPO / "apps/hydra-guard/src/config/mirror.rs").read_text(encoding="utf-8")
    operations = (REPO / "apps/hydra-core/src/infrastructure/operations.rs").read_text(
        encoding="utf-8"
    )
    for token in (
        "pub struct AllowlistInput",
        "pub struct ApprovedCollectorInput",
        "pub enum CollectorEndpointInput",
        "pub enum CollectorAuthInput",
        "pub lab_mode: bool",
        "pub collectors: Vec<ApprovedCollectorInput>",
        "pub collector_id: String",
        "pub endpoint: CollectorEndpointInput",
        "pub auth: CollectorAuthInput",
        "expected_uid: u32",
        "HmacSharedSecret",
        "LabNoAuth",
    ):
        assert token in dto, token
    for token in (
        "pub struct MirrorTrustConfig",
        "pub lab_mode: bool",
        "pub collectors: Vec<ApprovedCollector>",
        "pub archive_root: PathBuf",
        "pub workers: usize",
        "pub opposing: Vec<SocketAddr>",
    ):
        assert token in trust, token
    assert "pub mirror_allowlist: hydra_domain::mirroring::ApprovedCollectorAllowlist" in operations


def test_write_private_file_is_0600_and_atomic() -> None:
    import os
    import stat
    import tempfile

    directory = Path(tempfile.mkdtemp(dir="/tmp/opencode")) / "core"
    target = directory / "operations.json"
    collector_config.write_private_file(str(target), '{"mirror_allowlist":{}}\n')
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600, oct(mode)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert target.read_text(encoding="utf-8") == '{"mirror_allowlist":{}}\n'
    # No leftover temp files.
    leftovers = [name for name in os.listdir(directory) if name.startswith(".")]
    assert not leftovers, leftovers


def test_write_private_file_refuses_symlink_target() -> None:
    import tempfile

    directory = Path(tempfile.mkdtemp(dir="/tmp/opencode"))
    real = directory / "real.json"
    real.write_text("x", encoding="utf-8")
    link = directory / "operations.json"
    link.symlink_to(real)
    try:
        collector_config.write_private_file(str(link), "y")
    except OSError:
        pass
    else:
        # os.replace would follow the symlink; the target must not be written.
        assert real.read_text(encoding="utf-8") == "x"


def test_core_operations_mode_requirement_matches() -> None:
    # Core refuses an --operations file unless it is a private regular file:
    # mode & 0o077 == 0 and nlink == 1 (operations.rs). Our writer must satisfy
    # that, and the source is the drift authority.
    operations = (REPO / "apps/hydra-core/src/infrastructure/operations.rs").read_text(
        encoding="utf-8"
    )
    assert "metadata.mode() & 0o077 == 0" in operations
    assert "metadata.nlink() == 1" in operations
    import stat
    import tempfile

    directory = Path(tempfile.mkdtemp(dir="/tmp/opencode")) / "core"
    target = directory / "operations.json"
    collector_config.write_private_file(str(target), "{}")
    info = target.stat()
    assert stat.S_IMODE(info.st_mode) & 0o077 == 0
    assert info.st_nlink == 1


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
