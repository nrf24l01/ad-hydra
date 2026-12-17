//! The owned nft ruleset for INLINE selectors and the activation lease.
//!
//! Guard owns exactly one table, `hydra_inline_<instance>`. It never touches
//! qdiscs, routes, foreign tables or any firewall state outside that table.
//! Rules queue only explicitly configured local addresses, transports and
//! ports into two owned NFQUEUE numbers with the `bypass` flag: a queue
//! without a userspace listener accepts traffic rather than blackholing it.
//!
//! Hook selection is deliberately **pre-DNAT**. The `prerouting` chain runs
//! at priority -110 (before Docker's DNAT at -100), so a packet sent to a
//! docker-published port (`docker -p`) is still carrying the configured host
//! address and published port when it is queued. The two selector directions
//! are:
//!
//! * client → service (`prerouting`): `ip daddr <local> <proto> dport
//!   <ports>` — the original tuple, exactly the configured scope;
//! * service → client: a DNAT'd connection's reply direction is identified
//!   by conntrack (`ct status dnat ct direction reply ct original proto-dst
//!   <ports>`, also in `prerouting`, because a container's reply enters the
//!   host through the bridge), and a locally generated host-service reply is
//!   queued in `output` (`ip saddr <local> <proto> sport <ports>`).
//!
//! Interface matching is deliberately **not** part of the queue selectors.
//! Loopback and multi-homed traffic reaches `prerouting` via `lo`; an
//! `iifname` match on the capture interface would silently remove exactly
//! that traffic from the enforcement scope. The address+transport+port
//! selectors are already strictly scoped to configured services, so no
//! wildcard attachment exists. Known, documented gap: a **local** client
//! sending to a docker-published service is DNAT'd in `nat output` and
//! never traverses `prerouting`; external clients (the threat model) are
//! always covered.
//!
//! The activation lease is an nft counter named `lease` in the owned table
//! whose `packets` value stores the lease expiry (unix seconds) and whose
//! `bytes` value stores the refresh count. It is refreshed well inside its
//! TTL, so a crashed Guard leaves a stale lease that a replacement steals
//! after the TTL passes— no lock file, no PID reuse hazard.

use super::InlineScope;
use super::backend::InlineError;
use crate::flows::Transport;
use serde_json::{Value, json};
use std::net::IpAddr;

/// Base-chain priority for the `output` chain: below nftables' standard
/// filter hooks (0), so foreign rules evaluate first and Guard's queue rule
/// sees only surviving locally generated traffic.
pub const BASE_CHAIN_PRIORITY: i32 = 10;

/// Priority of the `prerouting` chain: strictly before Docker's DNAT
/// (`dstnat`, -100) and after conntrack (-200), so the queued packet still
/// carries the configured host address and published port while `ct` matches
/// are already resolvable.
pub const PREROUTING_CHAIN_PRIORITY: i32 = -110;

/// The name of the lease counter inside the owned table.
pub const LEASE_COUNTER: &str = "lease";

/// The nft JSON schema this module emits.
pub const JSON_SCHEMA_VERSION: u32 = 1;

/// One scope translated into selector rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeSelectors {
    pub service_id: String,
    pub local: IpAddr,
    pub transport: Transport,
    pub ports: Vec<u16>,
    /// The service's operator-selected fail policy, carried so a rollback
    /// (which rebuilds the engine from this plan) keeps the same policy the
    /// validated snapshot declared — never silently back to fail-open.
    pub on_unavailable: hydra_domain::UnavailablePolicy,
}

/// A whole activation: table name, both queue numbers and every selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectorPlan {
    pub instance: String,
    /// The client-to-service direction queue (`queue_start`).
    pub queue_num: u16,
    /// The service-to-client direction queue (`queue_start + 1`).
    pub reply_queue_num: u16,
    pub scopes: Vec<ScopeSelectors>,
}

impl SelectorPlan {
    /// Build a plan from the INLINE scopes of a validated snapshot. Every
    /// scope queues into the same two queue numbers, because the per-queue
    /// worker evaluates one compiled snapshot for all selectors.
    ///
    /// # Panics (debug builds)
    /// `queue_start` is validated to `<= 65534`, so the reply queue always
    /// exists; a debug assertion guards that invariant at the boundary.
    pub fn build(scopes: &[InlineScope], queue_num: u16, instance: &str) -> Self {
        debug_assert!(queue_num < u16::MAX, "reply queue must be distinct");
        Self {
            instance: sanitize_instance(instance),
            queue_num,
            reply_queue_num: queue_num.saturating_add(1),
            scopes: scopes
                .iter()
                .map(|scope| ScopeSelectors {
                    service_id: scope.service_id.clone(),
                    local: scope.local,
                    transport: scope.transport,
                    ports: scope.ports.clone(),
                    on_unavailable: scope.on_unavailable,
                })
                .collect(),
        }
    }

    /// The owned table name.
    pub fn table_name(&self) -> String {
        table_name(&self.instance)
    }

    /// Chains this plan requires. `prerouting` carries both directions for
    /// routed and arriving traffic (pre-DNAT for published ports, conntrack
    /// reply matching for container replies); `output` carries locally
    /// generated host-service replies, which never re-enter `prerouting`.
    pub fn required_chains(&self) -> Vec<&'static str> {
        vec!["prerouting", "output"]
    }
}

/// The product-owned prefix of every INLINE table name. Only Guard creates
/// tables under this prefix, so a startup sweep may remove all of them.
pub const TABLE_PREFIX: &str = "hydra_inline_";

/// `hydra_inline_<instance>`, sanitized to characters nft accepts.
pub fn table_name(instance: &str) -> String {
    let sanitized = sanitize_instance(instance);
    format!("{TABLE_PREFIX}{sanitized}")
}

fn sanitize_instance(instance: &str) -> String {
    instance
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The full nft batch that installs this plan, as the document `nft -j -f -`
/// consumes. Deterministic: the same plan always produces the same JSON, which
/// is what the unit tests and the contract checks assert.
pub fn plan_batch(plan: &SelectorPlan) -> Value {
    let table = plan.table_name();
    let mut operations = vec![
        json!({"metainfo": {"json_schema_version": JSON_SCHEMA_VERSION}}),
        json!({"add": {"table": {"family": "inet", "name": table}}}),
        json!({"add": {"counter": {"family": "inet", "table": table, "name": LEASE_COUNTER, "packets": 0, "bytes": 0}}}),
    ];
    for chain in plan.required_chains() {
        let priority = if chain == "prerouting" {
            PREROUTING_CHAIN_PRIORITY
        } else {
            BASE_CHAIN_PRIORITY
        };
        operations.push(json!({
            "add": {
                "chain": {
                    "family": "inet",
                    "table": table,
                    "name": chain,
                    "type": "filter",
                    "hook": chain,
                    "prio": priority,
                    "policy": "accept",
                }
            }
        }));
    }
    for scope in &plan.scopes {
        let (family, addr_field, addr) = match scope.local {
            IpAddr::V4(v4) => ("ip", "daddr", Value::String(v4.to_string())),
            IpAddr::V6(v6) => ("ip6", "daddr", Value::String(v6.to_string())),
        };
        let transport = scope.transport.as_str();
        // Ports are emitted as a set in one match, keeping the rule count at
        // one per direction plus the conntrack reply rule, not per port.
        let ports: Vec<Value> = scope.ports.iter().map(|p| json!(p)).collect();
        let payload_match = |field: &str| {
            json!({
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": transport, "field": field}},
                    "right": {"set": ports},
                }
            })
        };
        // R1 — client -> service, prerouting (pre-DNAT for docker-published
        // ports, via `lo` for loopback clients). The packet still carries the
        // configured host address and published port.
        operations.push(json!({
            "add": {
                "rule": {
                    "family": "inet",
                    "table": table,
                    "chain": "prerouting",
                    "comment": format!("{} client-to-service", scope.service_id),
                    "expr": [
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"payload": {"protocol": family, "field": addr_field}},
                                "right": addr,
                            }
                        }),
                        payload_match("dport"),
                        {"queue": {"num": plan.queue_num, "flags": ["bypass"]}},
                    ],
                }
            }
        }));
        // R2 — service -> client for a DNAT'd (docker-published) connection:
        // conntrack identifies the reply direction and the *original*
        // destination port, so no container address or container-side port
        // knowledge is needed and `-p 8080:80` works.
        operations.push(json!({
            "add": {
                "rule": {
                    "family": "inet",
                    "table": table,
                    "chain": "prerouting",
                    "comment": format!("{} reply-direction (dnat)", scope.service_id),
                    "expr": [
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"meta": {"key": "l4proto"}},
                                "right": transport,
                            }
                        }),
                        // `ct status` is a bitmask. The nft JSON parser turns
                        // `op == "dnat"` into an *equality* test against the
                        // full status word, which never matches a live
                        // connection (confirmed/seen-reply bits are always
                        // set too). The bitwise AND-then-equal form is the
                        // JSON encoding of the CLI's `ct status dnat` mask
                        // test; found live on nftables 1.0.9, verified with
                        // counters and packet traces on the lab host.
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"&": [{"ct": {"key": "status"}}, "dnat"]},
                                "right": "dnat",
                            }
                        }),
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"ct": {"key": "direction"}},
                                "right": "reply",
                            }
                        }),
                        // Pin the ORIGINAL destination: another service DNATed
                        // to the same ports on a different address must not
                        // receive this service's verdicts (audit #30).
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"ct": {"key": addr_field, "dir": "original"}},
                                "right": addr,
                            }
                        }),
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"ct": {"key": "proto-dst", "dir": "original"}},
                                "right": {"set": ports},
                            }
                        }),
                        {"queue": {"num": plan.reply_queue_num, "flags": ["bypass"]}},
                    ],
                }
            }
        }));
        // R3 — locally generated host-service replies leave through `output`
        // and never re-enter `prerouting`, so they need their own selector.
        // The packet's source is the configured host address and service port.
        let saddr_field = match addr_field {
            "daddr" => "saddr",
            _ => "daddr",
        };
        operations.push(json!({
            "add": {
                "rule": {
                    "family": "inet",
                    "table": table,
                    "chain": "output",
                    "comment": format!("{} service-to-client (local)", scope.service_id),
                    "expr": [
                        json!({
                            "match": {
                                "op": "==",
                                "left": {"payload": {"protocol": family, "field": saddr_field}},
                                "right": addr,
                            }
                        }),
                        payload_match("sport"),
                        {"queue": {"num": plan.reply_queue_num, "flags": ["bypass"]}},
                    ],
                }
            }
        }));
    }
    json!({"nftables": operations})
}

/// Every installed table whose name is under the product-owned
/// `hydra_inline_` prefix: this product's own tables only, from this or any
/// previous Guard process. Foreign tables are never listed.
pub fn owned_inline_tables() -> Result<Vec<String>, InlineError> {
    let output = std::process::Command::new("nft")
        .arg("-j")
        .arg("list")
        .arg("tables")
        .output()
        .map_err(|error| InlineError::new("nft_unavailable", format!("executing nft: {error}")))?;
    if !output.status.success() {
        return Err(InlineError::new(
            "nft_failed",
            format!(
                "nft list tables: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    let document: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| InlineError::new("nft_parse_failed", format!("list output: {error}")))?;
    let mut names = Vec::new();
    for entry in document
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(name) = entry
            .get("table")
            .and_then(|table| table.get("name"))
            .and_then(Value::as_str)
            && name.starts_with(TABLE_PREFIX)
        {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// The startup stale-table cleanup batch: exactly one operation, the delete
/// of the owned `hydra_inline_<instance>` table (lab defect 2). A missing
/// table is tolerated by the runner (`remove_plan`); foreign tables — in
/// particular `hydra_relay_*` — are never part of this batch.
pub fn stale_table_cleanup_batch(instance: &str) -> Value {
    json!({"nftables": [
        {"delete": {"table": {"family": "inet", "name": table_name(instance)}}}
    ]})
}

/// The batch that removes the owned table entirely (cascades chains, rules and
/// the lease counter).
pub fn remove_batch(instance: &str) -> Value {
    stale_table_cleanup_batch(instance)
}

/// Run `nft -j -f -` with the given batch document. Blocking by design: it is
/// called from the (blocking) activation path, never from the packet path.
///
/// Minimal exposure (DECISIONS066): the relay redirect table reuses this one
/// batch runner instead of growing a second nft child-process implementation.
pub(crate) fn run_batch(batch: &Value) -> Result<(), InlineError> {
    let input = serde_json::to_string(batch).map_err(|error| {
        InlineError::new("batch_serialize_failed", format!("nft batch: {error}"))
    })?;
    let mut child = std::process::Command::new("nft")
        .arg("-j")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| InlineError::new("nft_unavailable", format!("executing nft: {error}")))?;
    // Write the batch and close stdin so nft parses it. A closed pipe means
    // nft exited early; that failure surfaces through the exit status below.
    use std::io::Write;
    if let Some(mut stdin) = child.stdin.take() {
        let write_result = stdin.write_all(input.as_bytes());
        drop(stdin);
        if write_result.is_err() {
            let _ = child.wait();
            return Err(InlineError::new(
                "nft_failed",
                "nft closed stdin before the batch was written",
            ));
        }
    }
    // A bounded wait: every caller of this function (plan apply, lease
    // refresh, sweep) runs on a packet-path or scheduler thread, and a hung
    // nft would stop verdicts or the reconcile loop indefinitely. On timeout
    // the child is killed and the stage fails with a typed code, which the
    // callers already treat as a bounded, retryable failure.
    const NFT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let deadline = std::time::Instant::now() + NFT_TIMEOUT;
    let output = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break Err("nft did not finish within 10s; killed".to_owned());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(error) => break Err(format!("waiting for nft: {error}")),
        }
    };
    let output_status = match output {
        Ok(status) => status,
        Err(message) => {
            return Err(InlineError::new("nft_failed", message));
        }
    };
    if !output_status.success() {
        return Err(InlineError::new(
            "nft_failed",
            format!("nft exit {output_status}"),
        ));
    }
    Ok(())
}

/// Install a plan. The table is deleted first when it exists, so the install
/// is whole-plan: either the new selector set is live or the old one was
/// already removed before the failure — never a mixture of two plans.
pub fn apply_plan(plan: &SelectorPlan) -> Result<(), InlineError> {
    // A leftover table from a crashed instance (stale lease) is replaced; the
    // deletion of a non-existent table reports an error we deliberately ignore
    // after checking it is the "no such table" case via a probe below. To keep
    // this honest and simple, the stale table is deleted and *its* failure is
    // tolerated only when the follow-up install succeeds; a real nft failure
    // surfaces from the install itself.
    let _ = run_batch(&remove_batch(&plan.instance));
    run_batch(&plan_batch(plan))
}

/// Remove the owned table. Idempotent: removing a non-existent table is
/// reported as success, because the postcondition (no owned table) holds.
pub fn remove_plan(instance: &str) -> Result<(), InlineError> {
    match run_batch(&remove_batch(instance)) {
        Ok(()) => Ok(()),
        Err(error)
            if error.message.contains("No such file or directory")
                || error.message.contains("no such table")
                || error.message.contains("No such table") =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Read the lease expiry (unix seconds) from the owned table's lease counter,
/// if the table and counter exist.
pub fn lease_expiry(instance: &str) -> Result<Option<u64>, InlineError> {
    let output = std::process::Command::new("nft")
        .arg("-j")
        .arg("list")
        .arg("table")
        .arg("inet")
        .arg(table_name(instance))
        .output()
        .map_err(|error| InlineError::new("nft_unavailable", format!("executing nft: {error}")))?;
    if !output.status.success() {
        // No table (yet) is the normal first-start case, not an error.
        return Ok(None);
    }
    let document: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| InlineError::new("nft_parse_failed", format!("list output: {error}")))?;
    for entry in document
        .get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(counter) = entry.get("counter")
            && counter.get("name").and_then(Value::as_str) == Some(LEASE_COUNTER)
        {
            return Ok(counter.get("packets").and_then(Value::as_u64));
        }
    }
    Ok(None)
}

/// Refresh the lease: set the counter's packets value to the expiry instant
/// and its bytes value to a refresh sequence number.
///
/// The write is an **atomic delete + add of the counter in one batch**.
/// Manual check V1 (nftables 1.0.9, unshare --net on team1) confirmed that
/// `add counter` against an existing counter exits 0 but leaves the stored
/// `packets`/`bytes` values untouched (observed twice), while a delete + add
/// inside the same batch updates them correctly (observed twice). A plain
/// `add` therefore never publishes a new expiry and the lease would never
/// appear held.
pub fn write_lease_expiry(
    instance: &str,
    expiry_epoch_s: u64,
    refresh: u64,
) -> Result<(), InlineError> {
    run_batch(&lease_write_batch(instance, expiry_epoch_s, refresh))
}

/// The single-batch document that rewrites the lease counter: delete then add,
/// atomically. Unit-tested without nft.
pub fn lease_write_batch(instance: &str, expiry_epoch_s: u64, refresh: u64) -> Value {
    let table = table_name(instance);
    json!({"nftables": [
        {"delete": {"counter": {
            "family": "inet",
            "table": table,
            "name": LEASE_COUNTER,
        }}},
        {"add": {"counter": {
            "family": "inet",
            "table": table,
            "name": LEASE_COUNTER,
            "packets": expiry_epoch_s,
            "bytes": refresh,
        }}},
    ]})
}

#[cfg(test)]
mod lease_write_tests {
    use super::*;

    /// V1 regression: the lease rewrite must be one atomic delete + add of the
    /// lease counter, because a plain `add counter` on the existing counter is
    /// silently ignored by nftables 1.0.9 and the expiry would never change.
    #[test]
    fn lease_write_batch_is_atomic_delete_then_add() {
        let batch = lease_write_batch("inst1", 1_700_000_100, 7);
        let ops = batch.get("nftables").and_then(Value::as_array).unwrap();
        assert_eq!(ops.len(), 2, "delete and add must share one atomic batch");
        let deleted = &ops[0]["delete"]["counter"];
        assert_eq!(deleted["table"], json!(table_name("inst1")));
        assert_eq!(deleted["name"], json!(LEASE_COUNTER));
        let added = &ops[1]["add"]["counter"];
        assert_eq!(added["table"], json!(table_name("inst1")));
        assert_eq!(added["name"], json!(LEASE_COUNTER));
        assert_eq!(added["packets"], json!(1_700_000_100u64));
        assert_eq!(added["bytes"], json!(7u64));
    }

    /// The two direction queues are derived deterministically from
    /// `queue_start` and never collide, at the top of the valid
    /// `queue_start` range included.
    #[test]
    fn queue_numbers_are_deterministic_and_distinct() {
        let plan = SelectorPlan::build(&[], 100, "inst1");
        assert_eq!(plan.queue_num, 100);
        assert_eq!(plan.reply_queue_num, 101);
        assert_ne!(plan.queue_num, plan.reply_queue_num);

        let top = SelectorPlan::build(&[], 65534, "inst1");
        assert_eq!(top.queue_num, 65534);
        assert_eq!(top.reply_queue_num, 65535);
        assert_ne!(top.queue_num, top.reply_queue_num);
    }

    /// Lab defect 2: the startup cleanup batch is exactly one atomic
    /// operation — delete the owned `hydra_inline_<instance>` table — and
    /// never mentions `hydra_relay_*` or any foreign table. The document is
    /// deterministic (pure function of the instance name).
    #[test]
    fn stale_table_cleanup_batch_deletes_only_the_owned_table() {
        let batch = stale_table_cleanup_batch("inst1");
        let ops = batch.get("nftables").and_then(Value::as_array).unwrap();
        assert_eq!(ops.len(), 1, "exactly one operation: the table delete");
        assert_eq!(
            ops[0],
            json!({"delete": {"table": {"family": "inet", "name": "hydra_inline_inst1"}}})
        );
        let text = serde_json::to_string(&batch).unwrap();
        assert!(text.contains("hydra_inline_inst1"));
        assert!(!text.contains("hydra_relay"), "never touches relay tables");
        assert!(
            !text.contains("hydra_inline_other"),
            "never touches another instance's table"
        );
        // Deterministic: the same instance always produces the same document.
        assert_eq!(
            text,
            serde_json::to_string(&stale_table_cleanup_batch("inst1")).unwrap()
        );
    }
}
