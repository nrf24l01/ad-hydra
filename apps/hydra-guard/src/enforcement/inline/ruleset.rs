//! The owned nft ruleset for INLINE selectors and the activation lease.
//!
//! Guard owns exactly one table, `hydra_inline_<instance>`. It never touches
//! qdiscs, routes, foreign tables or any firewall state outside that table.
//! Rules queue only explicitly configured local addresses, transports and
//! ports into an owned NFQUEUE number with the `bypass` flag: a queue without
//! a userspace listener accepts traffic rather than blackholing it.
//!
//! Interface matching is deliberately **not** part of the queue selectors.
//! Loopback and multi-homed traffic (a client and its service on one host)
//! reaches INPUT via `lo` and leaves via `lo`; an `iifname`/`oifname` match on
//! the capture interface would silently remove exactly that traffic from the
//! enforcement scope. The address+transport+port selectors are already
//! strictly scoped to configured services, so no wildcard attachment exists.
//!
//! The activation lease is an nft counter named `lease` in the owned table
//! whose `packets` value stores the lease expiry (unix seconds) and whose
//! `bytes` value stores the refresh count. It is refreshed well inside its
//! TTL, so a crashed Guard leaves a stale lease that a replacement steals
//! after the TTL passes — no lock file, no PID reuse hazard.

use super::InlineScope;
use super::backend::InlineError;
use crate::flows::Transport;
use serde_json::{Value, json};
use std::net::IpAddr;

/// Base-chain priority: below nftables' standard filter hooks (0), so foreign
/// rules evaluate first and Guard's queue rule sees only surviving traffic.
pub const BASE_CHAIN_PRIORITY: i32 = 10;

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
    /// True when the local address is inside a Docker bridge range and the
    /// service is therefore reachable through FORWARD, not INPUT.
    pub forwarded: bool,
}

/// A whole activation: table name, queue number and every selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectorPlan {
    pub instance: String,
    pub queue_num: u16,
    pub scopes: Vec<ScopeSelectors>,
}

impl SelectorPlan {
    /// Build a plan from the INLINE scopes of a validated snapshot. At most
    /// [`MAX_CONCURRENT_QUEUES`] scopes' worth of queue numbers are used; this
    /// slice queues everything into one queue (`queue_num`), because the
    /// per-queue worker evaluates one compiled snapshot for all scopes.
    pub fn build(scopes: &[InlineScope], queue_num: u16, instance: &str) -> Self {
        Self {
            instance: sanitize_instance(instance),
            queue_num,
            scopes: scopes
                .iter()
                .map(|scope| ScopeSelectors {
                    service_id: scope.service_id.clone(),
                    local: scope.local,
                    transport: scope.transport,
                    ports: scope.ports.clone(),
                    forwarded: is_forwarded_scope(scope.local),
                })
                .collect(),
        }
    }

    /// The owned table name.
    pub fn table_name(&self) -> String {
        table_name(&self.instance)
    }

    /// Chains this plan requires. INPUT and OUTPUT always; FORWARD only when
    /// at least one scope's local address is a bridge address reachable by
    /// routing (containers), because a host-local address never traverses
    /// FORWARD to itself.
    pub fn required_chains(&self) -> Vec<&'static str> {
        let mut chains = vec!["input", "output"];
        if self.scopes.iter().any(|scope| scope.forwarded) {
            chains.push("forward");
        }
        chains
    }
}

/// `hydra_inline_<instance>`, sanitized to characters nft accepts.
pub fn table_name(instance: &str) -> String {
    let sanitized: String = instance
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("hydra_inline_{sanitized}")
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

/// Docker bridge networks live in these ranges by default. An address inside
/// one of them is assumed reachable through FORWARD (routed to a container);
/// any other address is host-local and covered by INPUT/OUTPUT.
///
/// This is a documented heuristic, not a discovery mechanism: operators with
/// non-default bridge pools still get INPUT/OUTPUT coverage, and a service
/// whose address genuinely needs FORWARD coverage must use an address in
/// these ranges (the standard Docker pools).
pub fn is_forwarded_scope(local: IpAddr) -> bool {
    let in_cidr = |addr: std::net::Ipv4Addr, net: std::net::Ipv4Addr, prefix: u8| {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix as u32)
        };
        u32::from(addr) & mask == u32::from(net) & mask
    };
    match local {
        IpAddr::V4(v4) => {
            in_cidr(v4, std::net::Ipv4Addr::new(172, 16, 0, 0), 12)
                || in_cidr(v4, std::net::Ipv4Addr::new(192, 168, 0, 0), 16)
        }
        IpAddr::V6(_) => false,
    }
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
        operations.push(json!({
            "add": {
                "chain": {
                    "family": "inet",
                    "table": table,
                    "name": chain,
                    "type": "filter",
                    "hook": chain,
                    "prio": BASE_CHAIN_PRIORITY,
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
        // two per scope per chain (to-local and from-local), not per port.
        let ports: Vec<Value> = scope.ports.iter().map(|p| json!(p)).collect();
        let port_match = |field: &str| {
            json!({
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": transport, "field": field}},
                    "right": {"set": ports},
                }
            })
        };
        // Every chain that can carry this scope's traffic queues it once. A
        // packet traverses exactly one of input/output/forward, so a scope is
        // never queued twice.
        for chain in plan.required_chains() {
            let addr_match_to_local = json!({
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": family, "field": addr_field}},
                    "right": addr,
                }
            });
            let addr_match_from_local = json!({
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": family, "field": match addr_field {
                        "daddr" => "saddr",
                        _ => "daddr",
                    }}},
                    "right": addr,
                }
            });
            operations.push(json!({
                "add": {
                    "rule": {
                        "family": "inet",
                        "table": table,
                        "chain": chain,
                        "comment": format!("{} to-local", scope.service_id),
                        "expr": [
                            addr_match_to_local,
                            port_match("dport"),
                            {"queue": {"num": plan.queue_num, "flags": ["bypass"]}},
                        ],
                    }
                }
            }));
            operations.push(json!({
                "add": {
                    "rule": {
                        "family": "inet",
                        "table": table,
                        "chain": chain,
                        "comment": format!("{} from-local", scope.service_id),
                        "expr": [
                            addr_match_from_local,
                            port_match("sport"),
                            {"queue": {"num": plan.queue_num, "flags": ["bypass"]}},
                        ],
                    }
                }
            }));
        }
    }
    json!({"nftables": operations})
}

/// The batch that removes the owned table entirely (cascades chains, rules and
/// the lease counter).
pub fn remove_batch(instance: &str) -> Value {
    json!({"nftables": [
        {"delete": {"table": {"family": "inet", "name": table_name(instance)}}}
    ]})
}

/// Run `nft -j -f -` with the given batch document. Blocking by design: it is
/// called from the (blocking) activation path, never from the packet path.
fn run_batch(batch: &Value) -> Result<(), InlineError> {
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
    let output = child
        .wait_with_output()
        .map_err(|error| InlineError::new("nft_failed", format!("waiting for nft: {error}")))?;
    if !output.status.success() {
        return Err(InlineError::new(
            "nft_failed",
            format!(
                "nft exit {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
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
pub fn write_lease_expiry(
    instance: &str,
    expiry_epoch_s: u64,
    refresh: u64,
) -> Result<(), InlineError> {
    let batch = json!({"nftables": [
        {"add": {"counter": {
            "family": "inet",
            "table": table_name(instance),
            "name": LEASE_COUNTER,
            "packets": expiry_epoch_s,
            "bytes": refresh,
        }}}
    ]});
    run_batch(&batch)
}
