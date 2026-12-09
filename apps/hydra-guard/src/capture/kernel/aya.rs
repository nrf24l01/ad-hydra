//! Aya-backed TCX attachment, scope publication and ring-buffer drain
//! (`--features kernel`).
//!
//! This is the only kernel-touching userspace code. It loads the object the
//! kernel build produced at the pinned repository path, verifies its digest,
//! publishes the service scope through the shared ABI encoder, attaches one
//! explicit TCX ingress and one explicit TCX egress link to exactly the
//! configured interface, and drains the single ring buffer through `AsyncFd`
//! (edge-triggered readiness; no busy-spin).
//!
//! It never adds a qdisc, never selects the netlink backend, never pins a link,
//! never touches routing/firewall state, and never parses an application
//! protocol.

use super::verify_digest;
use crate::capture::KernelCounters;
use crate::enforcement::{
    AttachPlan, Attachment, AttachmentInfo, KernelBackend, KernelError, KernelStatus,
};
use aya::{
    Ebpf,
    maps::{Array, MapData, PerCpuArray, RingBuf},
    programs::{SchedClassifier, TcAttach, TcAttachType, links::LinkOrder},
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::io::unix::AsyncFd;

/// The object built by `scripts/build-ebpf.sh` for this workspace revision.
///
/// The path is repository-relative and fixed. The object is trusted input from
/// the build pipeline; there is no API that accepts an uploaded object.
pub const EMBEDDED_OBJECT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/generated/hydra-ebpf/guard-ebpf.o"
));

/// Pinned artifact digest exported by the build script, if the build provided it.
///
/// NOTE: the `kernel` feature is written against the published Aya 0.16 API and
/// the published `hydra-ebpf-common` ABI, but it is **NOT COMPILED** in an
/// environment without the Aya crate or the built BPF object. The default build
/// (this file's `#[cfg(feature = "kernel")]` gate) is unaffected. See
/// `docs/guard-userspace-implementation.md` for the exact verification status.
pub const EMBEDDED_SHA256: Option<&str> = option_env!("HYDRA_GUARD_EBPF_SHA256");

/// Program names exported by the kernel object. The kernel peer publishes these
/// names; a missing name is a load failure, never a fallback.
pub const INGRESS_PROGRAM: &str = "guard_ingress";
pub const EGRESS_PROGRAM: &str = "guard_egress";

const SCOPES_MAP: &str = "SCOPES";
const SCOPE_COUNT_MAP: &str = "SCOPE_COUNT";
const EVENTS_MAP: &str = "EVENTS";
const COUNTERS_MAP: &str = "COUNTERS";

pub struct AyaKernel {
    object: Option<Ebpf>,
    digest: Option<String>,
    probe: bool,
    probe_attempted: bool,
}

/// One live attached instance. Both link handles are owned here, so dropping
/// this value (the manager's `Attachment`) releases the fds and detaches the
/// TCX hooks. The kernel object keeps no hidden link copy.
pub struct AyaAttachment {
    info: AttachmentInfo,
    _ingress: aya::programs::tc::SchedClassifierLink,
    _egress: aya::programs::tc::SchedClassifierLink,
}

impl Attachment for AyaAttachment {
    fn info(&self) -> AttachmentInfo {
        self.info.clone()
    }
}

impl AyaKernel {
    pub fn new(config: crate::config::KernelConfig) -> Self {
        let digest = Some(sha256_hex(EMBEDDED_OBJECT));
        if let Err(error) =
            verify_digest(config.expected_object_sha256.as_deref(), digest.as_deref())
        {
            return Self {
                object: None,
                digest: Some(format!("rejected:{}", error.code)),
                probe: false,
                probe_attempted: false,
            };
        }
        match Ebpf::load(EMBEDDED_OBJECT) {
            Ok(object) => Self {
                object: Some(object),
                digest,
                probe: false,
                probe_attempted: false,
            },
            Err(error) => Self {
                object: None,
                digest: Some(format!("load_failed:{error}")),
                probe: false,
                probe_attempted: false,
            },
        }
    }

    /// Probe TCX by creating and immediately dropping one link on the target
    /// interface. The probe link never coexists with a real attachment: it runs
    /// before `apply_scope`/`attach`, and a failure is a hard refusal (no netlink
    /// fallback). The probe leaves no hook behind because the link fd drops.
    pub fn probe_tcx(&mut self, plan: &AttachPlan) -> Result<(), KernelError> {
        let object = self
            .object
            .as_mut()
            .ok_or_else(|| KernelError::new("kernel_load_failed", "no object loaded"))?;
        // The supervisor resolved the interface index once; probe and the real
        // attach use that exact index, never a second name lookup that a rename
        // could redirect.
        let probe_ifindex = plan.ifindex;
        self.probe_attempted = true;
        // Load once. Aya returns `AlreadyLoaded` on a second load, so the probe
        // and the later real attach share one loaded program.
        Self::load_program(object, INGRESS_PROGRAM)?;
        let program: &mut SchedClassifier = object
            .program_mut(INGRESS_PROGRAM)
            .ok_or_else(|| {
                KernelError::new(
                    "kernel_program_missing",
                    format!("{INGRESS_PROGRAM} is not exported by the object"),
                )
            })?
            .try_into()
            .map_err(|error: aya::programs::ProgramError| {
                KernelError::new("kernel_program_type", error.to_string())
            })?;
        let link = program
            .attach(
                probe_ifindex,
                TcAttach::Tcx {
                    attach_type: TcAttachType::Ingress,
                    order: LinkOrder::first(),
                },
            )
            .map_err(|error| KernelError::new("tcx_probe_failed", error.to_string()))?;
        // Immediately drop the probe link: this is a capability test only and
        // must not leave a hook or a persistent link.
        program
            .detach(link)
            .map_err(|error| KernelError::new("tcx_probe_detach", error.to_string()))?;
        self.probe = true;
        Ok(())
    }

    fn load_program(object: &mut Ebpf, name: &str) -> Result<(), KernelError> {
        let program: &mut SchedClassifier = object
            .program_mut(name)
            .ok_or_else(|| {
                KernelError::new(
                    "kernel_program_missing",
                    format!("{name} is not exported by the object"),
                )
            })?
            .try_into()
            .map_err(|error: aya::programs::ProgramError| {
                KernelError::new("kernel_program_type", error.to_string())
            })?;
        match program.load() {
            Ok(()) => Ok(()),
            // A program loaded by the probe is still loaded; reuse it.
            Err(aya::programs::ProgramError::AlreadyLoaded) => Ok(()),
            Err(error) => Err(KernelError::new("kernel_program_load", error.to_string())),
        }
    }

    /// Publish the kernel scope table. Encodes with the shared ABI encoder, so
    /// the kernel's matcher and this writer cannot drift.
    fn publish(&mut self, plan: &AttachPlan) -> Result<(), KernelError> {
        let object = self
            .object
            .as_mut()
            .ok_or_else(|| KernelError::new("kernel_load_failed", "no object loaded"))?;
        let ifindex = plan.ifindex;
        let address = match plan.local_address {
            std::net::IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                bytes
            }
            std::net::IpAddr::V6(v6) => v6.octets(),
        };
        let scopes: Vec<hydra_ebpf_common::ScopeKey> = plan
            .ports
            .iter()
            .map(|port| hydra_ebpf_common::ScopeKey {
                ifindex,
                port: *port,
                family: hydra_ebpf_common::FAMILY_IPV4,
                transport: plan.transport_number(),
                addr: address,
            })
            .collect();
        let (table, count) = hydra_ebpf_common::encode_scope_table(&scopes)
            .map_err(|error| KernelError::new("scope_encode_failed", error.to_string()))?;
        // Publish order is part of the kernel contract
        // (`docs/guard-kernel-implementation.md`, "userspace update order"):
        //   set SCOPE_COUNT = 0 -> write SCOPES (one [u64; 128] value) -> set
        //   SCOPE_COUNT = n. A packet must never see a count that names words a
        //   concurrent writer has not published yet. Teardown does the reverse
        //   (`unpublish`).
        //
        // `SCOPES` is **one** map value holding the whole flat table, not 128
        // separate `u64` entries. Each step takes its own short `map_mut` borrow
        // so the two maps are never borrowed mutably at the same time.
        Self::write_scope_count(object, 0)?;
        Self::write_scope_table(object, &table)?;
        Self::write_scope_count(object, count)?;
        Ok(())
    }

    /// Write the single `SCOPE_COUNT` value. The map has exactly one entry; a
    /// different shape is refused instead of writing an entry the kernel never
    /// reads.
    fn write_scope_count(object: &mut Ebpf, value: u32) -> Result<(), KernelError> {
        let map = object
            .map_mut(SCOPE_COUNT_MAP)
            .ok_or_else(|| KernelError::new("kernel_map_missing", SCOPE_COUNT_MAP))?;
        let mut count_map: Array<&mut MapData, u32> = Array::try_from(map)
            .map_err(|error| KernelError::new("kernel_map_type", error.to_string()))?;
        if count_map.len() != 1 {
            return Err(KernelError::new(
                "kernel_map_shape",
                format!(
                    "{SCOPE_COUNT_MAP} must have exactly one entry, found {}",
                    count_map.len()
                ),
            ));
        }
        let code = if value == 0 {
            "scope_unpublish_failed"
        } else {
            "scope_publish_failed"
        };
        count_map
            .set(0, &value, 0)
            .map_err(|error| KernelError::new(code, error.to_string()))
    }

    /// Write the flat scope table as the single `SCOPES` value.
    fn write_scope_table(
        object: &mut Ebpf,
        table: &[u64; hydra_ebpf_common::SCOPE_TABLE_WORDS],
    ) -> Result<(), KernelError> {
        let map = object
            .map_mut(SCOPES_MAP)
            .ok_or_else(|| KernelError::new("kernel_map_missing", SCOPES_MAP))?;
        let mut values: Array<&mut MapData, [u64; hydra_ebpf_common::SCOPE_TABLE_WORDS]> =
            Array::try_from(map)
                .map_err(|error| KernelError::new("kernel_map_type", error.to_string()))?;
        if values.len() != 1 {
            return Err(KernelError::new(
                "kernel_map_shape",
                format!(
                    "{SCOPES_MAP} must have exactly one entry, found {}",
                    values.len()
                ),
            ));
        }
        values
            .set(0, table, 0)
            .map_err(|error| KernelError::new("scope_publish_failed", error.to_string()))
    }

    fn attach_links(&mut self, plan: &AttachPlan) -> Result<AyaAttachment, KernelError> {
        let object = self
            .object
            .as_mut()
            .ok_or_else(|| KernelError::new("kernel_load_failed", "no object loaded"))?;
        let attach_ifindex = plan.ifindex;
        Self::load_program(object, INGRESS_PROGRAM)?;
        Self::load_program(object, EGRESS_PROGRAM)?;
        let ingress = {
            let program: &mut SchedClassifier = object
                .program_mut(INGRESS_PROGRAM)
                .ok_or_else(|| KernelError::new("kernel_program_missing", INGRESS_PROGRAM))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| {
                    KernelError::new("kernel_program_type", error.to_string())
                })?;
            program
                .attach(
                    attach_ifindex,
                    TcAttach::Tcx {
                        attach_type: TcAttachType::Ingress,
                        order: LinkOrder::last(),
                    },
                )
                .map_err(|error| KernelError::new("tcx_attach_failed", error.to_string()))?
        };
        let ingress_link = {
            let program: &mut SchedClassifier = object
                .program_mut(INGRESS_PROGRAM)
                .ok_or_else(|| KernelError::new("kernel_program_missing", INGRESS_PROGRAM))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| {
                    KernelError::new("kernel_program_type", error.to_string())
                })?;
            program
                .take_link(ingress)
                .map_err(|error| KernelError::new("tcx_take_link", error.to_string()))?
        };
        let egress = {
            let program: &mut SchedClassifier = object
                .program_mut(EGRESS_PROGRAM)
                .ok_or_else(|| KernelError::new("kernel_program_missing", EGRESS_PROGRAM))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| {
                    KernelError::new("kernel_program_type", error.to_string())
                })?;
            program
                .attach(
                    attach_ifindex,
                    TcAttach::Tcx {
                        attach_type: TcAttachType::Egress,
                        order: LinkOrder::last(),
                    },
                )
                .map_err(|error| KernelError::new("tcx_attach_failed", error.to_string()))?
        };
        let egress_link = {
            let program: &mut SchedClassifier = object
                .program_mut(EGRESS_PROGRAM)
                .ok_or_else(|| KernelError::new("kernel_program_missing", EGRESS_PROGRAM))?
                .try_into()
                .map_err(|error: aya::programs::ProgramError| {
                    KernelError::new("kernel_program_type", error.to_string())
                })?;
            program
                .take_link(egress)
                .map_err(|error| KernelError::new("tcx_take_link", error.to_string()))?
        };
        Ok(AyaAttachment {
            info: AttachmentInfo {
                interface: plan.interface.clone(),
                ingress: true,
                egress: true,
                pinned: false,
                cleanup_verified: false,
            },
            _ingress: ingress_link,
            _egress: egress_link,
        })
    }

    /// Teardown step one: set `SCOPE_COUNT = 0` so no new packet can match a
    /// scope whose link is about to be released. Links are dropped **after**
    /// this, and the object last. The maps are never pinned, so dropping the
    /// object releases them.
    fn unpublish(&mut self) -> Result<(), KernelError> {
        let Some(object) = self.object.as_mut() else {
            return Ok(());
        };
        Self::write_scope_count(object, 0)
    }

    /// Take the ring buffer out of the object for the drain task.
    pub fn take_ring(&mut self) -> Result<RingDrain, KernelError> {
        let object = self
            .object
            .as_mut()
            .ok_or_else(|| KernelError::new("kernel_load_failed", "no object loaded"))?;
        let map = object
            .take_map(EVENTS_MAP)
            .ok_or_else(|| KernelError::new("kernel_map_missing", EVENTS_MAP))?;
        let ring = RingBuf::try_from(map)
            .map_err(|error| KernelError::new("kernel_map_type", error.to_string()))?;
        // `AsyncFd::new` is deprecated in favour of the `unsafe` `register`
        // (I/O-safety). The workspace forbids `unsafe`, and the safety concern
        // does not apply here: `RingBuf` owns a valid fd that is never replaced or
        // closed while this `AsyncFd` owns it. The deprecated safe constructor is
        // therefore the correct choice, with the reason recorded here.
        #[allow(deprecated)]
        let async_fd = AsyncFd::new(ring)
            .map_err(|error| KernelError::new("ring_async_fd", error.to_string()))?;
        Ok(RingDrain {
            ring: async_fd,
            counters: Arc::new(AtomicCounters::default()),
        })
    }

    /// Read the kernel per-CPU counters. Missing map is explicit, never zero.
    ///
    /// The `COUNTERS` map is append-only, so the snapshot is bounded by the
    /// entries the loaded object actually exposes: an older object has no
    /// `ambient_non_ip` slot and that field reads as zero instead of failing the
    /// status. An object that exposes fewer than the ABI v1 slots, or a failed
    /// read of a guaranteed slot, is still an explicit error.
    pub fn counters(&mut self) -> Result<KernelCounters, KernelError> {
        let object = self
            .object
            .as_mut()
            .ok_or_else(|| KernelError::new("kernel_load_failed", "no object loaded"))?;
        let map = object
            .map(COUNTERS_MAP)
            .ok_or_else(|| KernelError::new("kernel_map_missing", COUNTERS_MAP))?;
        let values: PerCpuArray<&MapData, u64> = PerCpuArray::try_from(map)
            .map_err(|error| KernelError::new("kernel_map_type", error.to_string()))?;
        let slots = values.len();
        KernelCounters::from_slots(slots, |slot| {
            let per_cpu = values.get(&slot, 0).map_err(|error| error.to_string())?;
            // `PerCpuValues<u64>` derefs to one value per CPU; sum them.
            Ok(per_cpu.iter().copied().sum())
        })
        .map_err(|error| match error {
            crate::capture::CounterSlotError::TooFewSlots(found) => KernelError::new(
                "kernel_map_shape",
                format!(
                    "{COUNTERS_MAP} must expose at least {} entries, found {found}",
                    hydra_ebpf_common::COUNTER_SLOTS_V1
                ),
            ),
            crate::capture::CounterSlotError::Read { slot, detail } => KernelError::new(
                "kernel_counter_read",
                format!("counter slot {slot}: {detail}"),
            ),
        })
    }
}

impl KernelBackend for AyaKernel {
    fn status(&self) -> KernelStatus {
        KernelStatus {
            available: self.object.is_some(),
            object_sha256: self.digest.clone(),
            abi_version: Some(super::ABI_VERSION),
            probe_attempted: self.probe_attempted,
            tcx_probe: self.probe,
            // A `SIGKILL` detach result is a measurement on the authorized
            // host, never inferred from the fact that we hold the fd.
            cleanup_verified: false,
            // The manager owns and reports the live attachment; the kernel keeps
            // no hidden link copy that could disagree with it.
            attachment: None,
            detail: match &self.digest {
                Some(digest) if digest.starts_with("rejected:") => digest.clone(),
                Some(digest) if digest.starts_with("load_failed:") => digest.clone(),
                _ if self.object.is_some() => "aya object loaded".into(),
                _ => "kernel object not loaded".into(),
            },
        }
    }

    fn probe(&mut self, plan: &AttachPlan) -> Result<(), KernelError> {
        self.probe_tcx(plan)
    }

    fn take_capture_source(&mut self) -> Result<Option<super::CaptureSource>, KernelError> {
        let ring = self.take_ring()?;
        Ok(Some(super::CaptureSource::Aya(ring)))
    }

    fn read_counters(&mut self) -> Option<KernelCounters> {
        self.counters().ok()
    }

    fn apply_scope(&mut self, plan: &AttachPlan) -> Result<(), KernelError> {
        if self.object.is_none() {
            return Err(KernelError::new("kernel_load_failed", self.status().detail));
        }
        self.publish(plan)
    }

    fn attach(&mut self, plan: &AttachPlan) -> Result<Box<dyn Attachment>, KernelError> {
        if !self.probe {
            // A real attach is only allowed after a probe on the same boot; a
            // kernel that cannot create one link cannot carry this scope.
            return Err(KernelError::new(
                "tcx_probe_missing",
                "TCX attach requested without a successful probe",
            ));
        }
        // The returned value owns both link fds; the manager drops it to detach.
        let attachment = self.attach_links(plan)?;
        Ok(Box::new(attachment))
    }

    fn shutdown(&mut self) {
        // Teardown order: stop matching, release the fd-owned links, release the
        // object. No map or link is pinned, so dropping releases kernel state.
        if let Err(error) = self.unpublish() {
            tracing::warn!(
                code = error.code,
                detail = %error.message,
                "guard scope unpublish failed during shutdown"
            );
        }
        self.object = None;
    }
}

/// Async ring drain. Aya's `RingBuf` exposes `AsRawFd`; `AsyncFd` provides
/// readiness without busy-spin. Each readiness wake drains a bounded batch.
pub struct RingDrain {
    ring: AsyncFd<RingBuf<aya::maps::MapData>>,
    counters: Arc<AtomicCounters>,
}

#[derive(Default)]
pub struct AtomicCounters {
    pub records: AtomicU64,
    pub decode_rejected: AtomicU64,
}

impl RingDrain {
    /// Await one readiness wake, then drain up to `max_records` already-available
    /// records, decoding each with the shared ABI decoder.
    ///
    /// This is the only place the drain loop waits, so it never busy-spins and a
    /// cancellation or shutdown is observed immediately between batches. When
    /// the readiness wake produced nothing, readiness is cleared so the next
    /// await blocks again instead of spinning on a stale edge.
    pub async fn next_batch(
        &mut self,
        max_records: usize,
    ) -> std::io::Result<Vec<Result<super::super::KernelRecord, super::super::DecodeError>>> {
        let mut guard = self.ring.readable_mut().await?;
        let mut raw: Vec<Vec<u8>> = Vec::new();
        {
            let ring = guard.get_inner_mut();
            while raw.len() < max_records {
                let Some(item) = ring.next() else { break };
                let bytes: &[u8] = &item;
                raw.push(bytes.to_vec());
            }
        }
        if raw.is_empty() {
            guard.clear_ready();
            return Ok(Vec::new());
        }
        let mut records = Vec::with_capacity(raw.len());
        for item in raw {
            self.counters.records.fetch_add(1, Ordering::Relaxed);
            let decoded = super::decode_record(&item);
            if decoded.is_err() {
                self.counters
                    .decode_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            records.push(decoded);
        }
        Ok(records)
    }

    pub fn counters(&self) -> (u64, u64) {
        (
            self.counters.records.load(Ordering::Relaxed),
            self.counters.decode_rejected.load(Ordering::Relaxed),
        )
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Run the Aya ring drain until cancellation.
///
/// Unlike [`crate::capture::task::run_loop`], the awaited future borrows the ring
/// (`AsyncFd::readable_mut`), so this loop lives here and delegates all record
/// handling and counting to [`crate::capture::task::CaptureTask::handle_records`].
/// The loop does no I/O besides awaiting readiness; decode and publish are
/// bounded and synchronous.
#[cfg(feature = "kernel")]
pub async fn run(
    mut task: crate::capture::task::CaptureTask,
    mut ring: RingDrain,
    scope: Arc<crate::capture::parking_lot_scope::ScopeHandle>,
    shutdown: tokio_util::sync::CancellationToken,
    published: Arc<AtomicU64>,
) {
    let interval = std::time::Duration::from_millis(crate::capture::task::TICK_INTERVAL_MS);
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let batch = crate::capture::task::DRAIN_BATCH;
    loop {
        let batch = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tick.tick() => {
                let count = task.tick(
                    crate::capture::monotonic_ns(),
                    crate::capture::task::now_ms(),
                );
                published.fetch_add(count as u64, Ordering::Relaxed);
                continue;
            }
            result = ring.next_batch(batch) => match result {
                Ok(records) => records,
                Err(error) => {
                    tracing::warn!(%error, "guard ring drain failed; capture continues");
                    continue;
                }
            },
        };
        if batch.is_empty() {
            continue;
        }
        let now = crate::capture::task::now_ms();
        let accepted = task.handle_records(batch, &scope, now);
        published.fetch_add(accepted as u64, Ordering::Relaxed);
    }
}
