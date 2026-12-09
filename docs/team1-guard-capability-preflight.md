# team1 Guard capability preflight — READ-ONLY, NOT RUN

Date: 2026-12-04. **Read-only collection only.** No BPF load, no TCX attach, no
netns/veth, no service start, no package install, no sysctl write.
`bpftool feature probe` was **deliberately not run** (it can load test programs).

Purpose: decide whether team1 can host the **first real Guard test** (TCX observation, capture, mirroring) once the Guard artifact passes code review.

## 1. Necessary facts — OBSERVED

| Fact | Value | Verdict |
|---|---|---|
| kernel / arch | `6.8.0-149-generic` / `x86_64` | **≥ 6.6 → TCX OK**; EM_BPF match |
| systemd | `255 (255.4-1ubuntu8.18)` | `Delegate=`/`DelegateSubgroup=` OK |
| BTF `/sys/kernel/btf/vmlinux` | present, **6 113 929 B** | CO-RE/BTF available |
| `bpftool` / `ip` / `tc` | v7.4.0 / iproute2-6.1.0 (libbpf 1.3.0) | dump + TCX-capable |
| `llvm-readelf`, `clang` | **MISSING** | build-time only — see §3 |
| `unprivileged_bpf_disabled` | `2` | unprivileged BPF off (we are root) |
| `bpf_jit_enable` / `bpf_jit_harden` | `1` / `0` | JIT on |
| `max_net_namespaces` | 15 510 | ample |
| cgroup v2 | yes — `cpuset cpu io memory hugetlb pids rdma misc` | delegation-capable |
| `hydra.slice` | present | lab slice exists |
| CPU / RAM / swap | 2 vCPU / 3 915 MB total, **2 748 MB avail**, swap **0** | fits 2 GiB / 200 % |
| disk free `/` | **9.2 GB** | ample; retained fixtures preserved |

Kernel config (`/boot/config-6.8.0-149-generic`): `CONFIG_BPF_SYSCALL=y`, `CONFIG_NET_CLS_BPF=m`,
`CONFIG_NET_SCH_INGRESS=m`, `CONFIG_BPF_JIT=y`, `CONFIG_NET_NS=y`, `CONFIG_BPF_EVENTS=y`, `CONFIG_DEBUG_INFO_BTF=y`.

## 2. Existing BPF/TC state and proposed scope — OBSERVED, untouched

`bpftool net` → xdp/tc/flow_dissector/netfilter **all empty**; `tc qdisc show` → **no
clsact anywhere** (only noqueue/fq_codel); `ip netns list` → **0**; 17 links.

**Zero pre-existing TC/XDP attachments and zero clsact qdiscs**, so a first TCX attach
cannot collide with an existing Hydra hook. The 17 links are host/docker bridges and veths —
unrelated, untouched. **No cleanup performed** (nothing to clean).

Proposed `10.213.77.0/30`: **route conflict = false** (0 of 11 routes). Planned: two
netns + veth, **no host addresses/routes/firewall**; service NS `10.213.77.1` (TCP 21080 /
UDP 21090), client NS `10.213.77.2`; Core host-only UDS, Guard in the netns, gRPC over
shared-FS Unix socket. **None of it exists yet — creation is NOT RUN.**

## 3. Blockers for the first real Guard test

1. **No Guard artifact on team1** — no `hydra-guard` in `PATH`, no artifact root.
   Primary blocker: nothing to load or attach.
2. **Kernel object identity NOT verified** — no built `.o` in the working tree and `llvm-readelf`
   absent on team1, so EM_BPF / `classifier` / `guard_ingress`·`guard_egress` could not be checked
   from a real file: **source-documented, not object-verified** (helper 132 only, stack `r10-440`).
3. **TCX feature probe NOT RUN** — needs the reviewed loader. Kernel ≥ 6.6 is
   **necessary, not sufficient**; actual attach is unproven until the loader runs.
4. `clang`/`llvm-readelf` absent — not a runtime blocker (artifacts build elsewhere).

## 4. NOT RUN vs OBSERVED

| NOT RUN | OBSERVED |
|---|---|
| BPF load / verifier acceptance | kernel, arch, BTF presence |
| TCX ingress/egress attach | zero existing TC/XDP/clsact |
| netns + veth creation | no `10.213.77.0/30` conflict |
| any service start | production counter-free identity |
| `bpftool feature probe` | sysctl + kernel-config flags |
| package install, sysctl write | cgroup v2, RAM/disk headroom |

**No capability is claimed as PASS** — all of the above are *prerequisite facts*; the
eBPF behaviour itself has no runtime proof.

## 5. Minimal first Guard test recipe — NOT RUN, placeholders

```bash
systemd-run --unit=hydra-mb-r12-guard-<TOKEN> --collect --wait --pipe \
  --slice=hydra-lab.slice --property=Delegate=yes \
  --property=DelegateSubgroup=supervisor \
  --property=MemoryMax=2G --property=MemorySwapMax=0 --property=CPUQuota=200% \
  /bin/bash <guard-test-driver>          # <-- PENDING reviewed driver
# driver: (a) netns+veth, no host addr/route/firewall  (b) synthetic TCP 21080/UDP 21090
#   (c) Core UDS + Guard in netns  (d) load object, TCX ingress+egress fd-owned unpinned
#   (e) byte integrity, small/large/empty, truncation, saturation loss, replay/ACK
#   (f) SIGKILL Guard -> TCX auto-detach, production untouched
#   (g) mirror off/on, binary/empty, bounded archive, collector, slow/full sink,
#       disable-while-active, dedup, recursion refusal
```

## 6. Production — unchanged

Counter-free before/after **IDENTICAL**: Core `fdbbad92…`, Proxy `0c82f9d1…`, PIDs
**684 / 683**, `NRestarts=0`, 31 listeners, NAT rule-text `156e8422…`, **0** Hydra rules.
No interception restored, no qdisc, no rules, no unrelated BPF. All r12–r14 roots and
retained fixtures preserved.

## 7. Status

- Guard runtime **NOT RUN**; first functional Guard test **blocked** on a reviewed Guard
  artifact + object (and an approved driver).
- R14 status / Gate 3 **not reinterpreted**; Proxy perf failures do not block eBPF Guard
  work, and nothing here claims Guard features are done. Privileged attachment remains
  authorized for team1 **only after code review**.

Evidence: `/home/Technik12345/.guard-build/team1-preflight/facts.json` (`a9cb6059988ad5e620acad2dfd5be19606d8380ed976ebe977bb652ba28ebbe6`),
`facts.txt` (`930ce9da…`), `collect.sh`, `make_facts.py` — metadata only, no credentials/keys/payloads.
