# Independent review — SAT-1 harness round 8 (durable pinning + new handoff record)

Persisted by the parent architect on 2026-12-08 from the reviewer's returned content (session had no
write tool and denied shell). Content verbatim.

**Task:** SAT-1 harness round 8 (durable store `/var/tmp/hydra-pinned-20261208`, new handoff
`fd217881…` for the already-approved probe bytes).

**Reviewed revision:** working tree `tests/operator/guard-resilience/` at recorded HEAD
`11cb3d64fa8eade6c948bd65c7c8fa823bee491a` (Git HEAD not independently verified — no Git/shell). The
`fix-round7/post == fix-round8/pre` claim is taken from the package; the delivered subset lacks
`pre/`/`post/`.

**Verdict: APPROVE_FOR_BOUNDED_TEAM1_SAT1_RUN** (system equivalent: APPROVED). Harness approval only
— not runtime, saturation, loss, monotonicity, resource or release approval. No
VM/runtime/network/build/Git operation performed.

## Blocking findings

None. No proven or plausible failure of the round-8 requirements.

## Verified evidence

1. **New handoff honest and review-bound, not standalone authority.** `approved-tool-handoff.json` (architect `fd217881…`, 4,226 B) names `component.sha256=9178105a…`, `size_bytes=1767072`, `independent_review.report_sha256=1142a1f4…` (size 21,020), `approval.verdict=APPROVE_PROBE_FOR_BOUNDED_GETSTATUS_TEST`, `not_a_sat1_approval:true`, `self_approval:false`, `fresh_review_performed_by_this_task:false`, `new_record_for_already_approved_bytes:true`, `not_a_restoration:true`, `supersedes_handoff.status=MISSING_ON_THIS_HOST`, no signature. The harness `probe_approval_verdict` (`verify_saturation.py:1243-1338`) enforces exact handoff digest/size, schema, `APPROVE`, `not_a_sat1_approval is True`, `self_approval is False`, `report_sha256 == PROBE_APPROVAL_REPORT_SHA` (`:1307-1314`), and pinned component SHA/size (`:1315-1326`); state stays `PENDING_PARENT_HANDOFF` (`:862`) and success still says SAT-1 blocked (`:1330-1338`). A handoff cannot widen authority.
2. **Pins moved location/record only.** Constants textually match the architect hashes: `9178105a…/1767072` (`:847-848`), `fd217881…/4226` + store path (`:873-875`), `f0af57df…` recorded only (`:879-881`), `4cc9bed6…` 18 files (`:850-852`), `e73ff881…/15725`/schema (`:115-119`), `813db99a…` (`:122-124`), `1142a1f4…` (`:864-866`). Superseded `3e1a6c0f` (`:128-130`), `ed9a7d78`/`f8169a92` (`:854-857`), `d6910093` (`:883-885`) still refused; `manifest_verdict` refuses `3e1a6c0f` before generic mismatch (`:1583-1589`); no fallback.
3. **Fail-closed before lab/tool.** `main` runs `sat_preflight_readonly` before `sat_prepare_lab_root` (`driver.sh:638-647`); missing store/record/review fails `sat_verify_artifacts` (`saturation_lib.sh:275-342`, `manifest_trust` `:308`, `identity_review_verdict` `:317`). `manifest_trust` (`:1597-1633`) and `identity_review_verdict` (`:1636-1675`) fail closed on missing/wrong size/schema/digest. `cmd_identity` resolves trust first (`:2975-2993`). No caller hash override: `manifest` only `--manifest` (`:3403-3405`), `identity` only `--record/--review` (`:3407-3410`). Probe gated on preflight approval and re-hashed before every execution (`saturation_lib.sh:878-913`, `:850-875`); invalid probe/handoff is exit 2 before lab (`:426-433`).
4. **Round-7 behaviour intact.** `complete_window`-only bound gate (`verify_saturation.py:1827-1842`, `:2053`); strict `http://127.0.0.1:<owned port>` + `/api/v1/` (`:3068-3145`; driver passes owned port `saturation_lib.sh:1002-1015`); staged rehash (`:845-875`); preflight buffering (`:353-480`); probe approval gating (`:783-832`); `ps`-failure vs valid-empty (`evidence/host-snapshot.sh:127-135`).
5. **Durable-store trust.** Manifest/handoff explicitly record uid 1000 / 0700 / "no root privilege" (`pinned-inputs.json:79-81`; handoff `:39-43`). Harness still verifies actual staged bytes/owner/mode/no-symlink when root (`saturation_lib.sh:275-298`, `:783-804`); driver requires root (`driver.sh:618`). Nothing treats the store as VM-root proof.
6. **Remaining `/tmp` dependency.** None for pinned inputs; only ephemeral preflight scratch (`saturation_lib.sh:353-359`), pure-test fixture strings (`test_producer_integration.sh:345-358`, `test_shell.sh:238-239,297`), and the superseded-manifest absence probe (`test_saturation.py:1512`). A `/tmp` clear would not break the pins.
7. **Counts.** `final-green-summary.log` = 607 ok / 0 failed (359+49+20+8+117+30+24); the real store was exercised (`green-test_saturation.log:229`, `:294-318`). RED-before-GREEN is genuine (`red-test_saturation.log:219-233`, `red-durable-focused.log`).

## Non-blocking observations

- `driver.sh:63` `DEFAULT_PROBE_APPROVAL` is defined but unused (`PROBE_APPROVAL=""` at `:76`); fail-closed, but the report claims the driver default was repointed. Fix: wire it or drop it and correct the wording.
- `test_host_snapshot.sh:182-186`: both branches `ok`, so that check can never fail. Fix: make the `else` branch `bad`.
- Handoff note `approved-tool-handoff.json:21` "did not review, build, test or execute anything" is overbroad (round 8 ran harness tests, not the probe); suggest narrowing.
- No test mutates handoff `independent_review.report_sha256` / schema with a pinned digest (code refuses at `verify_saturation.py:1313-1314`); optional.
- `/var/tmp` is not permanent; keep a backed-up store copy before the VM run.
- `test_saturation.py:1512` / `test_producer_integration.sh:285` use `/tmp` only as fixture/absence strings.

## Could not verify

- Actual bytes/owner/mode of `/var/tmp/hydra-pinned-20261208` (external-directory permission denied); relied on architect hashes plus the green run that read the real store (`green-test_saturation.log:229`, `:310`).
- Git HEAD and "0 tracked modifications" (no Git access).
- Contents of reviews `1142a1f4…`, `813db99a…`, `c23a72a2…` (not in repo; store unreadable).
- Re-hashing package files (no hashing tool/shell).
- `pre/`, `post/`, `full-source/`, `red-root/` are referenced by `package-sha256.txt`/`fix-review-package.md` but absent from the delivered subset, and `logs/` are not covered by `package-sha256.txt`; the pre→post chain could not be verified byte-for-byte nor `full-source/` equality to the tree. The working tree was reviewed directly and matches every changed diff hunk.
- VM staging/runtime/network — out of scope; not contacted.

**Scope:** the SAT-1 harness join in `tests/operator/guard-resilience/` only. Not an approval to run
SAT-1 and not a PASS of any runtime gate.
