# Review — M3 harness fix-round15 (owned-state teardown)

Reviewer session: ses_da6036f08ffeYnR4LuSs0uD (wf-reviewer). Review persisted verbatim by the parent; the reviewer sandbox cannot write files.

Verdict: **APPROVE_WITH_NOTES** — no blocking defect. Parent disposition: **APPROVED** for the next Team2 run.

Parent spot-verification (2026-12-09, pre-persist):
- `_remove_owned_state` rewritten at m3_runtime.py:1826; guard rails confirmed (traversal :1866, symlinked root :1869, ismount :1875/:1915); `by_kind`/`notable` reporting present; `/run/netns` logic untouched in m3_labnet.py (D3 separate).
- GREEN 420 OK (logs/green-suite.log, logs/round15 420 OK); RED on round-14 bytes: 8 tests, 7F+1E, including the run-5 cascade verbatim (`owned dir not empty` cascade for guard/spool/segments → guard → core → run).
- Byte-identity 14→15 parent-verified by cmp: m3_config, m3_contract, m3_process, m3_runner byte-identical; reviewer independently anchor-mapped the rest of the tree (exact line anchors, no shifts).
- **Ledger correction (note 2 verified against fix-round14 bytes):** the round-14 `_remove_owned_state` was a fixed 19-entry unlink list + one-level spool unlink + empty-dir rmdir — NOT a tree walk. On a symlinked lab root it would have unlinked only the resolved named files, not deleted the whole outside tree. The implementer's "old code deleted the resolved outside tree" claim (repeated in the dispatch) is an overstatement; the RED on that test fired on the missing `reason` key. The new guards remain load-bearing for the NEW recursive walk (without them the new walk would delete the outside tree), which is what the tests actually protect.
- Reviewer note 9 (scratch leak) confirmed by parent observation: 2,446 leaked /tmp/m3-* dirs (~0.9 GB) cleaned today; suite-wide tempdir hygiene is a recorded future-round item, non-blocking.

Notes 1-9 recorded, non-blocking.

---

## Independent review (verbatim)

**Exact task ID:** `M3 harness fix-round15` · **Reviewed revision:** HEAD `11cb3d6` (harness untracked).

**Verdict: APPROVE_WITH_NOTES** — no blocking defect. Parent may map this to APPROVED for the bounded run.

Evidence limits (explicit): this session has no shell (`permission.rejected`) and `/tmp/opencode/.../fix-round15/` is `external_directory`-denied, so the reviewer could not run the suite, reproduce RED/GREEN, or byte-diff against round-14; everything below is read from the on-disk tree at HEAD plus prior reviews, with reasoning where a diff was impossible.

### Q1 — Symlink safety: correct; every descent decision on lstat
- Every entry decision is `os.lstat` (:1907); only `stat.S_ISDIR` (:1914) descends; a dir-looking symlink falls to unlink (:1930-1932), never followed. ✔
- Root refusal `os.path.islink(lab_root)` (:1868) happens before `realpath` (:1871); not a realpath comparison, so following cannot defeat it. ✔
- Symlinked ancestor cannot widen blast radius: walk bounded by `real_root` prefix (:1871, :1879).
- TOCTOU (dir swapped to symlink between lstat and listdir) requires another root writer inside a 0700 root-owned dir — not reachable in this design; structural fix would be O_NOFOLLOW/dirfd walk (note 4). Not a defect for this deliverable.

### Q2 — Ownership boundary: strictly bounded; evidence root never in scope
- Every entry prefix-checked against `real_root + os.sep` (:1879-1885) before lstat. `..` substrings in filenames inert (listdir never yields `.`/`..`); long names cannot break abspath prefix test.
- Evidence root is a sibling with no prefix relation (m3_contract.py:284-289, m3_runtime.py:353-358); cleanup passes only lab_root (:1539). Caveat: exclusion is structural by derivation, not asserted (note 3).

### Q3 — Ordering: no live-child window
cleanup (:1501): stop_all (:1502) → collector stops (:1505-1510) → labnet destroy (:1516) → host capture (:1520) → removal gated on children_ok (:1538-1545). Process.stop does terminate → wait (reaping Popen.wait) (:382-389), so children are gone, not zombies, before removal. Unproven identity skips removal entirely (:1541-1545). ✔

### Q4 — Honesty
ENOENT counted gone (:1896-1897, :1921-1922, :1933-1936); other OSError = failure (:1899, :1911, :1923-1926, :1937-1939, :1962-1964); mount refusal keeps subtree (:1915-1917); ok = no failures AND empty_after (:1965) → cleanup_verified FAIL when lab_started (m3_runner.py:994-1008); identity-only case NOT RUN (:1536-1537 → :996-1001). ✔ Pre-existing nuance: removal failure with lab_started False classifies NOT RUN (:1001) — unchanged, not reachable for these paths in practice.

### Q5 — Tests discriminating; no vacuous passes
8 methods (3 run-5 shapes + 4 guard rails + 1 integration); README count 420 accurate. Outside-file-survives assertion (:95-106) is load-bearing against a follow-symlinks walk; mount refusal asserts refused subtree survives (:142-163); traversal and symlinked-root refusals assert outside survival (:165-176, :178-188 — RED on old bytes via missing `reason` key). Weak assertion: :117 removed_count == len(removed) is tautological (:1959 defines it) — note 7.

### Q6 — Invariance verified by exact anchors
All round-14 anchors land on identical lines (stop :1037, R1 guard :1046-1054, restart :1069, case-4 guard :1345-1353, six _start_core sites, O_EXCL/0600 :116/:128/:606, 0700 :102-112, digest validator :195/:541, host_preflight :431) — the edit is confined to cleanup (:1501-1568) and _remove_owned_state (:1826-1966). `/run/netns` logic remains entirely in m3_labnet (destroy :336-395, called at :1516 before removal) — not absorbed. ✔

### Findings
None blocking.

### Notes (non-blocking)
1. README purity claim (:626) now false — round-15 binds a real AF_UNIX socket; suggest precise wording. Same for module docstring :16-17.
2. The "old code deleted outside tree" RED claim is an overstatement (see parent addendum correction). Guards still load-bearing for the new walk.
3. Hardening suggestion: require `_private_owner_ok(real_root)` / lab-marker presence before the recursive branch; defensive refusal if evidence root resolves inside removal root.
4. TOCTOU: structural-only; O_NOFOLLOW/dirfd walk if ever wanted.
5. os.path.ismount does not detect same-dev bind mounts (:1875, :1915); no current impact.
6. lab_root_gone conflates absent with non-directory (:1872-1874); edge case, marker-only verify would let a regular file at lab root read as clean.
7. ENOENT rows not counted in by_kind (removed_count can exceed sum(by_kind)); tautological :117 assertion.
8. Per-path inside() refusal (:1903-1905) unreachable — defense in depth, untested.
9. Test scratch leak: round-15 tests mkdtemp without cleanup (and cleanup-kept roots by design); suite-wide hygiene issue (parent cleaned 2,446 dirs / ~0.9 GB today; separate 19.5k-dir/5.6 GB incident on implementer host). Future round.

**Returning APPROVE_WITH_NOTES for M3 harness fix-round15, revision HEAD 11cb3d6.**
