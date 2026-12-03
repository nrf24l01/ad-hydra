# Multi-backend phase commit ledger

Status: **phase checkpointing only.** The multi-backend network-plane work had
existed only as uncommitted working-tree changes on top of `ff6a2ae`. This
ledger records a curation of that work into functional commits. It is not a
merge, a release, a push or a gate result.

Date: 2026-12-03. Base: `ff6a2aeadea747b3d0e141eedb7eabe2fad5242e` on `main`.

## Commits (oldest first)

| Commit | Subject | Scope |
|---|---|---|
| `575c3d9` | Add typed service backends with capability validation and a backend registry | domain backend model, capability checks, Core registry, additive proto field 11, migration 0030, OpenAPI/frontend, Proxy backend filtering |
| `cf8f54b` | Persist captured traffic through a durable spool with group commit and bounded Core ingestion | Proxy spool/store/workers, Core capture consumer and chunk commit, reusable zstd record encoder, opt-in probe tracing |
| `23d7f5d` | Add the multi-backend operator harness, artifact provenance and traffic diagnostics | team1 stage/run/lab scripts, source manifest, compatibility safety checks, e2e suites, visible-traffic harness, read-only diagnostics |
| `37034b0` | Batch contiguous live capture events into a single ingest transaction | bounded live batch, flush boundaries, transaction counter, `live_batch[ms]` probe contract |
| `2734b40` | Skip re-committing duplicate live events with a bounded committed-ID cache | bounded 32 768-entry FIFO, duplicate-transaction skip, DECISIONS042 post-retention semantics |
| `1a06239` | Document the multi-backend network plane, service backends and telemetry counters | AGENTS/SPEC/tree/plan amendments, ADR-041, decisions, design input, operator docs |

## How the history was reconstructed

- Commits 1–3 hold the reviewed content of the files they own. The capture
  pipeline files that later change again were committed at their pre-batching
  content, so the batching and cache commits show only their own delta.
- The exact `4328b715… → 4700cb1a…` and `4700cb1a… → 760f02c5…` scope diffs were
  applied in a scratch tree and compared byte-for-byte with the working tree for
  all ten touched files before staging. Each phase commit is therefore a real
  chronological delta, not a reshuffle of the final tree.
- No working-tree source byte was rewritten. Pre-batching blobs were written with
  `git hash-object -w` and staged with `git update-index --cacheinfo`; ordinary
  `git add` staged only explicitly listed task paths.

## Verification

- Working-tree source hash is unchanged before and after the commits:
  `760f02c5adbe605661fd3866cb94bb163af2d53d7faa7738636d7930c34facb0`
  (553 inputs, `scripts/source-manifest.py --check` OK). A 546-file `sha256sum`
  listing of `apps/ crates/ frontend/src/ tests/ scripts/ migrations/ contracts/`
  is identical before and after.
- `git diff --check` is clean for every phase. The only flagged lines are three
  intentional Markdown hard-break spaces in the provided
  `docs/HYDRA_MULTI_BACKEND_SPEC.md`; that file was not edited.
- The index is clean after the last commit, with no staged leftovers.

## Evidence and gates

- Recorded local evidence belongs to the reviewed snapshots, not to each
  intermediate tree: `cargo fmt --check`, strict uncached workspace clippy at
  exit 0, architecture and contract checks, Core library tests 409 at the
  batching snapshot and 440 at the cache snapshot.
- **NOT RUN here:** any build, unit test, Hydra process, capture fixture,
  end-to-end suite or network test. Intermediate trees were not rebuilt, so no
  per-commit test count is claimed.
- **Gate 3 is not passed.** The last measured capture-publish latency is 39.058 s
  against a 15 s median bound; later attempts produced no latency verdict.
  M2–M7 remain blocked in delivery order, and the optional Guard data plane is
  not implemented.

## Left out deliberately

- Pre-existing user work, preserved untouched: modified
  `tests/e2e/browser_streams_workspace.py`, and untracked `.VSCodeCounter/`,
  `IDEA.md`, `ad-test/`, `scratch/`, `docs/team1-capture-verification.md`,
  `plugins/examples/crypter-grpc/`.
- Runtime evidence and process reports owned by the concurrent team1 stream,
  which may still be appended: `docs/multi-backend-progress.md`,
  `docs/multi-backend-team1-*.md`, `docs/multi-backend-r*-*.md`,
  `docs/multi-backend-baseline.md`, `docs/HANDOFF.md`,
  `docs/CTF_SANDBOX_WORKLOG.md` and `docs/superpowers/plans/*.md`.
- Ignored or generated content: `target/`, `__pycache__/` and the external
  source archives.

## Constraints observed

No merge, push, reset, rebase, amend, force-push, branch creation, worktree move
or runtime was performed. Only local Git metadata changed; the frozen source
bytes and the running team1 work were not touched.
