# Sploitgen editor — design

**Date:** 2026-12-17. **Status:** awaiting operator approval. Nothing here is implemented yet.
**Supersedes:** the "Small module that shipped" section of `docs/superpowers/specs/2026-12-16-exploitgen-design.md` and DECISIONS 071, which describe one button and a read-only window.

## Intent

An operator who captured a working attack wants a standalone exploit, in the form they choose, editable before it leaves Hydra. **Create exploit** opens an editor, not a viewer. It carries four tabs — `requests`, `pwntools`, `adkit`, `raw` — the value and step edits, seed and shuffle. Below it, **Test against all teams** runs the chosen tab through Farm, one run per enemy team, and reports flags and errors per team. **Add to Farm** saves the chosen tab as a Farm exploit that runs on every enabled team.

The operator's words (2026-12-17): "выкинуть полностью flag ids нам это ненадо" — no flag ids anywhere. Earlier: "редактор сразу сплойта … тыкаешь create exploit, оно открывает окошко"; "делать именно pwntools, и … adkit … и raw где прям пересыл побайтово редактируемый с удобным просмотром, итого 4 вкладки"; "просто сделай что сможешь со сворачиванием без проверок по сети"; "add to farm, raw побайтовый". The look is the operator's mockup (`Exploitgen` window: name field, tabs, numbered editor, test panel with per-team rows).

## Goals

1. Four tabs from one analysis; edits, seed and shuffle apply to all four.
2. The script is editable text. Download and Copy take the text as it stands.
3. `requests` and `adkit` keep the behaviour verified on team1 on 2026-12-16 (fresh nick, session from the live login, name-taken retry, flag printed).
4. `pwntools` is the same plan in pwntools primitives, bytes only.
5. `raw` is byte-for-byte: the captured bytes with replaced values spliced in; a length field equal to the length of what follows is written as `len()`; the view is hex and text side by side with the replaced ranges marked, and every field is editable.
6. Loops fold with a sufficient check and no network: every changing value gets a source, counters and server-state values are checked against the recorded iterations, and anything unexplained stays expanded and is named in the notes.
7. Test against all teams through Farm; Add to Farm saves the tab as a Farm exploit.

## Non-goals

- Running a generated exploit against a live service from Core outside Farm.
- A replay verification that sends packets.
- Relay of any kind: the exploit is a self-contained script run by Farm.

## Anti-goals (a failure even if it technically works)

- A tab whose script cannot run with what Download or Farm gives it (a missing `adkit.py`, a `pwntools` tab saved without `pwntools` in its manifest).
- A loop printed as a loop with a value whose source is not understood.
- Core starting a Python process inside a request.
- Any hint of "verified" on a loop that was only classified.

## Constraints found in the repository

1. **Farm runs one file.** `host_process.rs` writes `exploit.py` and runs `python -u exploit.py <host> <port>` per enabled team, with a manifest timeout and a cleared environment. It does not write `adkit.py`, so a generated script would fail on `import adkit`.
2. **Farm already gives what the test panel needs**: one run per team with a timeout, flags found per run (`new` vs `duplicate`), per-run stdout, and `host_runtime` must be configured for any run.
3. **`Manifest.python_packages`** are PyPI names installed by uv; `validate` allows them only for the `python` runtime. `pwntools` is a valid name.
4. **`adkit.py`** already has `Http`, `Tcp`, `Udp`, `issued`, `FLAG`, `shaped`, `name_taken`, `shuffled` (reads `HYDRA_SHUFFLE`), `encode`, `hash_of`, `now`. It also has `flagids()` and the generator has `Kind::FlagId`, the `for flag_id in adkit.flagids():` loop and the setup/exploit split at the first flag id; all of these are removed.
5. **`render.rs`** (shipped in v0.3.0) writes `shuffle=True` into `http.post(...)`, which `Http.request` does not accept, and runs `python3` in `compile()` inside the request.
6. **`adkit_test.py`** (14 Python tests) is run by nothing.
7. **Docs are stale**: DECISIONS 071 says "one button, no value table, not in Farm, `exploit.rs`, 18 tests"; `docs/USAGE.md` does not know loops, adkit or values. 26 links to plans and specs deleted by `06ca67d` ("repo cleared") remain, and 13 documents link the deleted `IMPLEMENTATION_PLAN.md`.

## Approaches considered

**A. One plan, four renderers (chosen).** `http → values → plan` is unchanged; a renderer per tab turns the same `Plan` into different Python. Edits, seed and shuffle act on the plan, so they apply to all tabs. Nothing about the stream is analysed twice.

**B. A generator per tab.** Rejected: four analyses of the same stream drift apart; a fix to the nick rule would land in one tab and not the others.

**C. The tabs as post-processing of the `requests` script.** Rejected: the byte-for-byte tab cannot be derived from a `requests` script; it needs the captured bytes, which only the plan holds.

## Design

### The window

```
┌─ Sploitgen ─────────────────────────────────────────── [X] ┐
│ Name [ shop-buy-flag-requests         ] [Add to Farm] [Download] │
│ ── requests ──┬── pwntools ──┬── adkit ──┬── raw ───────  │
│ ┌─────────────────────────────────────────────────────┐  │
│ │  1  # Generated by Hydra from stream "shop" …         │  │
│ │  5  HOST, PORT = sys.argv[1], int(sys.argv[2])        │  │
│ │ …             ← editable; Regenerate overwrites      │  │
│ └─────────────────────────────────────────────────────┘  │
│ Values (3) ▾      Steps (3) ▾      Seed [____] ☐ Shuffle  │
│ Notes · What changes (5) ▾                                   │
│ [Regenerate]  [Copy]  [Close]                                 │
└──────────────────────────────────────────────────────────────┘
┌─ Test against all teams ──────────────── [Test] [Open in Farm] ┐
│ Runs this tab against every enabled enemy team, one run each.     │
│ Team   Host          Flags                   Result   Output      │
│ team-2 10.60.1.2    3 flags (2 new, 1 dup)  ok       Output      │
│ team-12 10.60.1.12  —                       error: refused     │
│ 6 flags found (4 new, 2 duplicate) · 1 error · 41 s              │
└──────────────────────────────────────────────────────────────┘
```

- **Tabs**: one of the four backends. Switching a tab regenerates that tab from the current edits and the seed.
- **Editor**: the script as text. Edits made by hand stay until **Regenerate** or a change of edits, which overwrite them; a line under the editor says so when the text differs from the last generation.
- **Values**: one row per value (path, as captured, kind, why). The kind is a menu; `payload` (never change) and `custom…` (send this value) are two further choices. Ambiguous values say so.
- **Steps**: one checkbox per request; unticked leaves it out.
- **Seed** and **Shuffle**: the two options the endpoint already takes.
- **Notes** and **What changes**: the report as it is today.
- **Name** is used for the Farm exploit and the downloaded file.

### The four tabs

| Tab | Needs | Statements |
|---|---|---|
| `requests` | `adkit.py`, `requests` | as shipped: `adkit.Http`, `adkit.issued`, `adkit.FLAG.collect` |
| `pwntools` | `adkit.py`, `pwntools` | `from pwn import *`; `remote(HOST, PORT)`; `send` / `recvuntil` / `recvall`; bytes only; length fields as `p16`/`p32`/`u16`/`u32` |
| `adkit` | `adkit.py`, `requests` | the same plan with the logic in the library: one `adkit.run(plan)` call, the plan as data |
| `raw` | nothing (standard library only) | the captured bytes with replaced values spliced in; `socket.create_connection`; a length field written as `len()`; the same retry-on-taken and flag search, written out |

- **Length fields** (`expl.md` §4): a 2- or 4-byte big- or little-endian integer in the captured request that equals the length of the bytes that follow it in the same message becomes `len(body)`; in `pwntools`, `p16`/`p32`/`u16`/`u32`.
- **A tab's packages** are returned by the endpoint (`packages`), so the window and Farm agree.

### The raw view

- Hex at the left (16 bytes a line, offset), text at the right, one line per 16 bytes; bytes that are not printable shown as `·`.
- A replaced range is marked in both columns and names the variable that replaces it; selecting it highlights the row in **Values**.
- Editing a field in the view edits the bytes of that field of the plan; the script is regenerated.
- The script text itself stays editable in every tab, `raw` included.

### Loops: a sufficient check, no network

- `sources::fold` classifies every changing value: constant, counter (whole numbers or the same text around a number, one stride, width kept), server state (the value appears in the previous iteration's recorded response), both (server state wins), unexplained.
- **Added**: a counter is checked against every recorded iteration (`counter.at(i)` equals the recorded value for each `i`); a server-state value is checked to appear in *each* previous iteration's response, not one. A value that fails its check is `Unexplained`.
- A loop is printed as a loop only when every changing value passes; otherwise it stays expanded and the notes name the value.
- Each loop has its own count: `N`, `N2`, `N3`…, each the recorded count plus a tenth, rounded up.
- The notes call it "checked against the recorded run", never "verified".

### No flag ids

Removed everywhere, on the operator's direction:

- `Kind::FlagId`, `names::Field::FlagId`, the `flag_id` choice in the value table.
- The `for flag_id in adkit.flagids():` loop: the script sends its requests **once**.
- `adkit.flagids()`, `HYDRA_FLAG_IDS`, `FLAG_ID`, `flag_ids.txt`, and the "no flag ids" exit.
- The setup/exploit split at the first flag id. A step before a loop or the flag request is still printed once; nothing repeats per id.
- A request field called `flag_id` or `flagid` is now an ordinary value: sent as captured unless the operator sets it.
- The window's note about `HYDRA_FLAG_IDS`.

A stream that needs several tries (several flags in one service, one per id) is not served by the generator; the operator writes that loop by hand in the editor.

### Seed and shuffle

- **Seed** fixes `adkit`'s generator (`SEED = <seed>`), so every tab with the same seed makes the same values.
- **Shuffle**: the plan orders the parts of a form or JSON body; `adkit` reads `HYDRA_SHUFFLE`. The generator no longer writes `shuffle=True` into a call.

### No Python in the request

- `compile()` is removed from the request path. The response says `syntax_ok: null` and a note says the script is not compiled by Core.
- When a tab is **added to Farm**, Core's existing Farm path runs it; nothing new starts a process in a request.

### Test against all teams / Add to Farm

- **Add to Farm** (`POST /api/v1/traffic/flows/{id}/exploit/farm`): saves the tab's script as a Farm exploit with the stream's `service_id` (the stream's own service), the tab's packages in the manifest, and a new manifest field `generated: true`. It returns the exploit id.
- **Farm writes `adkit.py` beside `exploit.py`** when `generated` is true. It sets no flag-id variable; there are no flag ids.
- **Test** runs that exploit once per enabled team with the manifest timeout and shows, per team, host, flags (new and duplicate), ok or the error, and the run's output.
- **Open in Farm** goes to the exploit in Farm.

### Fixed alongside

- `shuffle` → no `TypeError`.
- Several loops → one `N` each.
- `adkit_test.py` runs in CI (`python3 -m unittest`, skipped with a message when `requests` is absent).
- DECISIONS 071 rewritten to what shipped; `docs/USAGE.md` gains loops, adkit, the four tabs, Farm.
- The 26 links to deleted plans and specs: each becomes plain text naming the deleted document, so the history still reads.
- The 13 links to the deleted `IMPLEMENTATION_PLAN.md`: `AGENTS.md` and `START_HERE.md` stop citing it as delivery order; the historical records keep their mention as text.

## What is left to the builder

- The exact statements of the `adkit` tab's plan-as-data format (`adkit.run`), fixed by its tests.
- The look of the hex view's marking, fixed by a screenshot check on team1.
- Test names; every task still needs a failing test first.

## Acceptance

1. Four tabs; a change of kind, an excluded step, a seed or shuffle reaches all four scripts.
2. Edited text is what Download and Copy take; Regenerate restores the generated text.
3. `requests` and `adkit` pass the existing end-to-end test (fresh nick, live session, flag printed).
4. `pwntools` and `raw` scripts, saved with their files, each print the flag against the team1 stub.
5. A raw view shows hex and text, marks replaced ranges, and an edit there changes the script.
6. A loop prints as a loop only when every changing value passes its check; each loop has its own `N`.
7. No `shuffle=True` in any call; `compile` is gone from the request path.
8. Add to Farm creates an exploit that runs on every enabled team with `adkit.py` beside it; Test shows per-team flags and errors.
9. `adkit_test.py` runs in CI; DECISIONS 071 and USAGE match the code; no link points at a deleted plan, spec or `IMPLEMENTATION_PLAN.md` as if it existed.
