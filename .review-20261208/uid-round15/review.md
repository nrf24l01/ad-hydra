# Distinct-UID harness round 15 — blocking-only review

Persisted by the parent architect on 2026-12-09 from the reviewer's returned content (sandbox
read-only, no permitted shell). Content verbatim.

**APPROVE_FOR_BOUNDED_TEAM2_UID_RUN**

Approved: `_negative_refusal` in `tests/operator/guard-identity/verify_uid.py:372-486` at the current
working-tree revision, together with `uid_probe.classify_probe`/`bare_connect_failure`, is sound for
a bounded Team2 distinct-UID run — the unconditional FAILs (`authorized` via `connected is True` at
:386-390, `guard_source_rows != 0` at :391, `traffic_rows != 0` at :395, `bytes_sent != 0` at :407)
all execute before any shape decision and apply to both persisted Core shapes; the bare
`"guard backend is not connected"` is accepted only with `connected_open`/`connected_then_eof` +
`bytes_sent == 0` + no Guard source row + no projected traffic row (:446-482); `refused`/`unavailable`
FAIL (:439-445) and `eacces`/`timeout`/`invalid` are NOT RUN (:437-438, :446-447); the round-14
`traffic_rows` hole is genuinely closed globally and covered by test case (h) (`test_uid.py:4091-4096`);
and DECISIONS047 triple-cap, privilege-drop, uid-0 root row, 16-row preflight, round-12 traffic
storage, round-14 max-durable-sequence comparison and the 15000 ms bound are unweakened.

Not approved: whole-product/release status, Proxy delivery, or any claim beyond this bounded Team2
UID harness run.
