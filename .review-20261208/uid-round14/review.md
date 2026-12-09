# Distinct-UID harness round 14 — blocking-only review

Persisted by the parent architect on 2026-12-09 from the reviewer's returned content (session had no
write tool). Content verbatim.

**APPROVE_FOR_BOUNDED_TEAM2_UID_RUN**

Approved: the round-14 `_confirmed_capture`/`gate_capture_works` logic in
`tests/operator/guard-identity/verify_uid.py` — full-series identity walk (late change FAILS),
first-durable-sample bound against a series bound capped at 15000 ms, and `durable_sequence_max`
taken only over durable samples sharing the pinned identity so ACK beyond every observed durable
value still FAILS, with the transient never consulted on the PASS path and all other gates
(DECISIONS047 capability contract, privilege drop, uid-0 root row, 16-row preflight, round-12
traffic storage) unchanged.

Not approved: any runtime/VM/network/BPF/netns behaviour or whole-product/release status — no
privileged or live evidence was produced or inspected, and this is not a claim that the run itself
will pass.
