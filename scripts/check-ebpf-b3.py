#!/usr/bin/env python3
"""Object-level lower-bound check for BPF helper sizes (helpers 26 and 68).

The verifier rejects `bpf_skb_load_bytes` (26) and `bpf_skb_load_bytes_relative`
(68) when the size argument's lower bound could be 0 (`ARG_CONST_SIZE`,
`zero_size_allowed == false`). This is a static *prediction* helper, not the
verifier: it abstract-interprets the disassembly tracking, per register, a lower
bound (`umin`) plus simple `a - b >= 1` facts from comparison guards, then
asserts the size register `r4` at every 26/68 call has `umin >= 1`.

Conservative: an unknown value is 0, so anything it cannot prove is a failure.
"""

from __future__ import annotations

import re
import sys

HELPERS = {0x1A: "skb_load_bytes(26)", 0x44: "skb_load_bytes_relative(68)"}
NREG = 11


class State:
    __slots__ = ("umin", "stack", "facts")

    def __init__(self, umin, stack, facts):
        self.umin = umin
        self.stack = stack
        self.facts = facts

    def copy(self):
        return State(list(self.umin), dict(self.stack), set(self.facts))


def merge(a, b):
    umin = [min(a.umin[i], b.umin[i]) for i in range(NREG)]
    keys = set(a.stack) | set(b.stack)
    stack = {}
    for k in keys:
        ua, sa = a.stack.get(k, (0, None))
        ub, sb = b.stack.get(k, (0, None))
        # Conservative: keep the lower bound; alias only if both agree.
        stack[k] = (min(ua, ub), sa if sa == sb else None)
    return State(umin, stack, a.facts & b.facts)


def same(a, b):
    return a.umin == b.umin and a.stack == b.stack and a.facts == b.facts


def parse(text):
    """Return a list of functions, each a list of ['label', name]/['insn', idx, text].

    Local labels (L0, L1, ...) are reused per function, so parsing must be
    function-scoped; otherwise a jump resolves to a same-named label in a
    different function.
    """
    funcs = []
    cur = None
    for line in text.splitlines():
        mh = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if mh:
            cur = []
            funcs.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"\s*<\s*(L\d+)\s*>:", line)
        if m:
            cur.append(["label", m.group(1)])
            continue
        m = re.match(r"\s*(\d+):\s*(.*)", line)
        if m:
            cur.append(["insn", int(m.group(1)), m.group(2).strip()])
    return funcs


def reg(tok):
    m = re.fullmatch(r"r(\d+)", tok)
    return int(m.group(1)) if m else None


def imm(tok):
    m = re.fullmatch(r"(-?0x[0-9a-f]+|-?\d+)", tok)
    return int(m.group(1), 0) if m else None


def clear(state, r):
    state.umin[r] = 0
    state.facts = {f for f in state.facts if r not in f}


def setv(state, r, v):
    clear(state, r)
    state.umin[r] = max(0, v)


def copy_reg(state, dst, src):
    old = state.facts
    clear(state, dst)
    state.umin[dst] = state.umin[src]
    for a, b in old:
        if a == src:
            state.facts.add((dst, b))
        if b == src:
            state.facts.add((a, dst))


def apply(state, text):
    m = re.match(r"\*\(u\d+ \*\)\(r10 - (0x[0-9a-f]+|\d+)\) = (.*)", text)
    if m:
        off = int(m.group(1), 0)
        src = reg(m.group(2).strip())
        if src is not None:
            state.stack[off] = (state.umin[src], src)
        else:
            v = imm(m.group(2).strip())
            state.stack[off] = (v if v is not None else 0, None)
        return
    m = re.match(r"r(\d+) = (.*)", text)
    if m:
        dst = int(m.group(1))
        rhs = m.group(2).strip()
        mo = re.fullmatch(r"\*\(u\d+ \*\)\(r10 - (0x[0-9a-f]+|\d+)\)", rhs)
        if mo:
            off = int(mo.group(1), 0)
            umin_s, _src = state.stack.get(off, (0, None))
            clear(state, dst)
            # Sound: carry only the stored lower bound, never alias facts about
            # the stored source register (it may have been redefined since the
            # store, so its facts no longer describe this value).
            state.umin[dst] = umin_s
            return
        src = reg(rhs)
        if src is not None:
            copy_reg(state, dst, src)
            return
        v = imm(rhs)
        if v is not None:
            setv(state, dst, v)
            return
        m2 = re.fullmatch(r"(r\d+) ([-+]) (r\d+|0x[0-9a-f]+|\d+)", rhs)
        if m2:
            a = reg(m2.group(1))
            op = m2.group(2)
            bt = m2.group(3)
            b = reg(bt)
            clear(state, dst)
            if op == "+":
                bv = state.umin[b] if b is not None else (imm(bt) or 0)
                state.umin[dst] = state.umin[a] + bv
            else:
                state.umin[dst] = 1 if (b is not None and (a, b) in state.facts) else 0
            return
        setv(state, dst, 0)
        return
    m = re.match(r"r(\d+) ([+-])= (.*)", text)
    if m:
        dst = int(m.group(1))
        op = m.group(2)
        tok = m.group(3).strip()
        v = imm(tok)
        src = reg(tok)
        if op == "+":
            add = v if v is not None else (state.umin[src] if src is not None else 0)
            state.umin[dst] += add
        else:
            if src is not None and (dst, src) in state.facts:
                setv(state, dst, 1)
            else:
                setv(state, dst, max(0, state.umin[dst] - (v or 0)))
        return
    # Compound bitwise/shift ops can reduce a value; treat as unknown (sound).
    m = re.match(r"r(\d+) (&=|\|=|\^=|<<=|>>=) ", text)
    if m:
        setv(state, int(m.group(1)), 0)
        return


def refine_taken(state, cond):
    m = re.fullmatch(r"r(\d+) == 0x0", cond)
    if m:
        setv(state, int(m.group(1)), 0)
        return
    m = re.fullmatch(r"r(\d+) != 0x0", cond)
    if m:
        setv(state, int(m.group(1)), 1)
        return
    m = re.fullmatch(r"r(\d+) > r(\d+)", cond)
    if m:
        state.facts.add((int(m.group(1)), int(m.group(2))))
        return


def refine_fall(state, cond):
    m = re.fullmatch(r"r(\d+) == 0x0", cond)
    if m:
        setv(state, int(m.group(1)), 1)
        return
    m = re.fullmatch(r"r(\d+) != 0x0", cond)
    if m:
        setv(state, int(m.group(1)), 0)
        return
    m = re.fullmatch(r"r(\d+) >= r(\d+)", cond)
    if m:
        state.facts.add((int(m.group(2)), int(m.group(1))))
        return


def analyze_function(items):
    # Resolve a label to the next insn item index within this function.
    label_target = {}
    for i, it in enumerate(items):
        if it[0] == "label":
            for j in range(i + 1, len(items)):
                if items[j][0] == "insn":
                    label_target[it[1]] = j
                    break

    def next_insn(i):
        for j in range(i + 1, len(items)):
            if items[j][0] == "insn":
                return j
        return None

    def succ(i):
        text = items[i][2]
        m = re.match(r"if (.*) goto [+-]?0x[0-9a-f]+ <(L\d+)>", text)
        if m:
            cond = m.group(1).strip()
            return [("fall", next_insn(i)), ("taken", label_target.get(m.group(2)))], cond
        m = re.match(r"goto [+-]?0x[0-9a-f]+ <(L\d+)>", text)
        if m:
            return [("jmp", label_target.get(m.group(1)))], None
        if re.fullmatch(r"exit", text):
            return [], None
        return [("seq", next_insn(i))], None

    first = next_insn(-1)
    if first is None:
        return []
    in_states = {first: State([0] * NREG, {}, set())}
    work = [first]
    guard = 0
    while work:
        i = work.pop()
        st = in_states[i].copy()
        text = items[i][2]
        succs, cond = succ(i)
        if cond is not None:
            for kind, target in succs:
                if target is None:
                    continue
                ns = st.copy()
                if kind == "taken":
                    refine_taken(ns, cond)
                else:
                    refine_fall(ns, cond)
                push(target, ns, in_states, work)
            continue
        if succs:
            apply(st, text)
            for kind, target in succs:
                if target is None:
                    continue
                push(target, st.copy(), in_states, work)
        guard += 1
        if guard > 3_000_000:
            raise RuntimeError("analysis did not converge")
    results = []
    for i, it in enumerate(items):
        if it[0] != "insn":
            continue
        mc = re.match(r"call (0x[0-9a-f]+)", it[2])
        if mc and int(mc.group(1), 0) in HELPERS:
            st = in_states.get(i)
            if st is None:
                # A helper call the analysis could not reach is unsafe to assume.
                results.append((it[1], HELPERS[int(mc.group(1), 0)], -1))
                continue
            results.append((it[1], HELPERS[int(mc.group(1), 0)], st.umin[4]))
    return results


def analyze(path):
    funcs = parse(open(path, encoding="utf-8").read())
    results = []
    for items in funcs:
        results.extend(analyze_function(items))
    results.sort()
    return results


def push(target, state, in_states, work):
    if target not in in_states:
        in_states[target] = state
        work.append(target)
        return
    merged = merge(in_states[target], state)
    if not same(merged, in_states[target]):
        in_states[target] = merged
        work.append(target)


def main():
    if len(sys.argv) != 2:
        print("usage: check-ebpf-b3.py <classifier.disasm>", file=sys.stderr)
        return 2
    results = analyze(sys.argv[1])
    if results is None:
        return 2
    if not results:
        print("check-ebpf-b3: no helper 26/68 calls found", file=sys.stderr)
        return 1
    ok = True
    print(f"check-ebpf-b3: {len(results)} helper 26/68 callsites")
    for idx, name, umin in results:
        verdict = "ok" if umin >= 1 else "FAIL"
        if umin < 1:
            ok = False
        print(f"  insn {idx:>4}  {name:<28} size r4 lower bound = {umin}  [{verdict}]")
    if not ok:
        print("check-ebpf-b3: at least one helper size lower bound is 0", file=sys.stderr)
        return 1
    print("check-ebpf-b3: every helper 26/68 size lower bound >= 1 (static prediction)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
