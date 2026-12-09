#!/usr/bin/env python3
"""Global monotonic sequence allocator for probe samples.

The approved probe writes ``sample-<seq>.json`` with create_new + hard_link and
refuses an existing file. Within one run the four cases share **one token and one
evidence root**, so every produced sample must have a globally unique sequence.
This allocator hands out one sequence at a time across the whole run, never
reuses, and refuses (rather than wraps) when the budget is exhausted.
"""

from __future__ import annotations

import m3_contract as contract


class SequenceExhausted(RuntimeError):
    """No remaining sequence in the run budget; the sample must be NOT RUN."""


class SequenceAllocator:
    def __init__(self, *, start: int = 0,
                 budget: int = contract.SEQUENCE_TOTAL_BUDGET):
        if type(start) is not int or not 0 <= start <= contract.SEQUENCE_MAX:
            raise ValueError("start must be 0..=SEQUENCE_MAX")
        if type(budget) is not int or budget < 1:
            raise ValueError("budget must be a positive integer")
        if start + budget - 1 > contract.SEQUENCE_MAX:
            raise ValueError(
                "start + budget exceeds the probe's 0..=SEQUENCE_MAX range"
            )
        self._next = start
        self._budget = budget
        self._issued: list[int] = []

    @property
    def issued(self) -> list[int]:
        return list(self._issued)

    def remaining(self) -> int:
        return self._budget - len(self._issued)

    def next(self) -> int:
        if len(self._issued) >= self._budget:
            raise SequenceExhausted(
                f"sequence budget {self._budget} is exhausted"
            )
        value = self._next
        self._next += 1
        self._issued.append(value)
        return value

    def try_next(self) -> int | None:
        try:
            return self.next()
        except SequenceExhausted:
            return None
