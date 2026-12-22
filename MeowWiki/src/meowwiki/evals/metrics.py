"""Enterprise Wiki reliability metric `pass^k`."""

from __future__ import annotations

import math


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Enterprise reliability gate `pass^k`: hypergeometric probability C(c, k) / C(n, k)."""
    if n <= 0 or k <= 0 or c < 0 or c > n or k > n:
        raise ValueError(f"Invalid parameters for pass^k: n={n}, c={c}, k={k}")
    if c < k:
        return 0.0
    return math.comb(c, k) / math.comb(n, k)
