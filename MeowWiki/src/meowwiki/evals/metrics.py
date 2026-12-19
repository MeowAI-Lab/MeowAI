"""Enterprise Wiki reliability metric `pass^k`."""

from __future__ import annotations


def pass_pow_k(n: int, c: int, k: int) -> float:
    """Enterprise reliability gate `pass^k`: probability all k consecutive trials succeed."""
    if n <= 0 or k <= 0 or c < 0 or c > n:
        raise ValueError(f"Invalid parameters for pass^k: n={n}, c={c}, k={k}")
    return (c / n) ** k
