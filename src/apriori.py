"""A compact implementation of the Apriori algorithm and association rules.

The implementation is deliberately dependency-light so that the experiment can
be reproduced with the bundled NumPy/Pandas environment.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from itertools import combinations
from math import ceil


def _candidate_gen(prev_level: set[frozenset], k: int) -> set[frozenset]:
    """Generate candidate k-itemsets from frequent (k-1)-itemsets."""
    candidates: set[frozenset] = set()
    prev = sorted(prev_level, key=lambda s: (len(s), sorted(s)))
    for i in range(len(prev)):
        for j in range(i + 1, len(prev)):
            union = prev[i] | prev[j]
            if len(union) != k:
                continue
            if all(frozenset(sub) in prev_level for sub in combinations(union, k - 1)):
                candidates.add(union)
    return candidates


def apriori(transactions: list[set[str]], min_support: float = 0.02, max_len: int = 3):
    """Mine frequent itemsets.

    Parameters
    ----------
    transactions : list of set[str]
    min_support : float
        Fraction of transactions in which an itemset must occur.
    max_len : int
        Maximum itemset size.

    Returns
    -------
    dict[int, dict[frozenset, int]]
    """
    n = len(transactions)
    if n == 0:
        return {}
    min_count = max(1, ceil(min_support * n - 1e-12))
    item_counts = Counter(item for tx in transactions for item in tx)
    levels: dict[int, dict[frozenset, int]] = {
        1: {frozenset([i]): c for i, c in item_counts.items() if c >= min_count}
    }
    current = set(levels[1])
    for k in range(2, max_len + 1):
        if not current:
            break
        candidates = _candidate_gen(current, k)
        if not candidates:
            break
        counts: dict[frozenset, int] = defaultdict(int)
        for tx in transactions:
            for combo in combinations(tx, k):
                fs = frozenset(combo)
                if fs in candidates:
                    counts[fs] += 1
        frequent = {fs: c for fs, c in counts.items() if c >= min_count}
        if not frequent:
            break
        levels[k] = frequent
        current = set(frequent)
    return levels


def generate_rules(
    levels: dict[int, dict[frozenset, int]],
    n_transactions: int,
    min_confidence: float = 0.50,
    min_lift: float = 1.20,
    consequent_prefix: str | None = None,
) -> list[dict]:
    """Turn frequent itemsets into single-consequent association rules."""
    rules = []
    if not levels:
        return rules
    support1 = {next(iter(fs)): c for fs, c in levels[1].items()}
    for k, level in levels.items():
        if k < 2:
            continue
        for itemset, count in level.items():
            for item in itemset:
                if consequent_prefix is not None and not item.startswith(consequent_prefix):
                    continue
                antecedent = itemset - {item}
                ant_count = sum(
                    c for fs, c in (levels.get(k - 1, {}).items()) if fs == antecedent
                )
                if not ant_count:
                    continue
                support = count / n_transactions
                confidence = count / ant_count
                lift = confidence / (support1[item] / n_transactions)
                if confidence >= min_confidence and lift >= min_lift:
                    rules.append(
                        {
                            "antecedent": sorted(antecedent),
                            "consequent": item,
                            "support_count": count,
                            "support": support,
                            "antecedent_support": ant_count / n_transactions,
                            "confidence": confidence,
                            "lift": lift,
                            "leverage": support - (ant_count / n_transactions) * (support1[item] / n_transactions),
                            "itemset": sorted(itemset),
                        }
                    )
    rules.sort(key=lambda r: (-r["lift"], -r["confidence"], -r["support"]))
    return rules
