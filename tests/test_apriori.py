import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from apriori import apriori, generate_rules


def test_basic():
    tx = [
        {"bread", "milk"},
        {"bread", "diaper", "beer", "egg"},
        {"milk", "diaper", "beer", "cola"},
        {"bread", "milk", "diaper", "beer"},
        {"bread", "milk", "diaper", "cola"},
    ]
    levels = apriori(tx, min_support=0.4, max_len=3)
    assert frozenset({"bread", "milk"}) in levels[2]
    assert levels[1][frozenset(["bread"])] == 4
    rules = generate_rules(levels, len(tx), min_confidence=0.6, min_lift=1.0, consequent_prefix=None)
    assert any(set(r["antecedent"]) == {"beer"} and r["consequent"] == "diaper" for r in rules)
    print("apriori basic test passed", len(rules))


if __name__ == "__main__":
    test_basic()
