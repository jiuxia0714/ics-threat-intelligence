import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from models import (DecisionTreeClassifier, LogisticRegression, RandomForestClassifier,
                    average_precision, metrics_at_threshold, roc_auc)


def test_metrics():
    y = np.array([0, 0, 1, 1])
    assert roc_auc(y, np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    assert average_precision(y, np.array([0.1, 0.2, 0.8, 0.9])) == 1.0
    m = metrics_at_threshold(y, np.array([0.1, 0.2, 0.8, 0.9]), 0.5)
    assert m["precision"] == 1.0 and m["recall"] == 1.0


def test_models():
    rng = np.random.default_rng(7)
    X = rng.normal(size=(600, 8))
    y = ((X[:, 0] + 0.8 * X[:, 1] + rng.normal(size=600) > 1.0)).astype(int)
    lr = LogisticRegression().fit(X, y)
    dt = DecisionTreeClassifier(max_depth=4, min_samples_leaf=10).fit(X, y)
    rf = RandomForestClassifier(n_estimators=12, max_depth=5, min_samples_leaf=8).fit(X, y)
    for model in (lr, dt, rf):
        p = model.predict_proba(X)[:, 1]
        assert roc_auc(y, p) > 0.75
    print("model tests passed")


if __name__ == "__main__":
    test_metrics()
    test_models()
