"""Small, dependency-light supervised models used in the warning experiment.

The course environment provides NumPy but not scikit-learn.  The three models
below (logistic regression, CART tree, random forest) are implemented directly
so that every number in the outputs can be reproduced without extra packages.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import sqrt
from typing import Optional

import numpy as np


def sigmoid(z):
    z = np.clip(z, -60, 60)
    return 1.0 / (1.0 + np.exp(-z))


def balanced_sample_weight(y):
    y = np.asarray(y).astype(int)
    n = len(y)
    n_pos = max(1, int(y.sum()))
    n_neg = max(1, n - n_pos)
    return np.where(y == 1, n / (2.0 * n_pos), n / (2.0 * n_neg))


@dataclass
class StandardScaler:
    with_mean: bool = True
    with_std: bool = True

    def fit(self, X):
        X = np.asarray(X, dtype=float)
        self.mean_ = X.mean(axis=0) if self.with_mean else np.zeros(X.shape[1])
        std = X.std(axis=0) if self.with_std else np.ones(X.shape[1])
        self.scale_ = np.where(std < 1e-12, 1.0, std)
        return self

    def transform(self, X):
        return (np.asarray(X, dtype=float) - self.mean_) / self.scale_

    def fit_transform(self, X):
        return self.fit(X).transform(X)


class LogisticRegression:
    """L2-regularized logistic regression fitted with Newton/IRLS steps."""

    def __init__(self, l2: float = 1.0, max_iter: int = 60, tol: float = 1e-7):
        self.l2 = l2
        self.max_iter = max_iter
        self.tol = tol

    def fit(self, X, y, sample_weight=None):
        X = np.asarray(X, dtype=float)
        y = np.asarray(y, dtype=float)
        n, d = X.shape
        if sample_weight is None:
            sample_weight = np.ones(n)
        sw = np.asarray(sample_weight, dtype=float)
        sw = sw / sw.mean()
        Xb = np.column_stack([np.ones(n), X])
        w = np.zeros(d + 1)
        for _ in range(self.max_iter):
            p = sigmoid(Xb @ w)
            v = sw * p * (1.0 - p)
            grad = Xb.T @ (sw * (p - y)) / n
            H = (Xb * v[:, None]).T @ Xb / n
            reg = np.eye(d + 1) * self.l2 / n
            reg[0, 0] = 0.0
            # Keep the Hessian well conditioned; the ridge is not applied to the intercept.
            H = H + reg + np.eye(d + 1) * 1e-6
            try:
                step = np.linalg.solve(H, grad)
            except np.linalg.LinAlgError:
                step = np.linalg.lstsq(H, grad, rcond=None)[0]
            w_new = w - step
            if np.max(np.abs(w_new - w)) < self.tol:
                w = w_new
                break
            w = w_new
        self.coef_ = w[1:]
        self.intercept_ = w[0]
        return self

    def predict_proba(self, X):
        X = np.asarray(X, dtype=float)
        z = self.intercept_ + X @ self.coef_
        p = sigmoid(z)
        return np.column_stack([1 - p, p])


class _Node:
    __slots__ = ("value", "feature", "threshold", "left", "right", "n", "gini")

    def __init__(self, value, n, gini):
        self.value = value
        self.n = n
        self.gini = gini
        self.feature = None
        self.threshold = None
        self.left = None
        self.right = None


class DecisionTreeClassifier:
    def __init__(self, max_depth: int = 10, min_samples_leaf: int = 20,
                 max_features=None, min_impurity_decrease: float = 0.0,
                 random_state: int = 42):
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.min_impurity_decrease = min_impurity_decrease
        self.random_state = random_state

    @staticmethod
    def _gini(y, w):
        total = w.sum()
        if total <= 0:
            return 0.0, 0.5
        p = (w * y).sum() / total
        return 1.0 - p * p - (1.0 - p) * (1.0 - p), p

    def _best_split(self, X, y, w, rng):
        n, d = X.shape
        parent_gini, _ = self._gini(y, w)
        total_w = w.sum()
        if self.max_features is None:
            features = np.arange(d)
        else:
            k = self.max_features
            if isinstance(k, float):
                k = max(1, int(k * d))
            if isinstance(k, str) and k == "sqrt":
                k = max(1, int(sqrt(d)))
            if not isinstance(k, int):
                k = d
            features = rng.choice(d, size=min(k, d), replace=False)
        best = None
        for f in features:
            values = X[:, f]
            order = np.argsort(values, kind="mergesort")
            v = values[order]
            yy = y[order]
            ww = w[order]
            if n < 2:
                continue
            # At least two distinct values are required.
            diff = v[:-1] < v[1:]
            if not diff.any():
                continue
            left_w = np.cumsum(ww)[:-1]
            right_w = total_w - left_w
            left_pos = np.cumsum(ww * yy)[:-1]
            right_pos = (ww * yy).sum() - left_pos
            left_n = np.arange(1, n)
            right_n = n - left_n
            valid = diff & (left_n >= self.min_samples_leaf) & (right_n >= self.min_samples_leaf)
            if not valid.any():
                continue
            lp = np.divide(left_pos, left_w, out=np.zeros_like(left_pos), where=left_w > 0)
            rp = np.divide(right_pos, right_w, out=np.zeros_like(right_pos), where=right_w > 0)
            g_left = 1.0 - lp * lp - (1.0 - lp) ** 2
            g_right = 1.0 - rp * rp - (1.0 - rp) ** 2
            gini = (left_w * g_left + right_w * g_right) / total_w
            gini = np.where(valid, gini, np.inf)
            pos = int(np.argmin(gini))
            gain = parent_gini - float(gini[pos])
            if not np.isfinite(gini[pos]) or gain < self.min_impurity_decrease:
                continue
            threshold = (v[pos] + v[pos + 1]) / 2.0
            if best is None or gini[pos] < best[0]:
                best = (float(gini[pos]), int(f), float(threshold), gain)
        return best

    def _build(self, X, y, w, depth, rng, importances):
        gini, p = self._gini(y, w)
        node = _Node(float(p), len(y), float(gini))
        if depth >= self.max_depth or len(y) < 2 * self.min_samples_leaf or gini <= 1e-9:
            return node
        best = self._best_split(X, y, w, rng)
        if best is None:
            return node
        _, feature, threshold, gain = best
        left_mask = X[:, feature] <= threshold
        right_mask = ~left_mask
        if left_mask.sum() < self.min_samples_leaf or right_mask.sum() < self.min_samples_leaf:
            return node
        node.feature = feature
        node.threshold = threshold
        importances[feature] += gain * w.sum()
        node.left = self._build(X[left_mask], y[left_mask], w[left_mask], depth + 1, rng, importances)
        node.right = self._build(X[right_mask], y[right_mask], w[right_mask], depth + 1, rng, importances)
        return node

    def fit(self, X, y, sample_weight=None):
        X = np.asarray(X, dtype=float)
        y = np.asarray(y, dtype=float)
        if sample_weight is None:
            sample_weight = np.ones(len(y))
        self.n_features_in_ = X.shape[1]
        rng = np.random.default_rng(self.random_state)
        importances = np.zeros(X.shape[1], dtype=float)
        self.tree_ = self._build(X, y, np.asarray(sample_weight, dtype=float), 0, rng, importances)
        total = importances.sum()
        self.feature_importances_ = importances / total if total > 0 else importances
        return self

    def _predict_one(self, x):
        node = self.tree_
        while node.feature is not None:
            node = node.left if x[node.feature] <= node.threshold else node.right
        return node.value

    def predict_proba(self, X):
        X = np.asarray(X, dtype=float)
        p = np.array([self._predict_one(row) for row in X])
        return np.column_stack([1 - p, p])

    def get_depth(self):
        def depth(node):
            if node is None:
                return 0
            return 1 + max(depth(node.left), depth(node.right))
        return depth(self.tree_)


class RandomForestClassifier:
    def __init__(self, n_estimators: int = 80, max_depth: int = 10,
                 min_samples_leaf: int = 20, max_features="sqrt",
                 random_state: int = 42, bootstrap: bool = True,
                 class_weight: Optional[str] = "balanced"):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_leaf = min_samples_leaf
        self.max_features = max_features
        self.random_state = random_state
        self.bootstrap = bootstrap
        self.class_weight = class_weight

    def fit(self, X, y, sample_weight=None):
        X = np.asarray(X, dtype=float)
        y = np.asarray(y, dtype=float)
        n, d = X.shape
        rng = np.random.default_rng(self.random_state)
        if sample_weight is None:
            if self.class_weight == "balanced":
                sample_weight = balanced_sample_weight(y)
            else:
                sample_weight = np.ones(n)
        sample_weight = np.asarray(sample_weight, dtype=float)
        self.trees_ = []
        importances = np.zeros(d)
        for _ in range(self.n_estimators):
            if self.bootstrap:
                idx = rng.integers(0, n, n)
                Xb, yb, wb = X[idx], y[idx], sample_weight[idx]
            else:
                Xb, yb, wb = X, y, sample_weight
            tree = DecisionTreeClassifier(
                max_depth=self.max_depth,
                min_samples_leaf=self.min_samples_leaf,
                max_features=self.max_features,
                random_state=int(rng.integers(0, 2**31 - 1)),
            ).fit(Xb, yb, wb)
            self.trees_.append(tree)
            importances += tree.feature_importances_
        self.n_features_in_ = d
        self.feature_importances_ = importances / max(1, len(self.trees_))
        return self

    def predict_proba(self, X):
        X = np.asarray(X, dtype=float)
        probs = np.mean([t.predict_proba(X)[:, 1] for t in self.trees_], axis=0)
        return np.column_stack([1 - probs, probs])


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def roc_auc(y_true, scores) -> float:
    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores, dtype=float)
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    order = np.argsort(s, kind="mergesort")
    sorted_s = s[order]
    ranks_sorted = np.empty(len(s), dtype=float)
    i = 0
    while i < len(s):
        j = i + 1
        while j < len(s) and sorted_s[j] == sorted_s[i]:
            j += 1
        ranks_sorted[i:j] = (i + 1 + j) / 2.0
        i = j
    ranks = np.empty(len(s), dtype=float)
    ranks[order] = ranks_sorted
    return float((ranks[y == 1].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def average_precision(y_true, scores) -> float:
    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores, dtype=float)
    order = np.argsort(-s, kind="mergesort")
    y = y[order]
    s = s[order]
    total_pos = max(1, int(y.sum()))
    tp = 0
    fp = 0
    prev_recall = 0.0
    ap = 0.0
    for i in range(len(y)):
        if y[i] == 1:
            tp += 1
        else:
            fp += 1
        if i < len(y) - 1 and s[i] == s[i + 1]:
            continue
        precision = tp / max(1, tp + fp)
        recall = tp / total_pos
        ap += (recall - prev_recall) * precision
        prev_recall = recall
    return float(ap)


def metrics_at_threshold(y_true, scores, threshold=0.5) -> dict:
    y = np.asarray(y_true).astype(int)
    p = np.asarray(scores, dtype=float)
    pred = (p >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    return {
        "threshold": threshold,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "specificity": specificity,
        "balanced_accuracy": 0.5 * (recall + specificity),
    }


def top_k_capture(y_true, scores, fraction=0.05) -> dict:
    y = np.asarray(y_true).astype(int)
    s = np.asarray(scores, dtype=float)
    k = max(1, int(round(len(y) * fraction)))
    idx = np.argsort(-s, kind="mergesort")[:k]
    captured = int(y[idx].sum())
    total_pos = int(y.sum())
    precision_at_k = captured / k
    recall_at_k = captured / total_pos if total_pos else 0.0
    return {"k": k, "fraction": fraction, "captured": captured, "total_pos": total_pos,
            "precision_at_k": precision_at_k, "recall_at_k": recall_at_k}
