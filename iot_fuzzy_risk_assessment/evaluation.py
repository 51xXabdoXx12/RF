from collections import Counter
import math

LABELS = ["Low", "Moderate", "High", "Critical"]

def weighted_baseline(vulnerability, exposure, impact, threat):
    """Transparent weighted-sum baseline for comparison, not an expert standard."""
    score = 10 * (0.22 * vulnerability + 0.20 * exposure +
                  0.30 * impact + 0.28 * threat)
    if score < 30: label = "Low"
    elif score < 50: label = "Moderate"
    elif score < 72: label = "High"
    else: label = "Critical"
    return round(score, 1), label

def classification_metrics(actual, predicted):
    if len(actual) != len(predicted) or not actual:
        raise ValueError("Actual and predicted labels must be non-empty and have equal length.")
    matrix = {a: {p: 0 for p in LABELS} for a in LABELS}
    for a, p in zip(actual, predicted):
        if a not in LABELS or p not in LABELS:
            raise ValueError("Labels must be Low, Moderate, High, or Critical.")
        matrix[a][p] += 1
    per_class = {}
    for label in LABELS:
        tp = matrix[label][label]
        fp = sum(matrix[a][label] for a in LABELS if a != label)
        fn = sum(matrix[label][p] for p in LABELS if p != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[label] = {"precision": round(precision, 4),
                            "recall": round(recall, 4), "f1": round(f1, 4),
                            "support": sum(matrix[label].values())}
    accuracy = sum(matrix[x][x] for x in LABELS) / len(actual)
    macro = {key: sum(per_class[x][key] for x in LABELS) / len(LABELS)
             for key in ("precision", "recall", "f1")}
    return {"accuracy": round(accuracy, 4),
            "macro_precision": round(macro["precision"], 4),
            "macro_recall": round(macro["recall"], 4),
            "macro_f1": round(macro["f1"], 4),
            "per_class": per_class, "matrix": matrix, "sample_count": len(actual)}


def sugeno_assess(vulnerability, exposure, impact, threat):
    """Zero-order Sugeno comparator using the same 81 antecedent combinations.

    Each rule consequent is a crisp representative score. Rule firing uses
    product t-norm and normalized weighted-average defuzzification.
    This is a comparator model, not an expert-calibrated standard.
    """
    values = [float(vulnerability), float(exposure), float(impact), float(threat)]
    if any(not math.isfinite(v) or v < 0 or v > 10 for v in values):
        raise ValueError("Each factor must be in the range 0–10.")
    from itertools import product
    from fuzzy_engine import input_membership, SETS, classify_rule, assess_risk
    weights = {"low": 0.12, "medium": 0.52, "high": 0.92}
    representatives = {"Low": 20.0, "Moderate": 40.0, "High": 65.0, "Critical": 90.0}
    memberships = [input_membership(v) for v in values]
    numerator = denominator = 0.0
    for combo in product(SETS, repeat=4):
        strength = 1.0
        for idx, term in enumerate(combo):
            strength *= memberships[idx][term]
        if strength <= 0:
            continue
        label = classify_rule(combo)
        numerator += strength * representatives[label]
        denominator += strength
    score = numerator / denominator if denominator else 0.0
    if score < 30: label = "Low"
    elif score < 50: label = "Moderate"
    elif score < 72: label = "High"
    else: label = "Critical"
    return {"score": round(score, 2), "severity": label}


def sensitivity_analysis(base_values=None, step=1.0):
    """One-factor-at-a-time analysis across 0..10, holding other inputs fixed."""
    from fuzzy_engine import assess_risk
    if base_values is None:
        base_values = {k: 5.0 for k in ("vulnerability", "exposure", "impact", "threat")}
    keys = ("vulnerability", "exposure", "impact", "threat")
    if set(base_values) != set(keys):
        raise ValueError("base_values must contain all four model inputs.")
    if not 0 < step <= 2:
        raise ValueError("step must be greater than 0 and no more than 2.")
    base = {k: float(base_values[k]) for k in keys}
    if any(not math.isfinite(v) or v < 0 or v > 10 for v in base.values()):
        raise ValueError("Base inputs must be in the range 0–10.")
    points = []
    count = int(round(10 / step))
    values = [round(i * step, 4) for i in range(count + 1)]
    if values[-1] != 10.0:
        values.append(10.0)
    for key in keys:
        series = []
        for value in values:
            case = dict(base)
            case[key] = value
            fuzzy = assess_risk(**case)
            sugeno = sugeno_assess(**case)
            series.append({"input": value, "mamdani_score": fuzzy["score"],
                           "mamdani_severity": fuzzy["severity"],
                           "sugeno_score": sugeno["score"],
                           "sugeno_severity": sugeno["severity"]})
        points.append({"factor": key, "baseline": base[key], "series": series})
    return {"base_values": base, "step": step, "factors": points}
