"""Transparent Mamdani-style fuzzy inference engine (pure Python; no external dependency)."""
from itertools import product
import math

INPUTS = ("vulnerability", "exposure", "impact", "threat")
SETS = ("low", "medium", "high")

def triangle(x, a, b, c):
    if x < a or x > c: return 0.0
    if x == b: return 1.0
    if x < b: return (x-a)/(b-a) if b != a else 1.0
    return (c-x)/(c-b) if c != b else 1.0

def left_shoulder(x, a, b):
    if x <= a: return 1.0
    if x >= b: return 0.0
    return (b-x)/(b-a)

def right_shoulder(x, a, b):
    if x <= a: return 0.0
    if x >= b: return 1.0
    return (x-a)/(b-a)

def input_membership(value):
    return {
        "low": left_shoulder(value, 2.0, 5.0),
        "medium": triangle(value, 2.5, 5.0, 7.5),
        "high": right_shoulder(value, 5.0, 8.0)
    }

def output_membership(label, x):
    # Output universe: 0..100
    shapes = {
        "Low": lambda z: left_shoulder(z, 15, 35),
        "Moderate": lambda z: triangle(z, 20, 40, 60),
        "High": lambda z: triangle(z, 45, 65, 85),
        "Critical": lambda z: right_shoulder(z, 70, 90)
    }
    return shapes[label](x)

def classify_rule(combo):
    # Each linguistic term contributes a calibrated risk weight.
    weights = {"low": 0.12, "medium": 0.52, "high": 0.92}
    v, e, i, t = [weights[x] for x in combo]
    # Impact and exploit likelihood receive stronger weights.
    raw = 100 * (0.22*v + 0.20*e + 0.30*i + 0.28*t)
    if raw < 30: return "Low"
    if raw < 50: return "Moderate"
    if raw < 72: return "High"
    return "Critical"

def assess_risk(vulnerability, exposure, impact, threat):
    values = {"vulnerability": float(vulnerability), "exposure": float(exposure),
              "impact": float(impact), "threat": float(threat)}
    if any(not math.isfinite(v) or v < 0 or v > 10 for v in values.values()):
        raise ValueError("Each factor must be in the range 0–10.")
    memberships = {k: input_membership(v) for k, v in values.items()}
    aggregated = [0.0] * 101
    fired_rules = []
    for combo in product(SETS, repeat=4):
        strength = min(memberships[k][term] for k, term in zip(INPUTS, combo))
        if strength <= 0: continue
        consequent = classify_rule(combo)
        fired_rules.append({"if": combo, "then": consequent, "strength": round(strength, 4)})
        for x in range(101):
            aggregated[x] = max(aggregated[x], min(strength, output_membership(consequent, x)))
    area = sum(aggregated)
    score = sum(x * mu for x, mu in enumerate(aggregated)) / area if area else 0.0
    if score < 30: severity = "Low"
    elif score < 50: severity = "Moderate"
    elif score < 72: severity = "High"
    else: severity = "Critical"
    descriptions = {
        "Low": "Limited risk indicators; maintain baseline security controls.",
        "Moderate": "Some meaningful weaknesses; prioritize remediation and monitoring.",
        "High": "Elevated likelihood or impact; mitigate promptly and restrict exposure.",
        "Critical": "Severe combined risk; isolate or contain the device and remediate urgently."
    }
    recommendations = {
        "Low": ["Keep firmware and software updated.", "Maintain unique credentials and periodic reviews.", "Continue routine network monitoring."],
        "Moderate": ["Patch known vulnerabilities and disable unused services.", "Segment the device into an appropriate IoT network.", "Review authentication, logging, and access policies."],
        "High": ["Prioritize patching and remove unnecessary internet exposure.", "Apply strict network segmentation and access-control rules.", "Increase monitoring and investigate suspicious activity."],
        "Critical": ["Isolate the device from untrusted networks where operationally safe.", "Apply emergency remediation or replace unsupported firmware.", "Rotate credentials and investigate for compromise.", "Validate recovery before reconnecting the device."]
    }
    explanations = [
        f"Vulnerability={values['vulnerability']:.1f}/10 ({dominant(memberships['vulnerability'])})",
        f"Exposure={values['exposure']:.1f}/10 ({dominant(memberships['exposure'])})",
        f"Impact={values['impact']:.1f}/10 ({dominant(memberships['impact'])})",
        f"Threat likelihood={values['threat']:.1f}/10 ({dominant(memberships['threat'])})",
        f"{len(fired_rules)} fuzzy rules contributed to the aggregated output."
    ]
    return {"score": round(score, 1), "severity": severity,
            "description": descriptions[severity], "recommendations": recommendations[severity],
            "explanations": explanations,
            "memberships": {k: {s: round(m, 3) for s, m in v.items()} for k, v in memberships.items()},
            "rules_fired": len(fired_rules)}

def dominant(membership):
    return max(membership, key=membership.get).capitalize()

def explain_model():
    return {
        "name": "Mamdani Fuzzy Inference System",
        "inputs": [
            {"name":"Vulnerability","description":"Severity and exploitability of known weaknesses","range":"0–10"},
            {"name":"Exposure","description":"Network reachability and attack-surface accessibility","range":"0–10"},
            {"name":"Impact","description":"Potential operational, privacy, safety, or data impact","range":"0–10"},
            {"name":"Threat likelihood","description":"Estimated probability or activity level of a relevant threat","range":"0–10"}
        ],
        "sets": ["Low","Medium","High"],
        "output": "Risk score (0–100) and severity class (Low, Moderate, High, Critical)",
        "method": "Minimum operator for AND; maximum aggregation; centroid defuzzification over integer universe 0–100.",
        "rule_count": 81,
        "weights": {"Vulnerability":0.22,"Exposure":0.20,"Impact":0.30,"Threat likelihood":0.28}
    }
