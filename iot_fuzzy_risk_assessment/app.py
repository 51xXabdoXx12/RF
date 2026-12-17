from flask import Flask, render_template, request, redirect, url_for, flash, Response, jsonify
import sqlite3, csv, io, json, os, re, math, secrets
from datetime import datetime
from fuzzy_engine import assess_risk, explain_model
from evaluation import classification_metrics, weighted_baseline, LABELS, sensitivity_analysis, sugeno_assess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "iot_risk.db")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # Limit CSV uploads to 5 MB

def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, device_type TEXT NOT NULL, ip_address TEXT DEFAULT '',
            location TEXT DEFAULT '', owner TEXT DEFAULT '', created_at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER, asset_name TEXT NOT NULL,
            vulnerability REAL NOT NULL, exposure REAL NOT NULL,
            impact REAL NOT NULL, threat REAL NOT NULL,
            score REAL NOT NULL, severity TEXT NOT NULL,
            rationale TEXT NOT NULL, recommendations TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(asset_id) REFERENCES assets(id) ON DELETE SET NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS evaluation_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL, sample_count INTEGER NOT NULL,
            fuzzy_accuracy REAL NOT NULL, fuzzy_f1 REAL NOT NULL,
            baseline_accuracy REAL NOT NULL, baseline_f1 REAL NOT NULL,
            created_at TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS cve_catalog (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL UNIQUE, cvss REAL NOT NULL,
            description TEXT DEFAULT '', published TEXT DEFAULT '',
            imported_at TEXT NOT NULL
        )""")
        count = con.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        if count == 0:
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            demo = [
                ("Smart CCTV - Entrance", "IP Camera", "192.168.1.20", "Main entrance", "Facilities"),
                ("Environmental Sensor", "Sensor", "192.168.1.31", "Server room", "IT"),
                ("Smart Door Controller", "Access Control", "192.168.1.40", "Building A", "Security"),
                ("Industrial Gateway", "Gateway", "10.0.0.8", "Control room", "OT Team"),
            ]
            con.executemany("INSERT INTO assets(name,device_type,ip_address,location,owner,created_at) VALUES(?,?,?,?,?,?)",
                            [(*x, now) for x in demo])

def get_dashboard_data():
    with db() as con:
        assets = con.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
        assessments = con.execute("SELECT * FROM assessments ORDER BY id DESC LIMIT 8").fetchall()
        total = con.execute("SELECT COUNT(*) FROM assessments").fetchone()[0]
        counts = {r["severity"]: r["n"] for r in con.execute(
            "SELECT severity, COUNT(*) n FROM assessments GROUP BY severity").fetchall()}
        avg = con.execute("SELECT AVG(score) FROM assessments").fetchone()[0]
    return assets, assessments, total, counts, round(avg or 0, 1)

@app.route("/")
def dashboard():
    assets, assessments, total, counts, avg = get_dashboard_data()
    return render_template("dashboard.html", assets=assets, assessments=assessments,
                           total=total, counts=counts, avg=avg)

@app.route("/assets", methods=["GET", "POST"])
def asset_list():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        device_type = request.form.get("device_type", "").strip()
        if not name or not device_type:
            flash("Device name and type are required.", "error")
        else:
            with db() as con:
                con.execute("""INSERT INTO assets(name,device_type,ip_address,location,owner,created_at)
                    VALUES(?,?,?,?,?,?)""", (name[:100], device_type[:80],
                    request.form.get("ip_address","").strip()[:45],
                    request.form.get("location","").strip()[:100],
                    request.form.get("owner","").strip()[:100],
                    datetime.now().strftime("%Y-%m-%d %H:%M")))
            flash("IoT asset added successfully.", "success")
        return redirect(url_for("asset_list"))
    with db() as con:
        assets = con.execute("SELECT * FROM assets ORDER BY id DESC").fetchall()
    return render_template("assets.html", assets=assets)

@app.post("/assets/<int:asset_id>/delete")
def delete_asset(asset_id):
    with db() as con:
        con.execute("DELETE FROM assets WHERE id=?", (asset_id,))
    flash("Asset deleted. Existing assessment history is retained.", "success")
    return redirect(url_for("asset_list"))

@app.route("/assess", methods=["GET", "POST"])
def assess():
    with db() as con:
        assets = con.execute("SELECT * FROM assets ORDER BY name").fetchall()
    if request.method == "POST":
        try:
            asset_id_raw = request.form.get("asset_id", "")
            asset = next((a for a in assets if str(a["id"]) == asset_id_raw), None)
            asset_name = asset["name"] if asset else request.form.get("asset_name", "").strip()
            if not asset_name:
                raise ValueError("Select an asset or enter an asset name.")
            vals = {}
            for key in ("vulnerability", "exposure", "impact", "threat"):
                value = float(request.form.get(key, ""))
                if not 0 <= value <= 10:
                    raise ValueError("All input values must be between 0 and 10.")
                vals[key] = value
            result = assess_risk(**vals)
            rationale = " | ".join(result["explanations"])
            recommendations = json.dumps(result["recommendations"])
            with db() as con:
                cur = con.execute("""INSERT INTO assessments
                    (asset_id,asset_name,vulnerability,exposure,impact,threat,score,severity,rationale,recommendations,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (asset["id"] if asset else None, asset_name, vals["vulnerability"],
                     vals["exposure"], vals["impact"], vals["threat"], result["score"],
                     result["severity"], rationale, recommendations,
                     datetime.now().strftime("%Y-%m-%d %H:%M")))
                assessment_id = cur.lastrowid
            return redirect(url_for("assessment_detail", assessment_id=assessment_id))
        except (ValueError, TypeError) as exc:
            flash(str(exc), "error")
    return render_template("assess.html", assets=assets)

@app.route("/assessment/<int:assessment_id>")
def assessment_detail(assessment_id):
    with db() as con:
        item = con.execute("SELECT * FROM assessments WHERE id=?", (assessment_id,)).fetchone()
    if not item:
        flash("Assessment not found.", "error")
        return redirect(url_for("dashboard"))
    data = dict(item)
    data["recommendations"] = json.loads(data["recommendations"])
    return render_template("assessment.html", item=data)

@app.route("/history")
def history():
    with db() as con:
        items = con.execute("SELECT * FROM assessments ORDER BY id DESC").fetchall()
    return render_template("history.html", items=items)

@app.route("/export.csv")
def export_csv():
    with db() as con:
        rows = con.execute("SELECT * FROM assessments ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID","Asset","Vulnerability","Exposure","Impact","Threat likelihood","Score","Severity","Created at","Rationale"])
    def safe_csv_text(value):
        """Prevent spreadsheet apps from interpreting exported text as formulas."""
        text = "" if value is None else str(value)
        # Leading whitespace/control characters are commonly used to disguise formulas.
        probe = text.lstrip("\\t\\r\\n ")
        if probe.startswith(("=", "+", "-", "@")):
            return "'" + text
        return text

    for r in rows:
        writer.writerow([r["id"], safe_csv_text(r["asset_name"]), r["vulnerability"],r["exposure"],r["impact"],
                         r["threat"],r["score"],safe_csv_text(r["severity"]),safe_csv_text(r["created_at"]),safe_csv_text(r["rationale"])])
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=iot_risk_assessments.csv"})

@app.route("/model")
def model_info():
    return render_template("model.html", model=explain_model())


@app.route("/evaluation", methods=["GET", "POST"])
def evaluation():
    report = None
    if request.method == "POST":
        upload = request.files.get("dataset")
        if not upload or not upload.filename.lower().endswith(".csv"):
            flash("Upload a CSV dataset file.", "error")
            return redirect(url_for("evaluation"))
        try:
            stream = io.StringIO(upload.stream.read().decode("utf-8-sig"))
            reader = csv.DictReader(stream)
            required = {"vulnerability", "exposure", "impact", "threat", "expected_severity"}
            if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
                raise ValueError("CSV must contain vulnerability, exposure, impact, threat, expected_severity columns.")
            actual, fuzzy_pred, baseline_pred = [], [], []
            for row_num, row in enumerate(reader, start=2):
                if not any((v or "").strip() for v in row.values()):
                    continue
                label = (row.get("expected_severity") or "").strip().title()
                if label not in LABELS:
                    raise ValueError(f"Invalid expected_severity at CSV row {row_num}. Use Low, Moderate, High, or Critical.")
                vals = {}
                for key in ("vulnerability", "exposure", "impact", "threat"):
                    vals[key] = float(row[key])
                    if not 0 <= vals[key] <= 10:
                        raise ValueError(f"Value out of range at row {row_num}: {key} must be 0–10.")
                fuzzy_pred.append(assess_risk(**vals)["severity"])
                baseline_pred.append(weighted_baseline(**vals)[1])
                actual.append(label)
                if len(actual) > 10000:
                    raise ValueError("Dataset limit is 10,000 rows per evaluation.")
            if not actual:
                raise ValueError("The CSV contains no data rows.")
            fuzzy_metrics = classification_metrics(actual, fuzzy_pred)
            baseline_metrics = classification_metrics(actual, baseline_pred)
            report = {"filename": upload.filename, "fuzzy": fuzzy_metrics,
                      "baseline": baseline_metrics}
            with db() as con:
                con.execute("""INSERT INTO evaluation_runs
                    (filename,sample_count,fuzzy_accuracy,fuzzy_f1,baseline_accuracy,baseline_f1,created_at)
                    VALUES(?,?,?,?,?,?,?)""",
                    (upload.filename[:200], len(actual), fuzzy_metrics["accuracy"],
                     fuzzy_metrics["macro_f1"], baseline_metrics["accuracy"],
                     baseline_metrics["macro_f1"], datetime.now().strftime("%Y-%m-%d %H:%M")))
        except (ValueError, UnicodeDecodeError, KeyError, TypeError) as exc:
            flash(f"Dataset evaluation failed: {exc}", "error")
    with db() as con:
        runs = con.execute("SELECT * FROM evaluation_runs ORDER BY id DESC LIMIT 10").fetchall()
    return render_template("evaluation.html", report=report, runs=runs)

@app.route("/evaluation/template")
def evaluation_template():
    content = ("vulnerability,exposure,impact,threat,expected_severity\n"
               "8,7,9,8,Critical\n"
               "2,2,3,2,Low\n")
    return Response(content, mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=iot_dataset_template.csv"})


@app.route("/analysis", methods=["GET", "POST"])
def sensitivity_page():
    values = {k: 5.0 for k in ("vulnerability", "exposure", "impact", "threat")}
    step = 1.0
    report = None
    if request.method == "POST":
        try:
            values = {k: float(request.form.get(k, "")) for k in values}
            step = float(request.form.get("step", "1"))
            result = sensitivity_analysis(values, step)
            report = result
            report["baseline_mamdani"] = assess_risk(**values)
            report["baseline_sugeno"] = sugeno_assess(**values)
        except (ValueError, TypeError) as exc:
            flash(f"Sensitivity analysis failed: {exc}", "error")
    return render_template("analysis.html", values=values, step=step, report=report)


@app.route("/cve", methods=["GET", "POST"])
def cve_catalog():
    if request.method == "POST":
        upload = request.files.get("dataset")
        if not upload or not upload.filename.lower().endswith(".csv"):
            flash("Upload a CVE CSV file.", "error")
            return redirect(url_for("cve_catalog"))
        try:
            stream = io.StringIO(upload.stream.read().decode("utf-8-sig"))
            reader = csv.DictReader(stream)
            fields = {x.strip().lower() for x in (reader.fieldnames or [])}
            if not {"cve_id", "cvss_score"}.issubset(fields):
                raise ValueError("CSV requires cve_id and cvss_score columns; description and published are optional.")
            inserted = updated = 0
            with db() as con:
                for row_num, row in enumerate(reader, start=2):
                    normalized = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
                    cve_id = normalized.get("cve_id", "").upper()
                    if not re.fullmatch(r"CVE-\\d{4}-\\d{4,}", cve_id):
                        raise ValueError(f"Invalid CVE identifier at row {row_num}; expected CVE-YYYY-NNNN.")
                    cvss = float(normalized.get("cvss_score", ""))
                    if not 0 <= cvss <= 10:
                        raise ValueError(f"CVSS score must be 0–10 at row {row_num}.")
                    exists = con.execute("SELECT 1 FROM cve_catalog WHERE cve_id=?", (cve_id,)).fetchone()
                    con.execute("""INSERT INTO cve_catalog(cve_id,cvss,description,published,imported_at)
                        VALUES(?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET
                        cvss=excluded.cvss, description=excluded.description,
                        published=excluded.published, imported_at=excluded.imported_at""",
                        (cve_id, cvss, normalized.get("description","")[:2000],
                         normalized.get("published","")[:30], datetime.now().strftime("%Y-%m-%d %H:%M")))
                    if exists: updated += 1
                    else: inserted += 1
                    if inserted + updated > 10000:
                        raise ValueError("Import limit is 10,000 records.")
            flash(f"CVE import complete: {inserted} new, {updated} updated.", "success")
            return redirect(url_for("cve_catalog"))
        except (ValueError, UnicodeDecodeError, TypeError) as exc:
            flash(f"CVE import failed: {exc}", "error")
    with db() as con:
        records = con.execute("SELECT * FROM cve_catalog ORDER BY imported_at DESC, cve_id LIMIT 300").fetchall()
        total = con.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0]
    return render_template("cve.html", records=records, total=total)


@app.route("/cve/template")
def cve_template():
    content = "cve_id,cvss_score,description,published\nCVE-2024-0000,7.5,Example record for format only,2024-01-01\n"
    return Response(content, mimetype="text/csv",
                    headers={"Content-Disposition":"attachment; filename=cve_import_template.csv"})

@app.route("/api/assess", methods=["POST"])
def api_assess():
    payload = request.get_json(silent=True) or {}
    try:
        vals = {k: float(payload[k]) for k in ("vulnerability","exposure","impact","threat")}
        if any(v < 0 or v > 10 for v in vals.values()):
            raise ValueError("Inputs must be between 0 and 10.")
        return jsonify(assess_risk(**vals))
    except (KeyError, ValueError, TypeError) as exc:
        return jsonify({"error": str(exc)}), 400

@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404

init_db()
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
