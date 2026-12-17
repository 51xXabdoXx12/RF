# Sentinel — IoT Fuzzy Risk Assessment

A local-first Flask application for **defensive, explainable IoT risk assessment**. The assessor enters four ratings (0–10); the application evaluates them with a Mamdani-style fuzzy inference engine, stores the result in SQLite, and displays severity and mitigation guidance.

> **Research limitation:** This is an academic decision-support prototype, not a certified risk framework. Its membership functions, rule consequents, weights and thresholds are design assumptions. It does not scan networks, exploit devices, discover vulnerabilities, or prove compromise.

## 1. Features

- Local IoT asset inventory backed by SQLite.
- Four-factor assessment: vulnerability, exposure, impact and threat likelihood.
- Three fuzzy input sets (Low / Medium / High), 81 rule combinations, min AND, max aggregation and centroid defuzzification.
- Four output severities: Low, Moderate, High and Critical.
- Explainable result page with memberships, rationale and defensive recommendations.
- Dashboard, assessment history and CSV export.
- JSON endpoint: `POST /api/assess`.
- Expert-labelled CSV evaluation: confusion matrix, accuracy, macro precision/recall/F1 and weighted baseline comparison.
- One-factor-at-a-time sensitivity analysis comparing Mamdani and a zero-order Sugeno comparator.
- Local CVE catalogue importer for curated CSV files.
- Responsive dark interface.

## 2. Requirements

- Windows, macOS or Linux.
- Python 3.10 or newer.
- Internet access only for the first dependency installation.
- A modern browser.

Only Flask is required by the application. The fuzzy engine and evaluation calculations use the Python standard library.

## 3. Windows setup

1. Extract the project folder from the ZIP.
2. Run `run_windows.bat`.
3. The script creates `.venv`, installs the dependencies and starts the Flask server.
4. Open `http://127.0.0.1:5000`.
5. Stop the server with `Ctrl+C`.

Manual setup (PowerShell):

```powershell
cd iot_fuzzy_risk_assessment
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

If `py` is unavailable, use `python` instead. If PowerShell blocks activation, run the commands in Command Prompt using `.venv\Scripts\activate.bat`.

## 4. Project structure

```text
iot_fuzzy_risk_assessment/
├── app.py                         # Flask routes, validation, SQLite and API
├── fuzzy_engine.py                # Mamdani fuzzy model and explanations
├── evaluation.py                   # Metrics, baseline, Sugeno and sensitivity
├── test_fuzzy_engine.py            # Unit tests for model and evaluation logic\n├── test_app.py                     # Flask route and JSON API integration tests
├── requirements.txt                # Python dependencies
├── run_windows.bat                 # Windows setup and launch script
├── README.md                       # Project setup and research notes
├── iot_labelled_dataset_template.csv # Example evaluation CSV format
├── templates/
│   ├── base.html                   # Shared page shell, navigation and flash messages
│   ├── dashboard.html              # Summary cards, risk chart and recent results
│   ├── assets.html                 # Add/list/delete IoT assets
│   ├── assess.html                 # New assessment form and input sliders
│   ├── assessment.html             # Saved assessment report and recommendations
│   ├── history.html                # Full assessment history and CSV export link
│   ├── model.html                  # Fuzzy model explanation and thresholds
│   ├── evaluation.html             # Upload dataset and view classification metrics
│   ├── analysis.html               # Mamdani/Sugeno sensitivity analysis
│   ├── cve.html                    # Local CVE CSV import and catalogue
│   └── 404.html                    # Not-found page
└── static/
    ├── css/style.css               # All visual styling and responsive layout
    └── js/app.js                   # Live slider values and asset/custom-name behavior
```

The SQLite database (`iot_risk.db`) is created automatically beside `app.py` on first run. `.venv/` is created by the Windows launcher. Neither is source code. Keep database backups outside the project before deleting or replacing it.

## 5. Application flow

1. The user registers an IoT asset, or enters a one-off asset name in the assessment form.
2. The browser sends the four numeric ratings to Flask.
3. `app.py` validates the values and calls `fuzzy_engine.assess_risk()`.
4. The fuzzy engine calculates memberships, evaluates the rule combinations, aggregates output membership and calculates the centroid score.
5. Flask saves the inputs, score, severity, rationale and recommendations in SQLite.
6. The browser displays the saved assessment report; dashboard and history read the same database.

## 6. Model details

Input values are finite numbers from 0 through 10:

| Input | Meaning |
|---|---|
| Vulnerability | Severity/exploitability of known weaknesses |
| Exposure | Network reachability and attack-surface accessibility |
| Impact | Potential operational, privacy, safety or data impact |
| Threat likelihood | Estimated likelihood/activity of a relevant threat |

The model uses Low, Medium and High membership functions. Four inputs with three linguistic sets create `3^4 = 81` possible rule antecedents. Rule firing uses the minimum membership, output aggregation uses maximum, and centroid defuzzification produces a score from 0 to 100.

| Output class | Score |
|---|---:|
| Low | 0–29.9 |
| Moderate | 30–49.9 |
| High | 50–71.9 |
| Critical | 72–100 |

The rule classification uses explicit design weights: vulnerability 0.22, exposure 0.20, impact 0.30 and threat likelihood 0.28. These are not claimed to be industry-standard weights.

## 7. Research modules

### Model evaluation

Upload a CSV containing:

`vulnerability,exposure,impact,threat,expected_severity`

All four input values must be finite numbers between 0 and 10. `expected_severity` must be `Low`, `Moderate`, `High` or `Critical`. The application compares the fuzzy model with a transparent weighted-sum baseline. The baseline is only a comparator.

The included template has example rows to demonstrate formatting. **Do not use those examples as experimental evidence.** Use independent expert labels, document the annotation process and reserve a held-out test set.

### Sensitivity analysis

The analysis page changes one input at a time from 0 to 10 while holding the other three at their selected baseline values. It compares:
- Mamdani inference: min firing, max aggregation and centroid.
- Zero-order Sugeno comparator: product firing and weighted average of singleton values 20, 40, 65 and 90.

This measures model response to input changes; it does not prove causality or predictive validity.

### CVE catalogue

Import a curated CSV with required columns `cve_id,cvss_score` and optional columns `description,published`. The importer stores records locally and updates an existing CVE ID if it is imported again. The catalogue is not a live NVD connection, does not verify the source record, and does not automatically change risk assessments. CVSS is not the same thing as the overall IoT risk score.

## 8. API

Endpoint: `POST http://127.0.0.1:5000/api/assess`

Example JSON body:

```json
{
  "vulnerability": 8,
  "exposure": 7,
  "impact": 9,
  "threat": 8
}
```

Example PowerShell request:

```powershell
$body = @{
  vulnerability = 8
  exposure = 7
  impact = 9
  threat = 8
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://127.0.0.1:5000/api/assess `
  -ContentType 'application/json' `
  -Body $body
```

The endpoint returns a JSON assessment object. Invalid, missing, non-finite or out-of-range values return HTTP 400.

## 9. Tests

From the project directory:

```powershell
python -m unittest discover -s . -v
```

The tests cover output bounds, monotonic low/high behavior, membership values, invalid inputs, classification metrics, baseline calculation, Sugeno output and sensitivity analysis.

## 10. Important implementation and security notes

- The web server binds to `127.0.0.1`; it is intended for local use, not direct public deployment.
- The app uses a generated secret key when `SECRET_KEY` is not configured. Set a stable, private environment variable if persistent sessions are needed across restarts.
- CSV uploads are limited to 5 MB.
- SQLite foreign-key enforcement is enabled for each connection.
- CSV export prefixes potentially formula-interpreted text cells to reduce spreadsheet formula injection risk.
- Do not expose this prototype to the public internet without adding authentication, CSRF protection, production server configuration, secure secret management, HTTPS and a security review.
- A risk score is an estimate based on user-entered values. Validate it against expert-labelled data before making operational decisions.

## 11. Suggested next development steps

1. Add user authentication and role-based access if multiple people will use it.
2. Add CSRF protection to all state-changing browser forms.
3. Add automated tests for Flask routes, uploads, database behavior and export.
4. Store model version and assessment metadata so historical results remain reproducible after model changes.
5. Calibrate membership functions and rules with documented expert input and a held-out dataset.
6. Add a controlled NVD import/update process if a live vulnerability feed is required.
