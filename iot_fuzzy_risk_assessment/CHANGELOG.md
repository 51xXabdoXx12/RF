# Changelog

## Follow-up fixes — 2026-12-17

- Enforced the documented `CVE-YYYY-NNNN` identifier format during catalogue imports.
- Added spreadsheet formula neutralization to text cells in assessment CSV exports.
- Added Flask integration tests for invalid CVE identifiers and formula-like CSV values; all 15 tests pass.

## Review and maintenance update — 2026-12-16

- Added finite-number validation so `NaN` and positive/negative infinity cannot enter fuzzy calculations or CSV/API inputs.
- Enabled SQLite foreign-key enforcement on each connection and added a connection timeout.
- Added a 5 MB upload limit and a user-facing oversized-upload response.
- Tightened CVE identifier validation to the `CVE-YYYY-NNNN` pattern.
- Added spreadsheet-formula protection for exported text fields.
- Replaced the hard-coded fallback Flask secret with a per-run generated secret when `SECRET_KEY` is not supplied.
- Updated the Windows launcher to use the Python Launcher when available and added clearer setup failure handling.
- Added extra fuzzy-engine tests and Flask integration tests.
- Expanded the README and created a separate developer guide PDF.

## Validation performed

- Python syntax compilation: passed.
- Unit test discovery: 9 tests passed; 4 Flask integration tests were skipped in the build environment because Flask was not installed there. They run after `pip install -r requirements.txt`.
- The Flask web interface was not launched in this build environment, so the integration tests still need to be run on the target Windows machine after dependency installation.
