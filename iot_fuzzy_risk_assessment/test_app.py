import os
import tempfile
import unittest

try:
    import app as webapp
except ModuleNotFoundError as error:
    if error.name == "flask":
        webapp = None
    else:
        raise


@unittest.skipIf(webapp is None, "Install requirements.txt to run Flask integration tests")
class FlaskApplicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.original_db = webapp.DB_PATH
        webapp.DB_PATH = os.path.join(self.tmp.name, "test.sqlite3")
        webapp.init_db()
        webapp.app.config.update(TESTING=True)
        self.client = webapp.app.test_client()

    def tearDown(self):
        webapp.DB_PATH = self.original_db
        self.tmp.cleanup()

    def test_main_pages_load(self):
        for path in ("/", "/assets", "/assess", "/history", "/model",
                     "/evaluation", "/analysis", "/cve"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)

    def test_api_accepts_valid_assessment(self):
        response = self.client.post("/api/assess", json={
            "vulnerability": 8, "exposure": 7, "impact": 9, "threat": 8
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("severity", response.get_json())

    def test_api_rejects_non_finite_and_out_of_range_values(self):
        for value in (float("nan"), float("inf"), 11):
            response = self.client.post("/api/assess", json={
                "vulnerability": value, "exposure": 2, "impact": 2, "threat": 2
            })
            self.assertEqual(response.status_code, 400)

    def test_api_rejects_missing_fields(self):
        response = self.client.post("/api/assess", json={"impact": 3})
        self.assertEqual(response.status_code, 400)

    def test_cve_import_requires_cve_identifier_format(self):
        import io
        response = self.client.post("/cve", data={
            "dataset": (io.BytesIO(b"cve_id,cvss_score\\nCVE-2024-1,7.5\\n"), "records.csv")
        }, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        with webapp.db() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM cve_catalog").fetchone()[0], 0)

    def test_csv_export_neutralizes_formula_text(self):
        with webapp.db() as con:
            con.execute("""INSERT INTO assessments
                (asset_name,vulnerability,exposure,impact,threat,score,severity,rationale,recommendations,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                ("=1+1", 1, 2, 3, 4, 25, "Low", "\\t=2+2", "[]", "2026-01-01 00:00"))
        response = self.client.get("/export.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"'=1+1", response.data)
        self.assertIn(b"'\\t=2+2", response.data)


if __name__ == "__main__":
    unittest.main()
