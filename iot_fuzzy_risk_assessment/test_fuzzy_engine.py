import unittest
from fuzzy_engine import assess_risk, input_membership
from evaluation import classification_metrics, weighted_baseline

class FuzzyEngineTests(unittest.TestCase):
    def test_output_range(self):
        for vals in [(0,0,0,0),(10,10,10,10),(2,5,7,3),(8,2,9,6)]:
            result = assess_risk(*vals)
            self.assertGreaterEqual(result["score"], 0)
            self.assertLessEqual(result["score"], 100)
            self.assertIn(result["severity"], ["Low","Moderate","High","Critical"])
    def test_high_risk_exceeds_low_risk(self):
        low = assess_risk(0,0,0,0)["score"]
        high = assess_risk(10,10,10,10)["score"]
        self.assertGreater(high, low)
    def test_memberships(self):
        m = input_membership(5)
        self.assertAlmostEqual(m["medium"], 1.0)
    def test_classification_metrics(self):
        result = classification_metrics(["Low", "High"], ["Low", "Moderate"])
        self.assertEqual(result["sample_count"], 2)
        self.assertEqual(result["accuracy"], 0.5)
        self.assertEqual(result["matrix"]["High"]["Moderate"], 1)
    def test_weighted_baseline(self):
        score, label = weighted_baseline(10, 10, 10, 10)
        self.assertEqual(label, "Critical")
        self.assertEqual(score, 100.0)
    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            assess_risk(11, 2, 2, 2)

if __name__ == "__main__":
    unittest.main()


class ResearchExtensionTests(unittest.TestCase):
    def test_sugeno_output_is_bounded(self):
        from evaluation import sugeno_assess
        result = sugeno_assess(5, 5, 5, 5)
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)
        self.assertIn(result["severity"], ["Low", "Moderate", "High", "Critical"])

    def test_sensitivity_has_four_factors_and_expected_points(self):
        from evaluation import sensitivity_analysis
        result = sensitivity_analysis(
            {"vulnerability": 5, "exposure": 4, "impact": 6, "threat": 3}, 1
        )
        self.assertEqual(len(result["factors"]), 4)
        self.assertEqual(len(result["factors"][0]["series"]), 11)
        self.assertEqual(result["factors"][0]["series"][0]["input"], 0)
        self.assertEqual(result["factors"][0]["series"][-1]["input"], 10)

    def test_sensitivity_rejects_bad_step(self):
        from evaluation import sensitivity_analysis
        with self.assertRaises(ValueError):
            sensitivity_analysis(step=3)
