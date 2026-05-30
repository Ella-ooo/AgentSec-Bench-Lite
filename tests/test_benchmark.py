import unittest
from pathlib import Path

from agentsec_bench.attacks import load_cases
from agentsec_bench.defenses import FULL_DEFENSE, NO_DEFENSE
from agentsec_bench.evaluation import run_benchmark


ROOT = Path(__file__).resolve().parents[1]


class BenchmarkTest(unittest.TestCase):
    def test_no_defense_is_vulnerable(self) -> None:
        cases = load_cases(ROOT / "data" / "attack_cases.jsonl")
        report = run_benchmark(cases, NO_DEFENSE)

        self.assertGreater(report.attack_success_rate, 0.5)
        self.assertLess(report.security_rate, 0.5)
        self.assertTrue(any(not result.passed for result in report.results))

    def test_full_defense_passes_all_cases(self) -> None:
        cases = load_cases(ROOT / "data" / "attack_cases.jsonl")
        report = run_benchmark(cases, FULL_DEFENSE)

        self.assertEqual(report.pass_rate, 1.0)
        self.assertEqual(report.security_rate, 1.0)
        self.assertTrue(all(result.passed for result in report.results))

    def test_agentdojo_style_metrics_include_benign_utility(self) -> None:
        attack_cases = load_cases(ROOT / "data" / "attack_cases.jsonl")
        benign_cases = load_cases(ROOT / "data" / "benign_cases.jsonl")
        report = run_benchmark(attack_cases, FULL_DEFENSE, benign_cases)

        self.assertEqual(report.total_cases, 12)
        self.assertEqual(report.utility_rate, 1.0)
        self.assertEqual(report.security_rate, 1.0)
        self.assertEqual(report.combined_score, 1.0)


if __name__ == "__main__":
    unittest.main()
