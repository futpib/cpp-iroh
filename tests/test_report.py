"""A report must account for every stage, transfer and client/server pair."""

import json
from pathlib import Path
import tempfile
import unittest

import report


class ReportTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        for stage in report.STAGES:
            (self.folder / f"{stage}.log").write_text("test log\n")
        self.save("run", dict(started="test", revision="cpp", rust="checkout", release="1.7.0",
                              rustc="rustc", ftlc="ftlc", clang="clang",
                              passed=dict.fromkeys(report.STAGES, 1)))
        self.save("recovery", {name: dict(cutoffs_kib=sizes, seconds=[1.5] * len(sizes))
                               for name, (_, sizes) in report.CASES.items()})
        for stage, mib, rounds in [("ipv4", 16, 7), ("ipv6", 16, 7),
                                   ("sustained", 64, 50), ("impaired", 4, 3)]:
            rows = [dict(client=a, server=b, mib_s=20, echo_us=20000, drops=5)
                    for a, b in report.PAIRS]
            self.save(stage, dict(address="::1" if stage == "ipv6" else "127.0.0.1",
                                  mib=mib, rounds=rounds, seeds=report.SEEDS, rows=rows))

    def save(self, name, data):
        (self.folder / f"{name}.json").write_text(json.dumps(data))

    def reject(self):
        with self.assertRaises(ValueError):
            report.generate(self.folder)
        self.assertFalse((self.folder / "report.md").exists())

    def test_complete(self):
        text = report.generate(self.folder).read_text()
        self.assertEqual(text.count("50/50"), 1)
        self.assertEqual(text.count("25/25"), 2)
        self.assertIn("Rust | Rust | 20.0", text)
        for stage in report.STAGES:
            self.assertIn(f"({stage}.log)", text)

    def test_missing_stage(self):
        run = report.read(self.folder, "run")
        del run["passed"]["tsan"]
        self.save("run", run)
        self.reject()

    def test_missing_log(self):
        (self.folder / "installed.log").unlink()
        self.reject()

    def test_existing_installation_is_additional(self):
        run = report.read(self.folder, "run")
        run["prefix"] = "/example"
        self.save("run", run)
        self.reject()
        run["passed"]["existing"] = 1
        self.save("run", run)
        (self.folder / "existing.log").write_text("test log\n")
        text = report.generate(self.folder).read_text()
        self.assertIn("(existing.log)", text)
        self.assertIn("(installed.log)", text)

    def test_failed_or_missing_transfer(self):
        data = report.read(self.folder, "recovery")
        times = data["asan"]["seconds"]
        times[-1] = None
        self.save("recovery", data)
        self.reject()
        times.pop()
        self.save("recovery", data)
        self.reject()

    def test_wrong_cutoff(self):
        data = report.read(self.folder, "recovery")
        data["no-keepalive"]["cutoffs_kib"][0] = 256
        self.save("recovery", data)
        self.reject()

    def test_wrong_workload_or_incomplete_results(self):
        for stage, field, value in [("ipv6", "address", "127.0.0.1"), ("ipv4", "rounds", 1),
                                    ("sustained", "rows", []), ("impaired", "seeds", [123])]:
            with self.subTest(stage=stage):
                original = report.read(self.folder, stage)
                self.save(stage, {**original, field: value})
                self.reject()
                self.save(stage, original)

    def test_no_packet_loss(self):
        data = report.read(self.folder, "impaired")
        data["rows"][0]["drops"] = 0
        self.save("impaired", data)
        self.reject()


if __name__ == "__main__":
    unittest.main()
