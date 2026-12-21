import tempfile
import unittest
from pathlib import Path

from render_host_preflight import apt_plan, inspect, memory

POLICY = "ffmpeg:\n  Installed: (none)\n  Candidate: 7:4.4.2-0ubuntu0.22.04.1\n"
SIM = """Inst libfoo (1.2-1 Ubuntu:22.04/jammy [amd64])
Inst ffmpeg (7:4.4.2-0ubuntu0.22.04.1 Ubuntu:22.04/jammy-security [amd64])
0 upgraded, 2 newly installed, 0 to remove and 3 not upgraded.
"""
METRICS = "MemTotal: 978944 kB\nMemAvailable: 436224 kB\nSwapTotal: 2096128 kB\nSwapFree: 1869824 kB\n"

class RenderHostPreflightTest(unittest.TestCase):
    def run_plan(self, sim, policy=POLICY):
        calls = []
        def mock(*args):
            calls.append(args)
            return policy if args[0].endswith("apt-cache") else sim
        return apt_plan(mock), calls

    def test_exact_simulation(self):
        result, calls = self.run_plan(SIM)
        self.assertEqual(result["new_packages"]["libfoo"], "1.2-1")
        self.assertEqual(calls[1][1:4], ("-s","--no-install-recommends","install"))
        self.assertEqual(calls[1][-1], "ffmpeg="+result["candidate"])
        self.assertTrue(result["requires_review"])

    def test_reject_upgrade_and_removal_and_count(self):
        for bad in (SIM.replace("Inst libfoo (", "Inst libfoo [1.0] ("),
                    "Remv libfoo [1.0]\n"+SIM, SIM.replace("2 newly", "3 newly"),
                    SIM.replace("0 upgraded", "1 upgraded"), SIM.replace("Inst ffmpeg", "Inst fake")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.run_plan(bad)

    def test_reject_missing_candidate(self):
        with self.assertRaises(ValueError):
            self.run_plan(SIM, POLICY.replace("7:4.4.2-0ubuntu0.22.04.1","(none)"))

    def test_oracle_observed_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            metric=Path(tmp)/"meminfo"
            metric.write_text(METRICS)
            result=inspect(metric, Path(tmp), find=lambda *a,**kw:None,
                           run=lambda *a:POLICY if a[0].endswith("apt-cache") else SIM)
            self.assertEqual(result["host_available_mib"],426)
            self.assertEqual(result["swap_free_mib"],1826)
            self.assertFalse(result["full_atelier_host_floor_met"])
            self.assertFalse(result["worker_admitted"])
            self.assertFalse(result["audio_visual_qualified"])
            self.assertFalse(result["ffmpeg_present"])
            self.assertTrue(result["ffmpeg_apt_plan"]["requires_review"])

    def test_corrupt_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            metric=Path(tmp)/"meminfo";metric.write_text(METRICS+"MemAvailable: 9000000 kB\n")
            with self.assertRaises(ValueError):
                memory(metric)

if __name__=="__main__":
    unittest.main()
