# SPDX-License-Identifier: Apache-2.0
"""Exercise the production speed driver with fixed numbers and local Git repos."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
KYBER = "kyber_upstream_avx2"


class BenchmarkDriverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ("bench_compare_all_stats.sh", "bench_pair_order.sh",
                     "paired_benchmark_stats.py", "verify_world_fastest.sh"):
            shutil.copy(SCRIPTS / name, scripts)
        (scripts / "benchmark_suites.sh").write_text(
            f"BENCHMARK_LABELS=({KYBER})\nDEFAULT_BENCH_SUITES={KYBER}\n")

        def executable(path, body):
            path.write_text("#!/bin/bash\nset -euo pipefail\n" + body)
            path.chmod(0o755)

        executable(scripts / "bench_compare_kyber_upstream.sh", """
source scripts/bench_pair_order.sh
echo "build${UPSTREAM_CFLAGS:+-fair}" >> trace
RUNNER=()
bench_pair_capture "$LOCAL_BENCH_BIN" ./other "$1" "$BENCH_PAIR_DIR"
""")
        for side, metric, value in (("local", "mlkem_${op}_core", "10000"),
                                    ("other", "kyber_avx2_${op}", "$OTHER_NS")):
            executable(self.root / side, f"""
echo {side} >> trace
for op in keygen encaps decaps roundtrip; do
    echo "{metric}_ns_per_op={value}"
done
[[ "${{FAIL_SIDE:-}}" != {side} ]]
""")

    def invoke(self, *args, **options):
        env = dict(PATH=os.environ["PATH"], HOME=str(self.root), LC_ALL="C",
                   GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="file",
                   SKIP_LOCAL_BUILD="1", LOCAL_BENCH_BIN="./local", MAX_RETRIES="0",
                   BOOTSTRAP_SAMPLES="8", OTHER_NS="10001", WARMUP_RUNS="0")
        return subprocess.run(args, cwd=self.root, env={**env, **options},
                              capture_output=True, text=True, timeout=15)

    def test_build_once_and_alternate_each_phase(self):
        measured = ["local", "other", "other", "local", "local", "other"]
        for warmups in (0, 3):
            with self.subTest(warmups=warmups):
                trace = self.root / "trace"
                trace.write_text("")
                result = self.invoke("scripts/bench_compare_all_stats.sh", "1", "3",
                                     BENCH_SUITES=f"{KYBER},{KYBER}_fair",
                                     WARMUP_RUNS=str(warmups))
                self.assertEqual(result.returncode, 0, result.stderr)
                pairs = measured[:2 * warmups] + measured
                self.assertEqual(trace.read_text().splitlines(),
                                 ["build"] + pairs + ["build-fair"] + pairs)
                self.assertEqual(result.stdout.count("roundtrip_wins=3/3"), 2)

    def test_openssl_key_policy_is_selected_by_label(self):
        scripts = self.root / "scripts"
        driver = scripts / "bench_compare_openssl_mlkem.sh"
        driver.write_text((scripts / "bench_compare_kyber_upstream.sh").read_text()
                          .replace('echo "build${UPSTREAM_CFLAGS:+-fair}"',
                                   'echo "${2:-evp}"'))
        driver.chmod(0o755)
        other = self.root / "other"
        other.write_text(other.read_text().replace("kyber_avx2_", "openssl_mlkem768_"))
        result = self.invoke("scripts/bench_compare_all_stats.sh", "1", "1",
                             BENCH_SUITES="openssl_mlkem,openssl_mlkem_wire")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "trace").read_text().splitlines(),
                         ["evp", "local", "other", "wire", "local", "other"])

    def test_failure_after_printing_valid_metrics(self):
        for side in ("local", "other"):
            with self.subTest(side=side):
                result = self.invoke("scripts/bench_compare_all_stats.sh", "1", "2",
                                     FAIL_SIDE=side)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("local_speedup_unrounded=", result.stdout)

    def test_rejects_invalid_samples(self):
        for value in ("nan", "0"):
            with self.subTest(value=value):
                result = self.invoke("scripts/bench_compare_all_stats.sh", "1", "1",
                                     OTHER_NS=value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("expected a positive finite value", result.stderr)

    def test_threshold_uses_unrounded_ratio(self):
        # All three ratios would be displayed as 1.000x to three decimals.
        for other, threshold, status in ((9999, "1", 1), (10000, "1", 0),
                                         (10001, "1.00005", 0)):
            with self.subTest(other=other):
                result = self.invoke("scripts/verify_world_fastest.sh", "1", "1",
                                     OTHER_NS=str(other), MIN_SPEEDUP=threshold)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertIn("verify_world_fastest=" + ("FAIL" if status else "PASS"), result.stdout)

    def test_successful_pull_from_stale_mirror(self):
        def git(*args):
            result = self.invoke("git", *args)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

        def commit():
            git("-C", "upstream", "-c", "user.name=Fixture", "-c",
                "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "test")

        git("init", "upstream")
        commit()
        git("clone", "upstream", "mirror")
        git("clone", "mirror", "cached")
        refresh = 'source "$1"; bench_refresh_checkout cached "file://$PWD/upstream" "$2" fresh'
        cmd = ("bash", "-euo", "pipefail", "-c", refresh, "_", SCRIPTS / "bench_checkout.sh")
        current = self.invoke(*cmd, "0")
        self.assertEqual(current.returncode, 0, current.stderr)
        self.assertEqual(current.stdout.strip(), "cached")
        (self.root / "cached" / "child").mkdir()
        nested = refresh.replace("checkout cached ", "checkout cached/child ")
        rejected = self.invoke("bash", "-euo", "pipefail", "-c", nested, "_",
                               SCRIPTS / "bench_checkout.sh", "0")
        self.assertNotEqual(rejected.returncode, 0)

        commit()
        rejected = self.invoke(*cmd, "0")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("Cannot verify current checkout", rejected.stderr)
        fallback = self.invoke(*cmd, "1")
        self.assertEqual(fallback.returncode, 0, fallback.stderr)
        self.assertEqual(fallback.stdout.strip(), "fresh")
        self.assertEqual(git("-C", "fresh", "rev-parse", "HEAD"),
                         git("-C", "upstream", "rev-parse", "HEAD"))


if __name__ == "__main__":
    unittest.main()
