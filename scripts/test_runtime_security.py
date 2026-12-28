"""Check the actual Compose installation from the CI runner, without reading keys."""

import stat
import subprocess
import unittest


class RuntimeSecurity(unittest.TestCase):
    def test_installation_and_private_state(self):
        expected = {
            "/usr/local/bin": (0, stat.S_IFDIR | 0o755),
            "/var/lib/lps": (10001, stat.S_IFDIR | 0o700),
        }
        for name in ("lps", "lpsd", "lps-demo", "lps-tool", "lps-entrypoint"):
            expected[f"/usr/local/bin/{name}"] = (0, stat.S_IFREG | 0o755)
        for name in (
            "daemon.lock", "bootstrap.key", "supervisor.key", "capability.key",
            "audit.key", "audit.jsonl", "audit.head",
        ):
            expected[f"/var/lib/lps/{name}"] = (10001, stat.S_IFREG | 0o600)
        for name in ("agent.sock", "supervisor.sock"):
            expected[f"/var/lib/lps/{name}"] = (10001, stat.S_IFSOCK | 0o600)

        # stat without -L exposes symlinks. %f includes both file type and mode.
        result = subprocess.run(
            ["docker", "compose", "exec", "-T", "--user", "10001:10001",
             "lpsd", "/usr/bin/stat", "-c", "%n %u %f", "--", *expected],
            check=True, capture_output=True, text=True, timeout=30,
        )
        actual = {}
        for line in result.stdout.splitlines():
            path, uid, mode = line.split()
            actual[path] = (int(uid), int(mode, 16))
        self.assertEqual(actual, expected)

    def test_demo_rejects_conflicting_paths(self):
        for setting, message in [
            ("LPS_BIN=/bin/false", "requires /usr/local/bin/lps"),
            ("LPS_STATE_DIR=/tmp", "requires the state volume"),
        ]:
            with self.subTest(setting=setting):
                result = subprocess.run(
                    ["docker", "compose", "exec", "-T", "--user", "10001:10001",
                     "-e", setting, "lpsd", "/usr/local/bin/lps-demo", "levels"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
