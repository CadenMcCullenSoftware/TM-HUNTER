import sys
import unittest
from unittest.mock import patch
import tm_platform_policy as policy

class PlatformPolicyTests(unittest.TestCase):
    def test_lookup_returns_native_platform(self):
        self.assertEqual(policy.platform_identifier(), sys.platform)

    def test_linux_eligible(self):
        with patch.object(policy, "platform_identifier", return_value="linux"):
            policy.require_linux_mutation()
            capabilities = policy.mutation_capabilities()
        self.assertEqual(capabilities["platform"], "linux")
        self.assertTrue(capabilities["mutation_platform_eligible"])

    def test_non_linux_mutations_denied(self):
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with patch.object(policy, "platform_identifier", return_value=name):
                    with self.assertRaises(policy.MutationUnavailable):
                        policy.require_linux_mutation()

    def test_non_linux_capabilities_report_denial(self):
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with patch.object(policy, "platform_identifier", return_value=name):
                    capabilities = policy.mutation_capabilities()
                self.assertEqual(capabilities["platform"], name)
                self.assertFalse(capabilities["mutation_platform_eligible"])
                self.assertIn("Linux-first", capabilities["reason"])

    def test_read_only_scan_remains_eligible(self):
        for name in ("linux", "win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with patch.object(policy, "platform_identifier", return_value=name):
                    self.assertTrue(policy.mutation_capabilities()["read_only_scan"])

    def test_gate_does_not_claim_hardened_backend(self):
        for name in ("linux", "win32", "darwin"):
            with self.subTest(platform=name):
                with patch.object(policy, "platform_identifier", return_value=name):
                    self.assertFalse(policy.mutation_capabilities()["hardened_backend_verified"])

    def test_mock_does_not_change_shared_sys_platform(self):
        native = sys.platform
        with patch.object(policy, "platform_identifier", return_value="simulated-platform"):
            self.assertEqual(policy.platform_identifier(), "simulated-platform")
            self.assertEqual(sys.platform, native)
        self.assertEqual(policy.platform_identifier(), native)

    def test_lookup_is_evaluated_for_each_call(self):
        with patch.object(policy, "platform_identifier", side_effect=["linux", "win32"]) as lookup:
            policy.require_linux_mutation()
            with self.assertRaises(policy.MutationUnavailable):
                policy.require_linux_mutation()
        self.assertEqual(lookup.call_count, 2)

if __name__ == "__main__":
    unittest.main()
