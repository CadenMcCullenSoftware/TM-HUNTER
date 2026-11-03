import tempfile
import sys
import subprocess
import contextlib
import io
from unittest.mock import patch
import tm_hunter as app
from tm_platform_policy import MutationUnavailable
import unittest
from pathlib import Path
from tm_hunter import Vault, digest, scan, indicators

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.file = self.root/'sample.bin'
        self.file.write_bytes(b'harmless test fixture')
        self.hash = digest(self.file)
        self.vault = Vault(self.root/'vault')
    def test_match(self):
        self.assertEqual(len(scan(self.root, {self.hash}, self.vault.root)['matches']), 1)
    def test_no_match(self):
        self.assertEqual(scan(self.root, {'0'*64}, self.vault.root)['matches'], [])
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_roundtrip(self):
        record = self.vault.quarantine(self.file, self.hash)
        self.assertFalse(self.file.exists())
        self.vault.restore(record['id'])
        self.assertEqual(digest(self.file), self.hash)
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_wrong_hash(self):
        with self.assertRaisesRegex(ValueError, 'Hash mismatch'):
            self.vault.quarantine(self.file, '0'*64)
        self.assertTrue(self.file.exists())
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_no_overwrite(self):
        record = self.vault.quarantine(self.file, self.hash)
        self.file.write_bytes(b'new content')
        with self.assertRaises(FileExistsError):
            self.vault.restore(record['id'])
        self.assertEqual(self.file.read_bytes(), b'new content')
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_tampered_payload(self):
        record = self.vault.quarantine(self.file, self.hash)
        (self.vault.root/record['id']/'payload.bin').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'Vault hash verification failed'):
            self.vault.restore(record['id'])
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_bad_id(self):
        with self.assertRaisesRegex(ValueError, 'Invalid entry ID'):
            self.vault.restore('../../etc')
    def test_invalid_ioc(self):
        path = self.root/'iocs.json'
        path.write_text('{"sha256":["bad"]}')
        with self.assertRaises(ValueError):
            indicators(path)
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_vault_excluded(self):
        self.vault.quarantine(self.file, self.hash)
        self.assertEqual(scan(self.root, {self.hash}, self.vault.root)['matches'], [])
    @unittest.skipUnless(sys.platform == "linux", "Mutation behavior requires Linux")
    def test_symlink(self):
        link = self.root/'link'
        try:
            link.symlink_to(self.file)
        except OSError:
            self.skipTest('symlinks unavailable')
        with self.assertRaisesRegex(ValueError, 'non-symlink'):
            self.vault.quarantine(link, self.hash)


class MutationPolicyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.vault_path = self.root / "vault"
        self.file = self.root / "sample.bin"
        self.file.write_bytes(b"harmless policy fixture")
        self.hash = digest(self.file)

    def test_constructor_and_listing_do_not_create_vault(self):
        vault = Vault(self.vault_path)
        self.assertFalse(self.vault_path.exists())
        self.assertEqual(vault.entries(), [])
        self.assertFalse(self.vault_path.exists())

    def assert_denied(self, platform, operation):
        vault = Vault(self.vault_path)
        original = self.file.read_bytes()
        with patch("tm_platform_policy.platform_identifier", return_value=platform):
            with self.assertRaises(MutationUnavailable):
                if operation == "quarantine":
                    vault.quarantine(self.file, self.hash)
                elif operation == "restore":
                    vault.restore("a" * 32)
                elif operation == "audit":
                    vault.audit("policy-test", "a" * 32)
                else:
                    self.fail(f"Unknown test operation: {operation}")
        self.assertEqual(self.file.read_bytes(), original)
        self.assertFalse(self.vault_path.exists())

    def test_windows_quarantine_denied(self):
        self.assert_denied("win32", "quarantine")

    def test_windows_restore_denied(self):
        self.assert_denied("win32", "restore")

    def test_macos_quarantine_denied(self):
        self.assert_denied("darwin", "quarantine")

    def test_macos_restore_denied(self):
        self.assert_denied("darwin", "restore")

    def test_unknown_quarantine_denied(self):
        self.assert_denied("unknown", "quarantine")

    def test_unknown_restore_denied(self):
        self.assert_denied("unknown", "restore")

    def test_non_linux_audit_denied(self):
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                self.assert_denied(name, "audit")

    def test_existing_vault_unchanged_when_denied(self):
        self.vault_path.mkdir()
        marker = self.vault_path / "marker.txt"
        marker.write_bytes(b"preserve")
        vault = Vault(self.vault_path)
        before = sorted(p.name for p in self.vault_path.iterdir())
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with patch("tm_platform_policy.platform_identifier", return_value=name):
                    with self.assertRaises(MutationUnavailable):
                        vault.quarantine(self.file, self.hash)
                    with self.assertRaises(MutationUnavailable):
                        vault.restore("a" * 32)
                self.assertEqual(sorted(p.name for p in self.vault_path.iterdir()), before)
                self.assertEqual(marker.read_bytes(), b"preserve")
                self.assertEqual(digest(self.file), self.hash)

    def test_native_non_linux_cli_denies_without_traceback(self):
        if sys.platform == "linux":
            self.skipTest("Requires a native non-Linux runner")
        script = Path(app.__file__).resolve()
        commands = [
            ["quarantine", str(self.file), "--sha256", self.hash, "--approve"],
            ["restore", "a" * 32, "--approve"],
        ]
        for command in commands:
            with self.subTest(command=command[0]):
                result = subprocess.run(
                    [sys.executable, str(script), "--vault", str(self.vault_path)] + command,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("Linux-first", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse(self.vault_path.exists())
                self.assertEqual(digest(self.file), self.hash)

    def test_denied_quarantine_precedes_source_inspection(self):
        vault = Vault(self.vault_path)
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with (
                    patch("tm_platform_policy.platform_identifier", return_value=name),
                    patch.object(app, "regular") as inspect_source,
                    patch.object(app, "digest") as calculate_hash,
                ):
                    with self.assertRaises(MutationUnavailable):
                        vault.quarantine(self.file, self.hash)
                inspect_source.assert_not_called()
                calculate_hash.assert_not_called()
        self.assertFalse(self.vault_path.exists())
        self.assertEqual(digest(self.file), self.hash)

    def test_denied_restore_precedes_record_read(self):
        vault = Vault(self.vault_path)
        for name in ("win32", "darwin", "unknown"):
            with self.subTest(platform=name):
                with (
                    patch("tm_platform_policy.platform_identifier", return_value=name),
                    patch.object(app.Path, "read_text") as read_record,
                    patch.object(app, "regular") as inspect_payload,
                    patch.object(app, "digest") as calculate_hash,
                ):
                    with self.assertRaises(MutationUnavailable):
                        vault.restore("a" * 32)
                read_record.assert_not_called()
                inspect_payload.assert_not_called()
                calculate_hash.assert_not_called()
        self.assertFalse(self.vault_path.exists())

    def test_cli_rejects_before_vault_construction(self):
        operations = [
            ["quarantine", str(self.file), "--sha256", self.hash, "--approve"],
            ["restore", "a" * 32, "--approve"],
        ]
        for name in ("win32", "darwin", "unknown"):
            for operation in operations:
                with self.subTest(platform=name, operation=operation[0]):
                    stderr = io.StringIO()
                    argv = ["tm_hunter.py", "--vault", str(self.vault_path)] + operation
                    with (
                        patch("tm_platform_policy.platform_identifier", return_value=name),
                        patch.object(sys, "argv", argv),
                        patch.object(app, "Vault") as vault_class,
                        contextlib.redirect_stderr(stderr),
                    ):
                        with self.assertRaises(SystemExit) as raised:
                            app.main()
                    self.assertEqual(raised.exception.code, 1)
                    vault_class.assert_not_called()
                    self.assertIn("Linux-first", stderr.getvalue())
                    self.assertNotIn("Traceback", stderr.getvalue())
                    self.assertFalse(self.vault_path.exists())
                    self.assertEqual(digest(self.file), self.hash)

if __name__ == "__main__":
    unittest.main()
