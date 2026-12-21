#!/usr/bin/env python3
"""Offline tests for forgepath_nemesiis_check.py. No network access; safe for CI.

Run: python3 -m unittest discover -s tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import forgepath_nemesiis_check as fnc


class TestPayloadBuilding(unittest.TestCase):
    def test_marker_payload_is_short_enough(self):
        for dir_name, _label in fnc.WINSXS_DIRS:
            path = fnc.build_path(dir_name, fnc.build_marker_payload("a" * 10))
            self.assertLessEqual(len(path), 2000, dir_name)

    def test_payload_contains_no_literal_rce(self):
        """The marker payload must only ever set a header - never spawn a
        process or touch the filesystem. This test fails loudly if anyone
        ever adds exec-style code to this published tool by mistake."""
        payload = "\n".join(fnc.build_marker_payload("marker123"))
        banned = ["Process.Start", "Diagnostics.Process", "IO.File.Write",
                   "cmd.exe", "powershell", "/c ", "Shell(", "Execute("]
        for term in banned:
            self.assertNotIn(term, payload, "found banned term: %s" % term)

    def test_url_encode_roundtrip_safe_chars(self):
        self.assertEqual(fnc.url_encode("abcXYZ019-._~!$'()*,;=:@"),
                          "abcXYZ019-._~!$'()*,;=:@")

    def test_url_encode_escapes_unicode(self):
        out = fnc.url_encode("\u201d")
        self.assertTrue(out.startswith("%"))
        self.assertNotIn("\u201d", out)

    def test_build_path_rejects_oversized_payload(self):
        with self.assertRaises(ValueError):
            fnc.build_path(fnc.WINSXS_DIRS[0][0], ["x" * 1000])

    def test_parse_target_variants(self):
        self.assertEqual(fnc.parse_target("example.com").scheme, "http")
        self.assertEqual(fnc.parse_target("example.com:443").scheme, "https")
        self.assertEqual(fnc.parse_target("https://example.com:8443").port, 8443)
        with self.assertRaises(ValueError):
            fnc.parse_target("ftp://example.com")

    def test_check_target_handles_bad_target_without_network(self):
        result = fnc.check_target("ftp://nope", timeout=1)
        self.assertIsNotNone(result["error"])
        self.assertFalse(result["vulnerable"])


if __name__ == "__main__":
    unittest.main()
