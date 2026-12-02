"""Tests for release_meta.py (ci/README.md "Releases")."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from release_meta import meta  # noqa: E402


class ReleaseMetaTest(unittest.TestCase):
    def test_zero_major_is_prerelease(self):
        self.assertEqual(meta("v0.2.0"), {
            "RELEASE_VERSION": "0.2.0",
            "RELEASE_PRERELEASE": "true",
            "RELEASE_NOTES": "docs/releases/v0.2.0.md",
        })

    def test_rc_is_prerelease(self):
        self.assertEqual(meta("v1.0.0-rc.1")["RELEASE_PRERELEASE"], "true")
        self.assertEqual(meta("v1.0.0-rc.1")["RELEASE_VERSION"], "1.0.0-rc.1")

    def test_stable(self):
        self.assertEqual(meta("v1.2.3")["RELEASE_PRERELEASE"], "false")

    def test_invalid(self):
        for tag in ["0.2.0", "v0.2", "v01.2.3", "v1.2.3+build.1", "v1.2.3-", "v1.2.3-01", "vx", ""]:
            with self.assertRaises(ValueError, msg=tag):
                meta(tag)


if __name__ == "__main__":
    unittest.main()
