import tomllib
import unittest
from pathlib import Path

from release_versions import groups, server_bump, update_body


class ReleaseVersions(unittest.TestCase):
    def test_release_groups(self):
        packages = tomllib.loads(Path("release-plz.toml").read_text())["package"]
        ungrouped = [pkg["name"] for pkg in packages if "version_group" not in pkg]
        self.assertEqual(ungrouped, ["s2-h2"])
        members = groups()
        self.assertCountEqual(members["sdk"], ["s2-common", "s2-api", "s2-sdk"])
        self.assertCountEqual(
            members["server"],
            [
                "s2-lite",
                "s2-storage",
                "s2-resource-spec",
                "s2-cli",
                "s2-testcontainers",
            ],
        )

    def test_lite_break_leaves_sdk_alone(self):
        self.assertIsNone(server_bump("0.56.1", "0.56.1", "0.56.1", "0.57.0"))
        self.assertIsNone(server_bump("0.56.1", "0.56.2", "0.56.1", "0.57.0"))

    def test_compatible_sdk_change_keeps_server_patch(self):
        self.assertIsNone(server_bump("0.56.1", "0.56.2", "0.58.0", "0.58.1"))
        self.assertIsNone(server_bump("1.1.1", "1.2.0", "0.58.0", "0.58.1"))

    def test_sdk_break_requires_break_from_servers_own_version(self):
        for proposed in ("0.59.3", "0.59.4"):
            with self.subTest(proposed=proposed):
                self.assertEqual(
                    server_bump("0.56.1", "0.57.0", "0.59.3", proposed), "0.60.0"
                )
        self.assertEqual(server_bump("1.9.0", "2.0.0", "3.2.4", "3.3.0"), "4.0.0")

    def test_concurrent_breaks_do_not_double_bump(self):
        self.assertIsNone(server_bump("0.56.1", "0.57.0", "0.59.3", "0.60.0"))

    def test_only_server_release_metadata_changes(self):
        body = """* `s2-sdk`: 0.55.0 -> 0.56.1 (✓ API compatible changes)
* `s2-lite`: 0.56.0 -> 0.56.1 (✓ API compatible changes)

## `s2-lite`

<blockquote>

## [0.56.1] - 2026-12-01

- Document 0.56.1
</blockquote>"""
        updated = update_body(body, ["s2-lite"], "0.56.1", "0.57.0")
        self.assertIn("`s2-lite`: 0.56.0 -> 0.57.0 (✓ API compatible changes)", updated)
        self.assertIn("## [0.57.0] - 2026-12-01", updated)
        self.assertIn("`s2-sdk`: 0.55.0 -> 0.56.1", updated)
        self.assertIn("- Document 0.56.1", updated)

    def test_summary_without_changelog(self):
        body = "* `s2-cli`: 0.56.0 -> 0.56.1"
        self.assertEqual(
            update_body(body, ["s2-cli"], "0.56.1", "0.57.0"),
            "* `s2-cli`: 0.56.0 -> 0.57.0",
        )
        with self.assertRaisesRegex(ValueError, "s2-lite"):
            update_body(body, ["s2-lite"], "0.56.1", "0.57.0")
