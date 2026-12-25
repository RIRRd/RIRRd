"""Check the audit gate independently of network access and RustSec updates."""
import unittest

from advisories import check


def report():
    return {
        "vulnerabilities": {"count": 0, "found": False, "list": []},
        "settings": {"ignore": []},
        "warnings": {},
    }


class Audit(unittest.TestCase):
    def test_fixed_dependencies_can_remove_warnings(self):
        self.assertEqual(check(report()), set())

    def test_only_reviewed_warning_versions_pass(self):
        data = report()
        warning = {"advisory": {"id": "RUSTSEC-2025-0134"},
                   "package": {"name": "rustls-pemfile", "version": "2.2.0"}}
        data["warnings"]["unmaintained"] = [warning]
        self.assertEqual(len(check(data)), 1)
        warning["package"]["version"] = "2.2.1"
        with self.assertRaises(ValueError):
            check(data)
        warning["package"]["version"] = "2.2.0"
        warning["advisory"]["id"] = "RUSTSEC-2099-0001"
        with self.assertRaises(ValueError):
            check(data)

    def test_vulnerabilities_and_ignores_fail(self):
        data = report()
        data["vulnerabilities"]["found"] = True
        with self.assertRaises(ValueError):
            check(data)
        data = report()
        data["settings"]["ignore"] = ["RUSTSEC-2025-0134"]
        with self.assertRaises(ValueError):
            check(data)
